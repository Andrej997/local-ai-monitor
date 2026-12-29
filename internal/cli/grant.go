// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/approval"
	"github.com/Andrej997/local-ai-monitor/internal/config"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

const grantUsage = `usage:
  monitor grant list
  monitor grant add --from-span SPAN_ID [--session] [--for 1h] [--path DIR]
  monitor grant add --rule RULE --server S --tool T [--session ID] [--for 1h] [--path DIR]
  monitor grant add --rule RULE --provider P --model M [--for 1h]
  monitor grant revoke ID

A grant remembers an approval: calls under the ask rule RULE that match it
go through without asking, for at most 24h. It never overrides a deny rule
and cannot cover the monitor's self-protection.
`

// scopeFlags are the flags that say how far a grant reaches.
type scopeFlags struct {
	session *bool
	dur     *string
	path    *string
}

func addScopeFlags(fs *flag.FlagSet) scopeFlags {
	return scopeFlags{
		session: fs.Bool("session", false, "only the session of the call (lasts at most 24h)"),
		dur:     fs.String("for", "", "how long, e.g. 15m, 1h, 8h (at most 24h; default 1h, or the session limit with --session)"),
		path:    fs.String("path", "", "only calls whose paths are all under this folder"),
	}
}

func (f scopeFlags) scope() (approval.Scope, error) {
	sc := approval.Scope{Session: *f.session, Path: *f.path}
	if *f.dur != "" {
		d, err := time.ParseDuration(*f.dur)
		if err != nil {
			return sc, fmt.Errorf("--for: %v", err)
		}
		sc.For = d
	} else if !sc.Session {
		sc.For = time.Hour
	}
	return sc, nil
}

func runGrant(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, grantUsage)
		return 2
	}
	switch args[0] {
	case "list":
		return grantList()
	case "add":
		return grantAdd(args[1:])
	case "revoke":
		if len(args) != 2 {
			fmt.Fprint(os.Stderr, grantUsage)
			return 2
		}
		return grantRevoke(args[1])
	}
	fmt.Fprint(os.Stderr, grantUsage)
	return 2
}

func openDB() (*sqlite.Store, bool) {
	st, err := sqlite.Open(config.DBPath())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return nil, false
	}
	return st, true
}

func grantList() int {
	st, ok := openDB()
	if !ok {
		return 1
	}
	defer st.Close()
	now := time.Now()
	list, err := st.Grants(context.Background(), now)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if len(list) == 0 {
		fmt.Println("No grants (active, or ended in the last 24h).")
		return 0
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTATE\tRULE\tCALL\tSCOPE\tENDS\tUSES")
	for _, g := range list {
		state, ends := "active", g.Expires
		switch {
		case !g.Revoked.IsZero():
			state, ends = "revoked", g.Revoked
		case !g.Expires.After(now):
			state = "expired"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%d\n", g.ID, state, g.Rule, grantCall(g), grantScope(g),
			ends.Local().Format("Jan 2 15:04"), g.Uses)
	}
	tw.Flush()
	return 0
}

func grantCall(g sqlite.Grant) string {
	switch g.Kind {
	case "llm":
		return g.Provider + " " + g.Model
	case "resource":
		return g.Server + " " + g.Resource
	}
	return g.Server + " " + g.Tool
}

func grantScope(g sqlite.Grant) string {
	var parts []string
	if g.SessionID != "" {
		s := g.SessionID
		if len(s) > 8 {
			s = s[:8]
		}
		parts = append(parts, "session "+s)
	} else {
		parts = append(parts, "all sessions")
	}
	if g.Path != "" {
		parts = append(parts, "under "+g.Path)
	}
	return strings.Join(parts, ", ")
}

func grantAdd(args []string) int {
	fs := flag.NewFlagSet("grant add", flag.ContinueOnError)
	fromSpan := fs.String("from-span", "", "the span id of a recorded call under an ask rule (see `monitor tail --json` or the web UI)")
	rule := fs.String("rule", "", "the ask rule")
	server := fs.String("server", "", "server (claude-code for Claude Code's built-in tools)")
	tool := fs.String("tool", "", "tool")
	resource := fs.String("resource", "", "resource URI")
	provider := fs.String("provider", "", "LLM provider")
	model := fs.String("model", "", "LLM model")
	sessionID := fs.String("session-id", "", "with --rule: the session to limit the grant to (implies --session)")
	sf := addScopeFlags(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sc, err := sf.scope()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	st, ok := openDB()
	if !ok {
		return 1
	}
	defer st.Close()
	ctx := context.Background()

	var c approval.GrantFor
	switch {
	case *fromSpan != "":
		sp, err := st.Span(ctx, *fromSpan)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if sp == nil {
			fmt.Fprintf(os.Stderr, "no call with span id %q\n", *fromSpan)
			return 1
		}
		if sp.PolicyAction != "ask" {
			fmt.Fprintln(os.Stderr, "only calls under an ask rule can be remembered")
			return 1
		}
		c = approval.GrantFor{Kind: "tool", Server: sp.Server, Tool: sp.Tool, Resource: sp.Resource,
			Provider: sp.Provider, Model: sp.Model, Rule: sp.PolicyRule, SessionID: sp.SessionID}
		switch {
		case strings.HasPrefix(sp.Kind, "llm."):
			c.Kind = "llm"
		case sp.Kind == "mcp.resource":
			c.Kind = "resource"
		}
	case *rule != "":
		c = approval.GrantFor{Kind: "tool", Server: *server, Tool: *tool, Resource: *resource,
			Provider: *provider, Model: *model, Rule: *rule, SessionID: *sessionID}
		switch {
		case *provider != "":
			c.Kind = "llm"
		case *resource != "":
			c.Kind = "resource"
		case *server == "" || *tool == "":
			fmt.Fprintln(os.Stderr, "give --server and --tool (or --resource, or --provider and --model)")
			return 2
		}
		if *sessionID != "" {
			sc.Session = true
		}
	default:
		fmt.Fprint(os.Stderr, grantUsage)
		return 2
	}
	g, err := approval.NewGrant(c, sc, "terminal", "terminal", time.Now())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := st.CreateGrant(ctx, g); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Printf("Grant %s: rule %q, %s, %s, until %s.\nRevoke it with: monitor grant revoke %s\n",
		g.ID, g.Rule, grantCall(*g), grantScope(*g), g.Expires.Local().Format("Jan 2 15:04"), g.ID)
	return 0
}

func grantRevoke(id string) int {
	st, ok := openDB()
	if !ok {
		return 1
	}
	defer st.Close()
	ok, err := st.RevokeGrant(context.Background(), id, time.Now())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if !ok {
		fmt.Fprintf(os.Stderr, "no active grant %q\n", id)
		return 1
	}
	fmt.Printf("Grant %s revoked.\n", id)
	return 0
}

// runDecide answers a call that waits for approval in the web UI, from the
// terminal: `monitor approve ID [scope]` or `monitor deny ID`. Without an
// id it lists the pending requests.
func runDecide(approve bool, args []string) int {
	name := "deny"
	if approve {
		name = "approve"
	}
	var id string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		id, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	var sf scopeFlags
	if approve {
		sf = addScopeFlags(fs)
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	st, ok := openDB()
	if !ok {
		return 1
	}
	defer st.Close()
	ctx := context.Background()
	now := time.Now()

	if id == "" {
		list, err := st.Approvals(ctx, 0)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		n := 0
		for _, a := range list {
			if a.State != sqlite.ApprovalPending || !a.Expires.After(now) {
				continue
			}
			n++
			fmt.Printf("%s  %s  (rule %q, %ds left)\n", a.ID, approval.Describe(a), a.Rule, int(a.Expires.Sub(now).Seconds()))
		}
		if n == 0 {
			fmt.Println("No calls are waiting for approval.")
		} else {
			fmt.Printf("\nmonitor %s ID\n", name)
		}
		return 0
	}

	a, err := st.Approval(ctx, id)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if a == nil {
		fmt.Fprintf(os.Stderr, "no approval request %q\n", id)
		return 1
	}
	var grant *sqlite.Grant
	if approve && (*sf.session || *sf.dur != "" || *sf.path != "") {
		sc, err := sf.scope()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		grant, err = approval.NewGrant(approval.GrantFor{Kind: a.Kind, Server: a.Server, Tool: a.Tool, Resource: a.Resource,
			Provider: a.Provider, Model: a.Model, Rule: a.Rule, SessionID: a.SessionID}, sc, "terminal", "terminal", now)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	state := sqlite.ApprovalDenied
	if approve {
		state = sqlite.ApprovalApproved
	}
	ok, err = st.SettleApprovalBy(ctx, id, state, "terminal", now)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if !ok {
		cur, _ := st.ApprovalState(ctx, id)
		fmt.Fprintf(os.Stderr, "this request is no longer pending (state: %s)\n", cur)
		return 1
	}
	fmt.Printf("%s: %s\n", state, approval.Describe(*a))
	if grant != nil {
		if err := st.CreateGrant(ctx, grant); err != nil {
			fmt.Fprintln(os.Stderr, "approved, but remembering it failed:", err)
			return 1
		}
		fmt.Printf("Remembered as grant %s (%s, until %s).\n", grant.ID, grantScope(*grant), grant.Expires.Local().Format("Jan 2 15:04"))
	}
	return 0
}
