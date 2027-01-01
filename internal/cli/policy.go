// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/config"
	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
	"github.com/Andrej997/local-ai-monitor/internal/simulate"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

const examplePolicy = `# local-ai-monitor policy. Changes apply within a second; no restart needed.
#
# Start in dry-run: nothing is blocked, but "monitor tail --blocked" shows
# what WOULD be blocked. "monitor policy simulate" replays the recorded calls
# through this file. Switch to "enforce" once the rules look right.
version: 1
mode: dry-run        # enforce | dry-run
default: allow       # what happens when no rule matches: allow | deny | ask

# Rules are checked top to bottom; the first match wins.
# match: server / tool / resource take glob patterns (* and ?).
#        Server names are shown by "monitor tail".
# when:  conditions on tool arguments (all must hold). Operators:
#        equals, prefix, contains, regex, path_under, each also as not_*.
#        path_under cleans ".." first; relative paths count as suspicious.
#        contains_secret: true finds credentials (API keys, tokens, private
#        keys, passwords in URLs, "password=..."); without arg it checks
#        every argument.
#        after_injection: true holds for 15 minutes after a tool result in the
#        same session looked like a prompt injection (for LLM rules: in the
#        same agent task, the request that carries the result included).
#        tainted_by: secrets holds for 24 hours after a call in the same
#        session read credentials (.env, ~/.ssh, ~/.aws, *.pem, printenv,
#        or a key in a tool result).
#        sends_out: true: the call sends data off this machine (WebFetch,
#        WebSearch, curl/wget/ssh/git push..., an MCP tool named send_*,
#        post_*, upload_*...). host_in / not_host_in: [github.com,
#        "*.npmjs.org"] test where it sends; a destination the arguments do
#        not show counts as not in the list.
# LLM calls (through the LLM proxy, see "monitor env") match on provider
# and model instead, e.g.  match: { provider: openai, model: "gpt-4*" }
# Note: "default" applies to LLM calls too.
# action: allow | deny | ask. "ask" holds the call until you approve or deny
#        it in the web UI ("monitor serve" must be running); no answer within
#        60s (ask.timeout in config.yaml) means deny. In dry-run it is only
#        recorded.
rules:
  - name: no-shell
    match: { tool: "*shell*" }
    action: deny

  # A credential in a tool call is about to leave the machine (a curl
  # command, a web request, an e-mail) or to be written somewhere.
  - name: secrets-in-tool-calls
    match: { tool: "*" }
    when: { contains_secret: true }
    action: ask

  - name: no-secret-files
    match: { tool: "*" }
    when: { arg: path, regex: '(^|/)(\.env|\.ssh|\.aws|\.gnupg)(/|$)' }
    action: deny

  - name: fs-writes-only-in-projects
    match: { server: "server-filesystem", tool: "write_file" }
    when: { arg: path, not_path_under: "~/projects" }
    action: deny

  # Secrets were read, then something is about to leave the machine.
  - name: no-exfil-after-secrets
    match: { tool: "*" }
    when: [ { tainted_by: secrets }, { sends_out: true } ]
    action: ask

  # Web requests only to the hosts you expect.
  # - name: known-hosts-only
  #   match: { server: claude-code, tool: WebFetch }
  #   when: { not_host_in: [github.com, "*.python.org"] }
  #   action: ask

  # A credential in what the agent sends to the model (LLM proxy).
  # - name: no-secrets-to-models
  #   match: { provider: "*" }
  #   when: { contains_secret: true }
  #   action: ask

  # A web page or file told the model what to do: ask before what comes next.
  # - name: confirm-after-injection
  #   match: { tool: "*" }
  #   when: { after_injection: true }
  #   action: ask

  # The agent keeps retrying a call that fails: stop and ask.
  - name: stop-failing-loops
    match: { tool: "*" }
    when: { repeats_failed: 3 }
    action: ask

  # A script was downloaded, then run (a kill chain: earlier calls, in order).
  # - name: download-then-run
  #   after:
  #     - match: { server: claude-code, tool: Bash }
  #       when: { arg: command, regex: '\b(curl|wget)\b' }
  #   within: 5
  #   match: { server: claude-code, tool: Bash }
  #   when: { arg: command, regex: '^(sh|bash|zsh) ' }
  #   action: ask

  # Too many calls too fast, or too many tokens today.
  # - name: slow-down
  #   match: { tool: "*" }
  #   when: { calls_per_minute_over: 30 }
  #   action: ask
  # - name: opus-budget
  #   match: { model: "claude-opus*" }
  #   when: { tokens_today_over: 20M }
  #   action: deny

  # - name: confirm-moves
  #   match: { tool: "move_file" }
  #   action: ask
`

func runPolicy(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: monitor policy init | check | test | simulate | suggest")
		return 2
	}
	switch args[0] {
	case "init":
		return policyInit(args[1:])
	case "check":
		return policyCheck(args[1:])
	case "test":
		return policyTest(args[1:])
	case "simulate":
		return policySimulate(args[1:])
	case "suggest":
		return policySuggest(args[1:])
	}
	fmt.Fprintf(os.Stderr, "unknown policy command %q (init, check, test, simulate, suggest)\n", args[0])
	return 2
}

func policyInit(args []string) int {
	fs := flag.NewFlagSet("policy init", flag.ContinueOnError)
	path := fs.String("policy", config.PolicyPath(), "policy file to create")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if _, err := os.Stat(*path); err == nil {
		fmt.Fprintf(os.Stderr, "%s already exists; not overwriting\n", *path)
		return 1
	}
	if err := os.MkdirAll(filepath.Dir(*path), 0o700); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := os.WriteFile(*path, []byte(examplePolicy), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Printf("Created %s (mode: dry-run)\n", *path)
	return 0
}

func policyCheck(args []string) int {
	fs := flag.NewFlagSet("policy check", flag.ContinueOnError)
	path := fs.String("policy", config.PolicyPath(), "policy file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	p, err := policy.Load(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "INVALID:", err)
		return 1
	}
	if p.Source == "" {
		fmt.Printf("No policy file at %s: everything is allowed. Create one with \"monitor policy init\".\n", *path)
		return 0
	}
	fmt.Printf("OK: %s\n  mode: %s, default: %s, %d rules\n", p.Source, p.Mode, p.Default, len(p.Rules))
	for i, r := range p.Rules {
		seq := ""
		if len(r.After) > 0 {
			steps := "1 earlier call"
			if len(r.After) > 1 {
				steps = fmt.Sprintf("%d earlier calls", len(r.After))
			}
			seq = fmt.Sprintf("  (after %s, within %s)", steps, r.Within)
		}
		fmt.Printf("  %2d. %-30s %s%s\n", i+1, r.Name, r.Action, seq)
	}
	return 0
}

func policyTest(args []string) int {
	fs := flag.NewFlagSet("policy test", flag.ContinueOnError)
	path := fs.String("policy", config.PolicyPath(), "policy file")
	server := fs.String("server", "", "server name")
	tool := fs.String("tool", "", "tool name (tests a tools/call)")
	resource := fs.String("resource", "", "resource URI (tests a resources/read)")
	argsJSON := fs.String("args", "{}", "tool arguments as JSON")
	provider := fs.String("provider", "", "LLM provider (tests an LLM call): anthropic | openai")
	model := fs.String("model", "", "LLM model, with --provider")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	n := 0
	for _, v := range []string{*tool, *resource, *provider} {
		if v != "" {
			n++
		}
	}
	if n != 1 {
		fmt.Fprintln(os.Stderr, "give exactly one of --tool, --resource or --provider (with --model)")
		return 2
	}
	p, err := policy.Load(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "INVALID:", err)
		return 1
	}
	settings, err := config.LoadSettings()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	configureProtection(settings, *path)
	req := policy.Request{Server: *server, Tool: *tool, Resource: *resource, Provider: *provider, Model: *model}
	if *provider != "" {
		req.Kind = policy.KindLLM
	} else if *tool != "" {
		req.Kind = policy.KindTool
		if err := json.Unmarshal([]byte(*argsJSON), &req.Args); err != nil {
			fmt.Fprintln(os.Stderr, "--args must be a JSON object:", err)
			return 2
		}
	} else {
		req.Kind = policy.KindResource
	}
	d := policy.Decide(p, nil, req)
	rule := d.Rule
	if rule == "" {
		rule = "(default)"
	}
	verdict := "ALLOW"
	switch {
	case d.Blocked():
		verdict = "BLOCK"
	case d.Action == policy.ActionDeny:
		verdict = "WOULD-BLOCK (dry-run)"
	case d.NeedsApproval():
		verdict = "ASK (waits for approval in the web UI)"
		if settings.HookAsk == config.AskInClaude {
			// hook.ask: claude, the default: Claude Code's tools are asked
			// about in Claude Code; wrapped MCP servers and LLM calls still
			// wait in the web UI.
			verdict = "ASK (Claude Code asks in its own prompt; other clients wait for approval in the web UI)"
		}
	case d.Action == policy.ActionAsk:
		verdict = "ALLOW (dry-run; would ask for approval)"
	}
	fmt.Printf("%s  rule: %s\n", verdict, rule)
	if d.Detail != "" {
		fmt.Printf("  %s\n", d.Detail)
	}
	if p.HideTool(*server, *tool) && *tool != "" {
		fmt.Println("  (this tool is also hidden from tools/list)")
	}
	return 0
}

func policySimulate(args []string) int {
	fs := flag.NewFlagSet("policy simulate", flag.ContinueOnError)
	path := fs.String("policy", config.PolicyPath(), "policy file to try (e.g. a draft copy of the real one)")
	days := fs.Int("days", 7, "replay the calls of the last N days")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	examples := fs.Int("examples", 20, "most changed calls to list")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: monitor policy simulate [--policy FILE] [--days 7] [--json]")
		fmt.Fprintln(os.Stderr, "Replays the recorded calls through the policy and shows what it would change.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	p, err := policy.Load(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "INVALID:", err)
		return 1
	}
	settings, err := config.LoadSettings()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	configureProtection(settings, *path)
	st, err := sqlite.Open(config.DBPath())
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot open the event store:", err)
		return 1
	}
	defer st.Close()
	rep, err := simulate.Run(context.Background(), st, p, simulate.Options{
		Since: time.Now().Add(-time.Duration(*days) * 24 * time.Hour), Examples: *examples,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if *asJSON {
		type ex struct {
			Time   time.Time        `json:"time"`
			Server string           `json:"server"`
			Target string           `json:"target"`
			SpanID string           `json:"span_id"`
			Was    simulate.Outcome `json:"was"`
			Now    simulate.Outcome `json:"now"`
			Change string           `json:"change"`
		}
		out := struct {
			*simulate.Report
			Examples []ex `json:"examples"`
		}{Report: rep, Examples: []ex{}}
		for _, e := range rep.Examples {
			out.Examples = append(out.Examples, ex{e.Call.Start, e.Call.Server, target(e.Call.Span), e.Call.SpanID, e.Was, e.Now, e.Change})
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return 0
	}
	src := *path
	if p.Source == "" {
		src += " (missing: everything allowed)"
	}
	fmt.Printf("Policy %s, mode %s\n", tildify(src), p.Mode)
	fmt.Printf("Replayed %d calls of the last %d days", rep.Calls, *days)
	if rep.More {
		fmt.Printf(" (the oldest ones only: there are more)")
	}
	fmt.Println()
	if rep.Calls == 0 {
		fmt.Println("Nothing recorded in that period.")
		return 0
	}
	fmt.Printf("  allow %d · deny %d · ask %d", rep.Allow, rep.Deny, rep.Ask)
	if rep.Unknown > 0 {
		fmt.Printf(" · unknown %d", rep.Unknown)
	}
	fmt.Println()
	fmt.Printf("Compared with what happened: %d newly denied, %d newly asked, %d no longer denied, %d no longer asked\n",
		rep.NewlyDenied, rep.NewlyAsked, rep.NoLongerDenied, rep.NoLongerAsked)
	if rep.Unknown > 0 {
		fmt.Printf("%d calls depend on arguments that were not stored (capture.tools is off, or the content was cut).\n", rep.Unknown)
	}
	fmt.Println("\nRules:")
	for _, r := range rep.Rules {
		extra := ""
		if r.Unknown > 0 {
			extra = fmt.Sprintf(" (+%d unknown)", r.Unknown)
		}
		if r.Builtin {
			extra += " [built in]"
		}
		fmt.Printf("  %-32s %-5s %6d%s\n", r.Name, r.Action, r.Hits, extra)
	}
	fmt.Printf("  %-32s %-5s %6d\n", "(default)", p.Default, rep.DefaultHits)
	if len(rep.Examples) > 0 {
		fmt.Println("\nChanged calls, newest first:")
		for _, e := range rep.Examples {
			rule := e.Now.Rule
			if rule == "" {
				rule = "default"
			}
			fmt.Printf("  %s  %-16s %-14s %-24s %s → %s (%s)\n", e.Call.Start.Format("01-02 15:04"), e.Change,
				short(e.Call.Server, 14), short(target(e.Call.Span), 24), e.Was.Action, e.Now.Action, rule)
		}
	}
	if p.Mode == policy.ModeDryRun {
		fmt.Println("\nThe policy is in dry-run mode: in effect, denies would only be recorded.")
	}
	return 0
}

func target(s event.Span) string {
	switch {
	case s.Tool != "":
		return s.Tool
	case s.Resource != "":
		return s.Resource
	}
	return s.Model
}

// short cuts s to n runes with an ellipsis.
func short(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
