// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package suggest proposes policy rules from what the agents did (learning
// mode): the hosts they sent data to, the folders they wrote in, the tools
// of each MCP server or connector they used and the models they called.
// Each proposal asks before anything outside what was seen.
//
// The rules go after the rules of the policy in effect, so an existing rule
// always wins, and they only tighten a policy whose default is allow. They
// are checked by replaying the same calls (Check), and written to the
// policy file only on request (Append).
package suggest

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

// Suggestion groups.
const (
	Hosts  = "hosts"
	Writes = "writes"
	Tools  = "tools"
	Models = "models"
)

// Groups lists the suggestion groups in the order they are proposed.
var Groups = []string{Hosts, Writes, Tools, Models}

// Prefix starts the name of every learned rule.
const Prefix = "learned-"

// Limits on what one suggestion lists; the rest is asked about.
const (
	maxHosts   = 40
	maxFolders = 20
	maxTools   = 40 // per server
)

// Options select the calls to learn from.
type Options struct {
	Since time.Time
	Limit int             // most calls read; default 20000
	Only  map[string]bool // groups to propose; empty: all
	// Policy is the policy in effect (nil: none). Its rules come first,
	// and a group whose learned rule is already in it is skipped.
	Policy *policy.Policy
	// Home is the home folder, written as ~ in folders; default the user's.
	Home string
	// Root, when set, finds the project folder of a written file's folder
	// ("" when unknown). By default folders come from the paths alone: a
	// background service may not read the folders (macOS keeps Desktop
	// and Documents from launchd agents), and the result must not depend
	// on where it runs.
	Root func(dir string) string
}

// Item is one value seen, and how many calls showed it.
type Item struct {
	Value string `json:"value"`
	Calls int    `json:"calls"`
}

// Suggestion is a group of learned rules.
type Suggestion struct {
	ID       string   `json:"id"` // a group
	Title    string   `json:"title"`
	Why      string   `json:"why"`
	Rules    []string `json:"rules"` // names, in order
	YAML     string   `json:"yaml"`  // the rules, as items of the rules list
	Evidence []Item   `json:"evidence"`
	Note     string   `json:"note,omitempty"`
	// Asks is how many of the replayed calls the rules would have asked
	// about (Check); they are the calls outside what was learned.
	Asks int `json:"asks"`
}

// Report is what was learned.
type Report struct {
	Since       time.Time    `json:"since"`
	Calls       int          `json:"calls"`
	More        bool         `json:"more"` // only the oldest Limit calls were read
	Suggestions []Suggestion `json:"suggestions"`
	Notes       []string     `json:"notes"`
	// Asks is how many replayed calls the learned rules would have asked
	// about, in all (Check).
	Asks int `json:"asks"`
}

// Build learns from the calls recorded since o.Since.
func Build(ctx context.Context, st *sqlite.Store, o Options) (*Report, error) {
	if o.Limit <= 0 {
		o.Limit = 20000
	}
	calls, more, err := st.CallsSince(ctx, o.Since, o.Limit)
	if err != nil {
		return nil, err
	}
	return FromCalls(calls, more, o), nil
}

// FromCalls learns from calls (oldest first).
func FromCalls(calls []sqlite.CallRow, more bool, o Options) *Report {
	if o.Home == "" {
		o.Home, _ = os.UserHomeDir()
	}
	rep := &Report{Since: o.Since, Calls: len(calls), More: more, Suggestions: []Suggestion{}, Notes: []string{}}
	if o.Policy != nil && o.Policy.Invalid != "" {
		rep.Notes = append(rep.Notes, "The policy file is invalid; fix it first.")
		return rep
	}
	if o.Policy != nil && o.Policy.Default != policy.ActionAllow {
		rep.Notes = append(rep.Notes, fmt.Sprintf("The policy's default is %s: calls no rule matches are already %s. "+
			"Learned rules go after your rules and only make sense with default: allow.", o.Policy.Default, pastTense(o.Policy.Default)))
		return rep
	}
	if len(calls) == 0 {
		rep.Notes = append(rep.Notes, "Nothing was recorded in that period.")
		return rep
	}
	want := func(g string) bool {
		if len(o.Only) > 0 && !o.Only[g] {
			return false
		}
		if o.Policy != nil {
			for _, r := range o.Policy.Rules {
				if strings.HasPrefix(r.Name, Prefix+g) {
					rep.Notes = append(rep.Notes, fmt.Sprintf("The policy already has learned %s rules (%s); remove them to learn again.", g, r.Name))
					return false
				}
			}
		}
		return true
	}
	l := learner{o: o}
	for _, c := range calls {
		l.add(c)
	}
	for _, g := range Groups {
		if !want(g) {
			continue
		}
		var s *Suggestion
		var note string
		switch g {
		case Hosts:
			s, note = l.hosts()
		case Writes:
			s, note = l.writes()
		case Tools:
			s, note = l.tools()
		case Models:
			s, note = l.models()
		}
		if s != nil {
			rep.Suggestions = append(rep.Suggestions, *s)
		}
		if note != "" {
			rep.Notes = append(rep.Notes, note)
		}
	}
	return rep
}

func pastTense(a policy.Action) string {
	switch a {
	case policy.ActionDeny:
		return "denied"
	case policy.ActionAsk:
		return "asked about"
	}
	return "allowed"
}

// YAML returns the rules of the suggestions, as items of a rules list
// indented by two spaces.
func (r *Report) YAML() string {
	var b strings.Builder
	for i, s := range r.Suggestions {
		if i > 0 {
			b.WriteString("\n")
		}
		b.WriteString(s.YAML)
	}
	return b.String()
}

type counter map[string]int

func (c counter) items(limit int) (out []Item, dropped int) {
	for v, n := range c {
		out = append(out, Item{v, n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Calls != out[j].Calls {
			return out[i].Calls > out[j].Calls
		}
		return out[i].Value < out[j].Value
	})
	if limit > 0 && len(out) > limit {
		dropped, out = len(out)-limit, out[:limit]
	}
	return out, dropped
}

type writeTool struct{ server, tool, arg string }

type learner struct {
	o Options

	hostCalls    counter // host → calls
	unknownDest  int     // calls that sent data somewhere the arguments did not show
	writeFiles   map[string]int
	writeTools   map[writeTool]int
	writesNoArgs int
	writesRel    int
	serverTools  map[string]counter // server → tool → calls
	modelCalls   map[string]counter // provider → model → calls
}

// ran reports whether a recorded call ran: it was not blocked, and was not
// left waiting for an answer in the client. Only what ran is learned.
func ran(c sqlite.CallRow) bool {
	return c.Status != event.StatusBlocked && c.Attrs["approval"] != "asked_in_claude"
}

func (l *learner) add(c sqlite.CallRow) {
	if !ran(c) {
		return
	}
	if strings.HasPrefix(c.Kind, "llm.") {
		if c.Provider == "" || c.Model == "" {
			return
		}
		if l.modelCalls == nil {
			l.modelCalls = map[string]counter{}
		}
		if l.modelCalls[c.Provider] == nil {
			l.modelCalls[c.Provider] = counter{}
		}
		l.modelCalls[c.Provider][c.Model]++
		return
	}
	if c.Kind != "mcp.tool_call" && c.Kind != "tool.call" {
		return
	}
	if d := c.Attrs["dest"]; d != "" {
		if l.hostCalls == nil {
			l.hostCalls = counter{}
		}
		for _, h := range strings.Split(d, ",") {
			h = strings.ToLower(strings.TrimSpace(h))
			switch {
			case h == "?":
				l.unknownDest++
			case validHost(h):
				l.hostCalls[h]++
			}
		}
	}
	if c.Server != "" && c.Server != builtin {
		if l.serverTools == nil {
			l.serverTools = map[string]counter{}
		}
		if l.serverTools[c.Server] == nil {
			l.serverTools[c.Server] = counter{}
		}
		l.serverTools[c.Server][c.Tool]++
	}
	if arg := writeArg(c.Server, c.Tool); arg != "" {
		if l.writeTools == nil {
			l.writeTools, l.writeFiles = map[writeTool]int{}, map[string]int{}
		}
		l.writeTools[writeTool{c.Server, c.Tool, arg}]++
		var args map[string]any
		if c.Input == "" || json.Unmarshal([]byte(c.Input), &args) != nil {
			l.writesNoArgs++
			return
		}
		p, _ := args[arg].(string)
		if strings.HasPrefix(p, "~/") && l.o.Home != "" {
			p = filepath.Join(l.o.Home, p[2:])
		}
		if !filepath.IsAbs(p) {
			l.writesRel++
			return
		}
		l.writeFiles[filepath.Clean(p)]++
	}
}

// builtin is the server name of Claude Code's own tools.
const builtin = "claude-code"

var mcpWriteTool = regexp.MustCompile(`^(?:write|edit|create|append)_file$`)

// writeArg is the argument holding the file a tool writes, or "" for a
// tool that does not write files (or does it some other way, like Bash).
func writeArg(server, tool string) string {
	if server == builtin {
		switch tool {
		case "Write", "Edit", "MultiEdit":
			return "file_path"
		case "NotebookEdit":
			return "notebook_path"
		}
		return ""
	}
	if mcpWriteTool.MatchString(tool) {
		return "path"
	}
	return ""
}

var hostRe = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// Top-level names that never reach the internet (RFC 2606, 6761, 6762):
// commands and tests use them as stand-ins.
var reservedTLD = map[string]bool{"example": true, "test": true, "invalid": true, "localhost": true, "local": true}

// reservedDomain: the example domains of RFC 2606, with their subdomains.
var reservedDomain = []string{"example.com", "example.net", "example.org"}

// validHost keeps the destinations worth a rule: host names, IP addresses,
// MCP servers and web search. It drops what a command only looked like it
// sent to (a version number, a pattern with *).
func validHost(h string) bool {
	if h == "web-search" || strings.HasPrefix(h, "mcp:") && len(h) > 4 {
		return true
	}
	if net.ParseIP(h) != nil {
		return true
	}
	if !hostRe.MatchString(h) {
		return false
	}
	if reservedTLD[h[strings.LastIndexByte(h, '.')+1:]] {
		return false
	}
	for _, d := range reservedDomain {
		if h == d || strings.HasSuffix(h, "."+d) {
			return false
		}
	}
	return true
}

// n writes a count with its noun: "1 call", "3 calls".
func n(count int, noun string) string {
	if count == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", count, noun)
}

// ---- hosts ----

func (l *learner) hosts() (*Suggestion, string) {
	if len(l.hostCalls) == 0 {
		return nil, "No call sent data to a known host in that period, so there is no host list to learn."
	}
	items, dropped := l.hostCalls.items(0)
	list := collapseHosts(items)
	if len(list) > maxHosts {
		dropped += len(list) - maxHosts
		list = list[:maxHosts]
	}
	quoted := make([]string, len(list))
	for i, h := range list {
		quoted[i] = q(h)
	}
	s := &Suggestion{ID: Hosts, Title: "Send data only to the hosts seen",
		Why:   fmt.Sprintf("Calls sent data to %s. A call that sends data anywhere else, or somewhere the arguments do not show, will ask first.", n(len(items), "host")),
		Rules: []string{Prefix + "hosts"}, Evidence: items}
	s.YAML = fmt.Sprintf("  # Learned: the hosts calls sent data to.\n  - name: %s\n    match: { tool: \"*\" }\n    when: [ { sends_out: true }, { not_host_in: [%s] } ]\n    action: ask\n",
		Prefix+"hosts", strings.Join(quoted, ", "))
	var notes []string
	if dropped > 0 {
		notes = append(notes, fmt.Sprintf("%s left out (less frequent) will be asked about.", n(dropped, "host")))
	}
	if l.unknownDest > 0 {
		notes = append(notes, fmt.Sprintf("%s sent data to a destination the arguments did not show; such calls will be asked about.", n(l.unknownDest, "call")))
	}
	s.Note = strings.Join(notes, " ")
	return s, ""
}

// collapseHosts lists the hosts, with three or more names under the same
// domain written once as *.domain (which covers the domain too).
func collapseHosts(items []Item) []string {
	byParent := map[string][]string{}
	for _, it := range items {
		if p := parentDomain(it.Value); p != "" {
			byParent[p] = append(byParent[p], it.Value)
		}
	}
	done := map[string]bool{}
	var out []string
	for _, it := range items { // most calls first
		h := it.Value
		if p := parentDomain(h); p != "" && len(byParent[p]) >= 3 {
			if !done[p] {
				done[p] = true
				out = append(out, "*."+p)
			}
			continue
		}
		out = append(out, h)
	}
	return out
}

// parentDomain is the last two labels of a host name, or "" when that would
// be a public suffix like co.uk, or the host is an IP or not a domain.
func parentDomain(h string) string {
	if net.ParseIP(h) != nil || !hostRe.MatchString(h) {
		return ""
	}
	labels := strings.Split(h, ".")
	if len(labels) < 3 {
		return ""
	}
	sld, tld := labels[len(labels)-2], labels[len(labels)-1]
	if len(tld) == 2 && len(sld) <= 3 { // co.uk, com.au, org.rs, ac.jp
		return ""
	}
	return sld + "." + tld
}

// ---- writes ----

func (l *learner) writes() (*Suggestion, string) {
	if len(l.writeTools) == 0 {
		return nil, ""
	}
	if len(l.writeFiles) == 0 {
		if l.writesNoArgs > 0 {
			return nil, fmt.Sprintf("%s recorded without arguments: turn on capture.tools to learn the folders the agent writes in.", n(l.writesNoArgs, "file write"))
		}
		return nil, ""
	}
	folders := l.folders()
	dropped := 0
	if len(folders) > maxFolders {
		dropped, folders = len(folders)-maxFolders, folders[:maxFolders]
	}
	count := counter{}
	for f, n := range l.writeFiles {
		for _, root := range folders {
			if policy.PathUnder(f, root.Value) {
				count[l.tilde(root.Value)] += n
				break
			}
		}
	}
	evidence, _ := count.items(0)
	var conds []string
	for _, f := range folders {
		conds = append(conds, "{ arg: %s, not_path_under: "+q(l.tilde(f.Value))+" }")
	}
	var tools []writeTool
	for t := range l.writeTools {
		tools = append(tools, t)
	}
	sort.Slice(tools, func(i, j int) bool {
		if tools[i].server != tools[j].server {
			return tools[i].server < tools[j].server
		}
		return tools[i].tool < tools[j].tool
	})
	s := &Suggestion{ID: Writes, Title: "Write files only in the folders seen",
		Why:      fmt.Sprintf("Calls wrote %s in %s. Writing a file anywhere else will ask first.", n(len(l.writeFiles), "file"), n(len(folders), "folder")),
		Evidence: evidence}
	var b strings.Builder
	b.WriteString("  # Learned: the folders calls wrote files in.\n")
	for _, t := range tools {
		name := Prefix + "writes-" + slug(t.tool)
		if t.server != builtin {
			name = Prefix + "writes-" + slug(t.server) + "-" + slug(t.tool)
		}
		s.Rules = append(s.Rules, name)
		cs := make([]string, len(conds))
		for i, c := range conds {
			cs[i] = fmt.Sprintf(c, t.arg)
		}
		fmt.Fprintf(&b, "  - name: %s\n    match: { server: %s, tool: %s }\n    when:\n      - %s\n    action: ask\n",
			name, q(t.server), q(t.tool), strings.Join(cs, "\n      - "))
	}
	s.YAML = b.String()
	var notes []string
	if dropped > 0 {
		notes = append(notes, fmt.Sprintf("%s more left out will be asked about.", n(dropped, "folder")))
	}
	if l.writesNoArgs > 0 {
		notes = append(notes, fmt.Sprintf("%s had no recorded arguments and taught nothing.", n(l.writesNoArgs, "write")))
	}
	if l.writesRel > 0 {
		notes = append(notes, fmt.Sprintf("%s used a relative path and taught nothing.", n(l.writesRel, "write")))
	}
	notes = append(notes, "Shell commands that write files (Bash) are not covered.")
	s.Note = strings.Join(notes, " ")
	return s, ""
}

// folders reduces the written files to a few folders: each file's folder
// (or project, with Options.Root); folders
// that share a parent deep enough are merged into it.
func (l *learner) folders() []Item {
	count := counter{}
	for f, n := range l.writeFiles {
		dir := filepath.Dir(f)
		if l.o.Root != nil {
			if r := l.o.Root(dir); r != "" {
				dir = r
			}
		}
		count[dir] += n
	}
	dirs, _ := count.items(0)
	sort.Slice(dirs, func(i, j int) bool { return dirs[i].Value < dirs[j].Value })
	for merged := true; merged; {
		merged = false
	outer:
		for i := 0; i < len(dirs); i++ {
			for j := i + 1; j < len(dirs); j++ {
				a, b := dirs[i].Value, dirs[j].Value
				if policy.PathUnder(b, a) {
					dirs[i].Calls += dirs[j].Calls
					dirs = append(dirs[:j], dirs[j+1:]...)
					merged = true
					break outer
				}
				if p := commonDir(a, b); p != "" && depth(p) >= l.minDepth(p) {
					dirs[i] = Item{p, dirs[i].Calls + dirs[j].Calls}
					dirs = append(dirs[:j], dirs[j+1:]...)
					merged = true
					break outer
				}
			}
		}
	}
	sort.Slice(dirs, func(i, j int) bool {
		if dirs[i].Calls != dirs[j].Calls {
			return dirs[i].Calls > dirs[j].Calls
		}
		return dirs[i].Value < dirs[j].Value
	})
	return dirs
}

// minDepth is how deep a merged folder must be: two levels inside the home
// folder (~/code/project), three elsewhere (/private/tmp/x).
func (l *learner) minDepth(p string) int {
	if l.o.Home != "" && policy.PathUnder(p, l.o.Home) {
		return depth(l.o.Home) + 2
	}
	return 3
}

func depth(p string) int {
	p = filepath.ToSlash(filepath.Clean(p))
	if p == "/" {
		return 0
	}
	return strings.Count(strings.TrimSuffix(p, "/"), "/")
}

func commonDir(a, b string) string {
	as := strings.Split(filepath.ToSlash(filepath.Clean(a)), "/")
	bs := strings.Split(filepath.ToSlash(filepath.Clean(b)), "/")
	n := 0
	for n < len(as) && n < len(bs) && as[n] == bs[n] {
		n++
	}
	if n <= 1 {
		return ""
	}
	return filepath.FromSlash(strings.Join(as[:n], "/"))
}

func (l *learner) tilde(p string) string {
	if l.o.Home != "" && p != l.o.Home && policy.PathUnder(p, l.o.Home) {
		if rel, err := filepath.Rel(l.o.Home, p); err == nil {
			return "~/" + filepath.ToSlash(rel)
		}
	}
	return p
}

// ---- tools of MCP servers and connectors ----

func (l *learner) tools() (*Suggestion, string) {
	if len(l.serverTools) == 0 {
		return nil, ""
	}
	servers := make([]string, 0, len(l.serverTools))
	for s := range l.serverTools {
		servers = append(servers, s)
	}
	sort.Strings(servers)
	s := &Suggestion{ID: Tools, Title: "Use only the tools seen of each MCP server and connector",
		Why: fmt.Sprintf("Calls used tools of %s (MCP servers and connectors). Any other tool of those servers will ask first; tools of a new server are not affected.", n(len(servers), "server"))}
	var b strings.Builder
	b.WriteString("  # Learned: the tools used of each MCP server and connector.\n")
	var dropped int
	for _, srv := range servers {
		items, d := l.serverTools[srv].items(maxTools)
		dropped += d
		for _, it := range items {
			name := Prefix + "tools-" + slug(srv) + "-" + slug(it.Value)
			s.Rules = append(s.Rules, name)
			s.Evidence = append(s.Evidence, Item{srv + " · " + it.Value, it.Calls})
			fmt.Fprintf(&b, "  - name: %s\n    match: { server: %s, tool: %s }\n    action: allow\n", name, q(srv), q(it.Value))
		}
		name := Prefix + "tools-" + slug(srv) + "-other"
		s.Rules = append(s.Rules, name)
		fmt.Fprintf(&b, "  - name: %s\n    match: { server: %s, tool: \"*\" }\n    action: ask\n", name, q(srv))
	}
	s.YAML = b.String()
	if dropped > 0 {
		s.Note = fmt.Sprintf("%s left out (less used) will be asked about.", n(dropped, "tool"))
	}
	return s, ""
}

// ---- models ----

func (l *learner) models() (*Suggestion, string) {
	if len(l.modelCalls) == 0 {
		return nil, ""
	}
	providers := make([]string, 0, len(l.modelCalls))
	for p := range l.modelCalls {
		providers = append(providers, p)
	}
	sort.Strings(providers)
	s := &Suggestion{ID: Models, Title: "Call only the models seen",
		Why: "Requests through the LLM proxy used these models. Another model of the same provider will ask first."}
	var b strings.Builder
	b.WriteString("  # Learned: the models used through the LLM proxy.\n")
	for _, p := range providers {
		items, _ := l.modelCalls[p].items(0)
		for _, it := range items {
			name := Prefix + "models-" + slug(p) + "-" + slug(it.Value)
			s.Rules = append(s.Rules, name)
			s.Evidence = append(s.Evidence, Item{p + " · " + it.Value, it.Calls})
			fmt.Fprintf(&b, "  - name: %s\n    match: { provider: %s, model: %s }\n    action: allow\n", name, q(p), q(it.Value))
		}
		name := Prefix + "models-" + slug(p) + "-other"
		s.Rules = append(s.Rules, name)
		fmt.Fprintf(&b, "  - name: %s\n    match: { provider: %s, model: \"*\" }\n    action: ask\n", name, q(p))
	}
	s.YAML = b.String()
	return s, ""
}

// q quotes s for YAML (a JSON string is a YAML double-quoted scalar).
func q(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

// slug makes a rule name part: lower case, a-z 0-9 and dashes.
func slug(s string) string {
	s = strings.Trim(slugRe.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if s == "" {
		return "x"
	}
	return s
}
