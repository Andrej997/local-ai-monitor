// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package suggest

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

// home is the real one: "~" in a rule expands to it.
var home = func() string { h, _ := os.UserHomeDir(); return h }()

func call(kind, server, tool, input string, attrs map[string]string) sqlite.CallRow {
	return sqlite.CallRow{Row: sqlite.Row{Span: event.Span{Kind: kind, Server: server, Tool: tool,
		Status: event.StatusOK, Attrs: attrs}}, Input: input}
}

func dest(h string) map[string]string { return map[string]string{"dest": h} }

func noRoot(string) string { return "" }

func build(t *testing.T, calls []sqlite.CallRow, p *policy.Policy) *Report {
	t.Helper()
	rep := FromCalls(calls, false, Options{Home: home, Root: noRoot, Policy: p})
	if _, err := Rules(rep.YAML()); err != nil {
		t.Fatalf("learned rules do not parse: %v\n%s", err, rep.YAML())
	}
	return rep
}

func find(rep *Report, id string) *Suggestion {
	for i := range rep.Suggestions {
		if rep.Suggestions[i].ID == id {
			return &rep.Suggestions[i]
		}
	}
	return nil
}

func TestHosts(t *testing.T) {
	calls := []sqlite.CallRow{
		call("tool.call", builtin, "WebFetch", "", dest("github.com")),
		call("tool.call", builtin, "Bash", "", dest("api.github.com,raw.githubusercontent.com")),
		call("tool.call", builtin, "Bash", "", dest("a.npmjs.org")),
		call("tool.call", builtin, "Bash", "", dest("b.npmjs.org")),
		call("tool.call", builtin, "Bash", "", dest("c.npmjs.org,?")),
		call("tool.call", builtin, "Bash", "", dest("v0.2.0,www.x.*,evil.example,a.test,example.com,www.example.org")), // not hosts
		call("tool.call", builtin, "Bash", "", dest("a.co.uk")),
		call("tool.call", builtin, "Bash", "", dest("b.co.uk")),
		call("tool.call", builtin, "Bash", "", dest("c.co.uk")),
		call("tool.call", builtin, "Bash", "", dest("93.184.215.14")),
	}
	blocked := call("tool.call", builtin, "Bash", "", dest("blocked.com"))
	blocked.Status = event.StatusBlocked
	calls = append(calls, blocked)

	s := find(build(t, calls, nil), Hosts)
	if s == nil {
		t.Fatal("no hosts suggestion")
	}
	for _, want := range []string{`"github.com"`, `"api.github.com"`, `"*.npmjs.org"`, `"a.co.uk"`, `"93.184.215.14"`} {
		if !strings.Contains(s.YAML, want) {
			t.Errorf("missing %s in\n%s", want, s.YAML)
		}
	}
	for _, bad := range []string{"v0.2.0", "www.x", "example", "a.test", "blocked.com", "a.npmjs.org", "*.co.uk"} {
		if strings.Contains(s.YAML, bad) {
			t.Errorf("%s should not be listed:\n%s", bad, s.YAML)
		}
	}
	if !strings.Contains(s.Note, "1 call sent data to a destination") {
		t.Errorf("note = %q", s.Note)
	}

	rules, _ := Rules(s.YAML)
	p := &policy.Policy{Version: 1, Mode: policy.ModeEnforce, Default: policy.ActionAllow, Rules: rules}
	decide := func(tool string, args map[string]any) policy.Action {
		return p.Evaluate(policy.Request{Kind: policy.KindTool, Server: builtin, Tool: tool, Args: args}).Action
	}
	if a := decide("WebFetch", map[string]any{"url": "https://x.npmjs.org/p"}); a != policy.ActionAllow {
		t.Errorf("known host: %s", a)
	}
	if a := decide("WebFetch", map[string]any{"url": "https://paste.evil.com/p"}); a != policy.ActionAsk {
		t.Errorf("new host: %s", a)
	}
	if a := decide("Read", map[string]any{"file_path": "/etc/hosts"}); a != policy.ActionAllow {
		t.Errorf("no egress: %s", a)
	}
}

func TestWrites(t *testing.T) {
	w := func(tool, path string) sqlite.CallRow {
		return call("tool.call", builtin, tool, fmt.Sprintf(`{"file_path":%q,"content":"x"}`, path), nil)
	}
	calls := []sqlite.CallRow{
		w("Write", home+"/code/app/main.go"),
		w("Edit", home+"/code/app/internal/x.go"),
		w("Write", home+"/code/app/docs/a.md"),
		w("Write", home+"/notes/today.md"),
		w("Write", "/private/tmp/claude/s/1/out.txt"),
		w("Write", "/private/tmp/claude/s/2/out.txt"),
		w("Write", "relative.txt"),
		call("tool.call", builtin, "Write", "", nil), // no arguments stored
		call("mcp.tool_call", "fs", "write_file", `{"path":"/srv/data/f.json"}`, nil),
	}
	s := find(build(t, calls, nil), Writes)
	if s == nil {
		t.Fatal("no writes suggestion")
	}
	for _, want := range []string{`"~/code/app"`, `"~/notes"`, `"/private/tmp/claude/s"`, `"/srv/data"`,
		"learned-writes-write", "learned-writes-edit", "learned-writes-fs-write-file", "arg: path"} {
		if !strings.Contains(s.YAML, want) {
			t.Errorf("missing %s in\n%s", want, s.YAML)
		}
	}
	if strings.Contains(s.YAML, `"~/code"`) || strings.Contains(s.YAML, `"~"`) {
		t.Errorf("folders too broad:\n%s", s.YAML)
	}
	for _, want := range []string{"1 write had no recorded arguments", "1 write used a relative path", "Bash"} {
		if !strings.Contains(s.Note, want) {
			t.Errorf("note %q lacks %q", s.Note, want)
		}
	}

	rules, _ := Rules(s.YAML)
	p := &policy.Policy{Version: 1, Mode: policy.ModeEnforce, Default: policy.ActionAllow, Rules: rules}
	decide := func(path string) policy.Action {
		return p.Evaluate(policy.Request{Kind: policy.KindTool, Server: builtin, Tool: "Write",
			Args: map[string]any{"file_path": path}}).Action
	}
	if a := decide(home + "/code/app/new/file.go"); a != policy.ActionAllow {
		t.Errorf("inside: %s", a)
	}
	if a := decide(home + "/.zshrc"); a != policy.ActionAsk {
		t.Errorf("outside: %s", a)
	}
}

func TestWritesWithoutArguments(t *testing.T) {
	rep := build(t, []sqlite.CallRow{call("tool.call", builtin, "Write", "", nil)}, nil)
	if find(rep, Writes) != nil {
		t.Fatal("writes suggested without paths")
	}
	if !strings.Contains(strings.Join(rep.Notes, " "), "capture.tools") {
		t.Errorf("notes = %q", rep.Notes)
	}
}

func TestGitRootFolders(t *testing.T) {
	root := func(dir string) string {
		if strings.HasPrefix(dir, home+"/code/app") {
			return home + "/code/app"
		}
		return ""
	}
	calls := []sqlite.CallRow{
		call("tool.call", builtin, "Write", `{"file_path":"`+home+`/code/app/a/b/c.go"}`, nil),
	}
	rep := FromCalls(calls, false, Options{Home: home, Root: root})
	if s := find(rep, Writes); s == nil || !strings.Contains(s.YAML, `"~/code/app"`) {
		t.Fatalf("project root not used: %+v", rep)
	}
}

func TestToolsAndModels(t *testing.T) {
	calls := []sqlite.CallRow{
		call("mcp.tool_call", "claude_ai_Gmail", "search_threads", "", nil),
		call("mcp.tool_call", "claude_ai_Gmail", "search_threads", "", nil),
		call("mcp.tool_call", "claude_ai_Gmail", "get_thread", "", nil),
		call("tool.call", builtin, "Bash", "", nil), // built-in tools are not learned
		{Row: sqlite.Row{Span: event.Span{Kind: "llm.chat", Status: event.StatusOK, Provider: "anthropic", Model: "claude-sonnet-5-5"}}},
	}
	rep := build(t, calls, nil)
	tools, models := find(rep, Tools), find(rep, Models)
	if tools == nil || models == nil {
		t.Fatalf("suggestions: %+v", rep.Suggestions)
	}
	if strings.Contains(tools.YAML, "Bash") {
		t.Errorf("built-in tool learned:\n%s", tools.YAML)
	}
	rules, _ := Rules(rep.YAML())
	p := &policy.Policy{Version: 1, Mode: policy.ModeEnforce, Default: policy.ActionAllow, Rules: rules}
	tool := func(server, name string) policy.Action {
		return p.Evaluate(policy.Request{Kind: policy.KindTool, Server: server, Tool: name}).Action
	}
	if a := tool("claude_ai_Gmail", "get_thread"); a != policy.ActionAllow {
		t.Errorf("seen tool: %s", a)
	}
	if a := tool("claude_ai_Gmail", "send_message"); a != policy.ActionAsk {
		t.Errorf("unseen tool: %s", a)
	}
	if a := tool("claude_ai_Calendar", "list_events"); a != policy.ActionAllow {
		t.Errorf("new server: %s", a)
	}
	llm := func(model string) policy.Action {
		return p.Evaluate(policy.Request{Kind: policy.KindLLM, Provider: "anthropic", Model: model}).Action
	}
	if a := llm("claude-sonnet-5-5"); a != policy.ActionAllow {
		t.Errorf("seen model: %s", a)
	}
	if a := llm("claude-opus-5-5"); a != policy.ActionAsk {
		t.Errorf("unseen model: %s", a)
	}
}

func TestPolicyGuards(t *testing.T) {
	calls := []sqlite.CallRow{call("tool.call", builtin, "WebFetch", "", dest("github.com"))}
	deny := &policy.Policy{Version: 1, Default: policy.ActionDeny}
	if rep := build(t, calls, deny); len(rep.Suggestions) != 0 || len(rep.Notes) == 0 {
		t.Errorf("default deny: %+v", rep)
	}
	learned := &policy.Policy{Version: 1, Default: policy.ActionAllow, Rules: []policy.Rule{{Name: "learned-hosts"}}}
	if rep := build(t, calls, learned); find(rep, Hosts) != nil {
		t.Errorf("hosts learned twice: %+v", rep)
	}
	rep := FromCalls(calls, false, Options{Home: home, Root: noRoot, Only: map[string]bool{Models: true}})
	if len(rep.Suggestions) != 0 {
		t.Errorf("only models: %+v", rep.Suggestions)
	}
}

const frag = "  # Learned.\n  - name: learned-x\n    match: { tool: \"*\" }\n    action: ask\n"

func TestAppend(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"empty file", "", "mode: dry-run"},
		{"rules last", "version: 1\nrules:\n  - name: a\n    match: { tool: x }\n    action: deny\n  # - name: off\n",
			"  # - name: off\n\n  # Learned.\n  - name: learned-x\n"},
		{"no indent", "version: 1\nrules:\n- name: a\n  match: { tool: x }\n  action: deny\n", "\n# Learned.\n- name: learned-x\n  match:"},
		{"key after", "version: 1\nrules:\n  - name: a\n    match: { tool: x }\n    action: deny\n\n# the default\ndefault: allow\n",
			"    action: deny\n\n  # Learned.\n  - name: learned-x\n    match: { tool: \"*\" }\n    action: ask\n\n# the default\ndefault: allow\n"},
		{"no rules", "version: 1\nmode: enforce", "mode: enforce\n\nrules:\n  # Learned."},
		{"empty rules", "version: 1\nrules:\n", "rules:\n  # Learned."},
	}
	for _, c := range cases {
		out, err := Append(c.in, frag)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if !strings.Contains(out, c.want) {
			t.Errorf("%s: missing %q in\n%s", c.name, c.want, out)
		}
		p, err := policy.Parse([]byte(out))
		if err != nil || p.Rules[len(p.Rules)-1].Name != "learned-x" {
			t.Errorf("%s: learned rule not last (%v)\n%s", c.name, err, out)
		}
	}
	if _, err := Append("version: 1\nrules: [ {name: a, match: {tool: x}, action: deny} ]\n", frag); err != ErrLayout {
		t.Errorf("flow list: %v", err)
	}
	if _, err := Append("version: 1\nrules:\n  - action: nope\n", frag); err == nil {
		t.Error("invalid policy accepted")
	}
}

func TestCheck(t *testing.T) {
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	base := time.Now().Add(-time.Hour)
	var spans []*event.Span
	for i, h := range []string{"github.com", "github.com", "?"} {
		spans = append(spans, &event.Span{TenantID: event.DefaultTenant, TraceID: "t", SpanID: fmt.Sprint(i),
			Kind: "tool.call", Start: base.Add(time.Duration(i) * time.Minute), Status: event.StatusOK,
			Server: builtin, Tool: "Bash", Attrs: dest(h),
			Content: &event.Content{Input: `{"command":"curl https://` + map[bool]string{true: "$HOST", false: h}[h == "?"] + `/x"}`}})
	}
	if err := st.Insert(ctx, spans); err != nil {
		t.Fatal(err)
	}
	since := base.Add(-time.Minute)
	rep, err := Build(ctx, st, Options{Since: since, Home: home, Root: noRoot})
	if err != nil {
		t.Fatal(err)
	}
	sim, err := Check(ctx, st, nil, rep, since, 10)
	if err != nil {
		t.Fatal(err)
	}
	s := find(rep, Hosts)
	if s == nil || s.Asks != 1 || rep.Asks != 1 || sim.NewlyAsked != 1 || len(sim.Examples) != 1 {
		t.Fatalf("asks = %+v, report %d, newly asked = %d", s, rep.Asks, sim.NewlyAsked)
	}
}
