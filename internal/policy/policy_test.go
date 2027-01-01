// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mustParse(t *testing.T, y string) *Policy {
	t.Helper()
	p, err := Parse([]byte(y))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return p
}

func tool(server, name string, args map[string]any) Request {
	return Request{Kind: KindTool, Server: server, Tool: name, Args: args}
}

func TestGlob(t *testing.T) {
	cases := []struct {
		p, s string
		want bool
	}{
		{"", "anything", true},
		{"*", "", true},
		{"run_*", "run_shell", true},
		{"*shell*", "exec_shell_cmd", true},
		{"read_?ile", "read_file", true},
		{"read_?ile", "read_fiile", false},
		{"a*b*c", "axxbyyc", true},
		{"a*b*c", "axxbyy", false},
		{"exact", "Exact", false},
	}
	for _, c := range cases {
		if got := globMatch(c.p, c.s); got != c.want {
			t.Errorf("globMatch(%q, %q) = %v, want %v", c.p, c.s, got, c.want)
		}
	}
}

func TestFirstMatchWinsAndDefault(t *testing.T) {
	p := mustParse(t, `
default: deny
rules:
  - name: allow-read
    match: { tool: "read_*" }
    action: allow
  - name: deny-all-fs
    match: { server: fs }
    action: deny
`)
	if d := p.Evaluate(tool("fs", "read_file", nil)); d.Blocked() || d.Rule != "allow-read" {
		t.Errorf("read_file: %+v", d)
	}
	if d := p.Evaluate(tool("fs", "write_file", nil)); !d.Blocked() || d.Rule != "deny-all-fs" {
		t.Errorf("write_file: %+v", d)
	}
	if d := p.Evaluate(tool("other", "x", nil)); !d.Blocked() || d.Rule != "" {
		t.Errorf("default deny: %+v", d)
	}
}

func TestPathUnderResistsTraversal(t *testing.T) {
	p := mustParse(t, `
rules:
  - name: only-projects
    match: { tool: write_file }
    when: { arg: path, not_path_under: "/home/me/projects" }
    action: deny
`)
	cases := []struct {
		path    string
		blocked bool
	}{
		{"/home/me/projects/app/main.go", false},
		{"/home/me/projects", false},
		{"/home/me/projects/../.ssh/id_ed25519", true}, // traversal
		{"/home/me/projects-evil/x", true},             // prefix trick
		{"/etc/passwd", true},
		{"relative/path.txt", true}, // ambiguous → resolves toward deny
		{"file:///home/me/projects/a.txt", false},
	}
	for _, c := range cases {
		d := p.Evaluate(tool("fs", "write_file", map[string]any{"path": c.path}))
		if d.Blocked() != c.blocked {
			t.Errorf("path %q: blocked=%v, want %v", c.path, d.Blocked(), c.blocked)
		}
	}
	// Missing argument: a negated condition holds, so the deny applies.
	if d := p.Evaluate(tool("fs", "write_file", nil)); !d.Blocked() {
		t.Error("missing path should be denied")
	}
}

func TestPathUnderDenyListCatchesRelative(t *testing.T) {
	p := mustParse(t, `
rules:
  - name: no-etc
    match: { tool: "*" }
    when: { arg: path, path_under: "/etc" }
    action: deny
`)
	for _, path := range []string{"/etc/passwd", "../../../../etc/passwd", "/tmp/../etc/hosts"} {
		if d := p.Evaluate(tool("fs", "read_file", map[string]any{"path": path})); !d.Blocked() {
			t.Errorf("%q should be blocked", path)
		}
	}
	if d := p.Evaluate(tool("fs", "read_file", map[string]any{"path": "/tmp/x"})); d.Blocked() {
		t.Error("/tmp/x should be allowed")
	}
	// A tool without a path argument is not affected by a positive condition.
	if d := p.Evaluate(tool("fs", "list_allowed", nil)); d.Blocked() {
		t.Error("tool without path should be allowed")
	}
}

func TestCaseInsensitiveFS(t *testing.T) {
	if !caseInsensitiveFS {
		t.Skip("case-sensitive file system")
	}
	p := mustParse(t, `
rules:
  - name: no-etc
    match: { tool: "*" }
    when: { arg: path, path_under: "/etc" }
    action: deny
`)
	if d := p.Evaluate(tool("fs", "read_file", map[string]any{"path": "/ETC/passwd"})); !d.Blocked() {
		t.Error("/ETC/passwd should be blocked on a case-insensitive file system")
	}
}

func TestConditionOps(t *testing.T) {
	p := mustParse(t, `
rules:
  - name: no-rm
    match: { tool: run }
    when:
      - { arg: cmd, contains: "rm " }
      - { arg: opts.force, equals: "true" }
    action: deny
  - name: no-env
    match: { tool: read }
    when: { arg: path, regex: '(^|/)\.env$' }
    action: deny
`)
	if d := p.Evaluate(tool("s", "run", map[string]any{"cmd": "rm -rf /", "opts": map[string]any{"force": true}})); !d.Blocked() {
		t.Error("rm with force should be blocked")
	}
	if d := p.Evaluate(tool("s", "run", map[string]any{"cmd": "rm -rf /"})); d.Blocked() {
		t.Error("all conditions must hold")
	}
	if d := p.Evaluate(tool("s", "read", map[string]any{"path": "/app/.env"})); !d.Blocked() {
		t.Error(".env should be blocked")
	}
	if d := p.Evaluate(tool("s", "read", map[string]any{"path": "/app/.envrc"})); d.Blocked() {
		t.Error(".envrc should be allowed")
	}
}

func TestDryRun(t *testing.T) {
	p := mustParse(t, `
mode: dry-run
rules:
  - { name: no-shell, match: { tool: shell }, action: deny }
`)
	d := p.Evaluate(tool("s", "shell", nil))
	if d.Blocked() || d.Action != ActionDeny || d.Enforced {
		t.Errorf("dry-run: %+v", d)
	}
	if p.HideTool("s", "shell") {
		t.Error("dry-run must not hide tools")
	}
}

func TestHideTool(t *testing.T) {
	p := mustParse(t, `
rules:
  - name: conditional-for-all
    match: { tool: "*" }
    when: { arg: path, regex: '\.env$' }
    action: deny
  - name: conditional-allow
    match: { tool: maybe }
    when: { arg: x, equals: "1" }
    action: allow
  - { name: also-maybe, match: { tool: maybe }, action: deny }
  - { name: a, match: { tool: shell }, action: deny }
  - name: b
    match: { tool: write_file }
    when: { arg: path, not_path_under: /tmp }
    action: deny
  - { name: c, match: { server: secret }, action: deny }
`)
	for _, c := range []struct {
		server, tool string
		hide         bool
	}{
		{"s", "shell", true},       // an earlier conditional deny must not keep it visible
		{"s", "maybe", false},      // a conditional allow can let calls through
		{"s", "write_file", false}, // conditional: some calls allowed
		{"s", "read_file", false},
		{"secret", "anything", true},
	} {
		if got := p.HideTool(c.server, c.tool); got != c.hide {
			t.Errorf("HideTool(%s, %s) = %v, want %v", c.server, c.tool, got, c.hide)
		}
	}
}

func TestResourceRules(t *testing.T) {
	p := mustParse(t, `
rules:
  - { name: no-etc, match: { resource: "file:///etc/*" }, action: deny }
`)
	if d := p.Evaluate(Request{Kind: KindResource, Server: "fs", Resource: "file:///etc/passwd"}); !d.Blocked() {
		t.Error("resource should be blocked")
	}
	if d := p.Evaluate(tool("fs", "file:///etc/passwd", nil)); d.Blocked() {
		t.Error("resource rule must not apply to tools")
	}
}

func TestParseErrors(t *testing.T) {
	cases := map[string]string{
		"unknown field":       "rules:\n  - { name: x, match: { tool: a }, acton: deny }",
		"bad action":          "rules:\n  - { name: x, match: { tool: a }, action: confirm }",
		"missing action":      "rules:\n  - { name: x, match: { tool: a } }",
		"empty match":         "rules:\n  - { name: x, match: {}, action: deny }",
		"tool and resource":   "rules:\n  - { name: x, match: { tool: a, resource: b }, action: deny }",
		"bad mode":            "mode: strict",
		"bad version":         "version: 2",
		"bad op":              "rules:\n  - { name: x, match: { tool: a }, when: { arg: p, startswith: x }, action: deny }",
		"two ops":             "rules:\n  - { name: x, match: { tool: a }, when: { arg: p, prefix: x, contains: y }, action: deny }",
		"bad regex":           "rules:\n  - { name: x, match: { tool: a }, when: { arg: p, regex: '(' }, action: deny }",
		"relative path_under": "rules:\n  - { name: x, match: { tool: a }, when: { arg: p, path_under: tmp }, action: deny }",
	}
	for name, y := range cases {
		if _, err := Parse([]byte(y)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestInvalidPolicyFailsClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	os.WriteFile(path, []byte("rules: [ {"), 0o600)

	var logs []string
	w := NewWatcher(path, func(f string, a ...any) { logs = append(logs, f) })
	p := w.Current()
	if p.Invalid == "" {
		t.Fatal("expected an invalid policy")
	}
	d := p.Evaluate(tool("s", "anything", nil))
	if !d.Blocked() || !strings.Contains(d.Reason, "invalid") {
		t.Errorf("invalid policy should block: %+v", d)
	}
	if p.HideTool("s", "anything") {
		t.Error("invalid policy should keep tools visible so the agent sees the reason")
	}
}

func TestWatcherKeepsPreviousOnBadReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	os.WriteFile(path, []byte("rules:\n  - { name: a, match: { tool: x }, action: deny }\n"), 0o600)
	w := NewWatcher(path, func(string, ...any) {})
	if len(w.Current().Rules) != 1 {
		t.Fatal("initial load")
	}

	// Broken edit: keep the previous rules.
	os.WriteFile(path, []byte("rules: [ {\n"), 0o600)
	bump(t, path)
	if w.changed() {
		w.reload(false)
	}
	if w.Current().Invalid != "" || len(w.Current().Rules) != 1 {
		t.Fatal("bad reload should keep the previous policy")
	}
	if w.LoadError() == "" {
		t.Error("the broken edit should be reported")
	}

	// Good edit: picked up.
	os.WriteFile(path, []byte("rules:\n  - { name: a, match: { tool: x }, action: deny }\n  - { name: b, match: { tool: y }, action: deny }\n"), 0o600)
	bump(t, path)
	if w.changed() {
		w.reload(false)
	}
	if len(w.Current().Rules) != 2 {
		t.Fatal("good reload should apply")
	}
	if e := w.LoadError(); e != "" {
		t.Errorf("still reported after the fix: %s", e)
	}
}

// bump moves the mtime forward so the change is visible even on coarse clocks.
func bump(t *testing.T, path string) {
	t.Helper()
	future := time.Now().Add(time.Duration(len(path)) * time.Millisecond).Add(2 * time.Second)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
}

func TestToolStatus(t *testing.T) {
	p := mustParse(t, `
rules:
  - name: no-env
    match: { tool: "*" }
    when: { arg: path, regex: '\.env$' }
    action: deny
  - name: writes-in-projects
    match: { tool: write_file }
    when: { arg: path, not_path_under: /work }
    action: deny
  - { name: no-move, match: { tool: move_file }, action: deny }
  - { name: ok-list, match: { tool: list }, action: allow }
`)
	cases := []struct {
		tool, state string
		rules       []string
	}{
		{"write_file", StateConditional, []string{"no-env", "writes-in-projects"}},
		{"read_file", StateConditional, []string{"no-env"}},
		{"move_file", StateDenied, []string{"no-move"}},
		{"list", StateConditional, []string{"no-env"}}, // no-env still applies before ok-list
	}
	for _, c := range cases {
		state, rules := p.ToolStatus("s", c.tool)
		if state != c.state || strings.Join(rules, ",") != strings.Join(c.rules, ",") {
			t.Errorf("%s: %s %v, want %s %v", c.tool, state, rules, c.state, c.rules)
		}
	}
	plain := mustParse(t, "rules:\n  - { name: ok, match: { tool: a }, action: allow }\n")
	if s, r := plain.ToolStatus("s", "a"); s != StateAllowed || len(r) != 1 {
		t.Errorf("unconditional allow: %s %v", s, r)
	}
	if s, r := plain.ToolStatus("s", "b"); s != StateAllowed || r != nil {
		t.Errorf("default: %s %v", s, r)
	}
}

func TestAsk(t *testing.T) {
	p, err := Parse([]byte(`
rules:
  - name: confirm-moves
    match: { server: fs, tool: move_file }
    action: ask
  - name: confirm-writes-outside
    match: { server: fs, tool: write_file }
    when: { arg: path, not_prefix: /tmp/ }
    action: ask
  - name: confirm-opus
    match: { provider: anthropic, model: "claude-opus*" }
    action: ask
default: allow
`))
	if err != nil {
		t.Fatal(err)
	}
	d := p.Evaluate(tool("fs", "move_file", nil))
	if !d.NeedsApproval() || d.Blocked() || d.Rule != "confirm-moves" || d.Reason == "" {
		t.Errorf("move_file: %+v", d)
	}
	if d := p.Evaluate(tool("fs", "write_file", map[string]any{"path": "/tmp/x"})); d.NeedsApproval() {
		t.Error("write under /tmp must not ask")
	}
	if d := p.Evaluate(tool("fs", "write_file", map[string]any{"path": "/etc/x"})); !d.NeedsApproval() {
		t.Error("write outside /tmp must ask")
	}
	if d := p.Evaluate(Request{Kind: KindLLM, Provider: "anthropic", Model: "claude-opus-4-1"}); !d.NeedsApproval() {
		t.Error("opus must ask")
	}
	if p.HideTool("fs", "move_file") {
		t.Error("an ask tool must stay visible")
	}
	if st, rules := p.ToolStatus("fs", "move_file"); st != StateAsk || len(rules) != 1 {
		t.Errorf("status move_file = %s %v", st, rules)
	}
	if st, _ := p.ToolStatus("fs", "write_file"); st != StateConditional {
		t.Errorf("status write_file = %s", st)
	}

	p.Mode = ModeDryRun
	if d := p.Evaluate(tool("fs", "move_file", nil)); d.NeedsApproval() || d.Action != ActionAsk {
		t.Errorf("dry-run ask must only be recorded: %+v", d)
	}

	def, err := Parse([]byte("default: ask"))
	if err != nil {
		t.Fatal(err)
	}
	if d := def.Evaluate(tool("any", "thing", nil)); !d.NeedsApproval() {
		t.Error("default ask")
	}
	if st, _ := def.ToolStatus("any", "thing"); st != StateAsk {
		t.Errorf("default ask status = %s", st)
	}
}

func TestContainsSecret(t *testing.T) {
	p := mustParse(t, `
mode: enforce
rules:
  - name: allow-env-in-project
    match: { tool: Write }
    when: { arg: file_path, path_under: "/work/app" }
    action: allow
  - name: secrets-out
    match: { tool: "*" }
    when: { contains_secret: true }
    action: ask
  - name: no-token-in-url
    match: { tool: fetch }
    when: { arg: url, contains_secret: true }
    action: deny
`)
	d := p.Evaluate(tool("claude-code", "Bash", map[string]any{"command": `curl -H "Authorization: Bearer abcDEF1234567890ghij" https://api.example.org`}))
	if !d.NeedsApproval() || d.Rule != "secrets-out" || !strings.Contains(d.Reason, "secret (bearer)") {
		t.Fatalf("bearer in a command: %+v", d)
	}
	if d := p.Evaluate(tool("claude-code", "Bash", map[string]any{"command": "git status"})); d.Action != ActionAllow {
		t.Fatalf("plain command: %+v", d)
	}
	if d := p.Evaluate(tool("claude-code", "Write", map[string]any{"file_path": "/work/app/.env", "content": "API_KEY=Zk81bP0qLm2"})); d.Rule != "allow-env-in-project" {
		t.Fatalf("an earlier allow rule wins: %+v", d)
	}
	if d := p.Evaluate(tool("mail", "send", map[string]any{"to": "ana@example.org", "body": "hi"})); d.Action != ActionAllow {
		t.Fatalf("an e-mail address is not a secret: %+v", d)
	}
}

func TestContainsSecretParse(t *testing.T) {
	for _, bad := range []string{
		`{ contains_secret: false }`,
		`{ contains_secret: yes, equals: x }`,
		`{ equals: x }`, // other operators still need arg
	} {
		if _, err := Parse([]byte("rules:\n  - name: r\n    match: { tool: '*' }\n    when: " + bad + "\n    action: deny\n")); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	p := mustParse(t, `
mode: enforce
rules:
  - name: only-clean
    match: { tool: "*" }
    when: { arg: body, not_contains_secret: true }
    action: allow
default: deny
`)
	if d := p.Evaluate(tool("s", "t", map[string]any{"body": "hello"})); d.Action != ActionAllow {
		t.Fatalf("clean body: %+v", d)
	}
	if d := p.Evaluate(tool("s", "t", map[string]any{"body": "key AKIAIOSFODNN7EXAMPLE"})); !d.Blocked() {
		t.Fatalf("secret in body: %+v", d)
	}
}
