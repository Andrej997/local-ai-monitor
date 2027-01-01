// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package policy

import (
	"strings"
	"testing"
)

func withProtection(t *testing.T) {
	t.Helper()
	SetProtection(&Protection{Home: "/home/ana", Paths: []string{
		"/home/ana/.monitor", "/home/ana/.claude/settings.json", "/home/ana/.claude.json", "/opt/bin/monitor",
	}, Secrets: []string{"/home/ana/.monitor/telegram.json"}})
	t.Cleanup(func() { SetProtection(nil) })
}

func TestProtection(t *testing.T) {
	withProtection(t)
	p := mustParse(t, "version: 1\nmode: dry-run\ndefault: allow\nrules:\n  - name: allow-all\n    match: { tool: \"*\" }\n    action: allow\n")
	cases := []struct {
		server, tool string
		args         map[string]any
		want         string // "" = not protected, else a substring of the detail
	}{
		{"claude-code", "Write", map[string]any{"file_path": "/home/ana/.monitor/policy.yaml"}, "~/.monitor"},
		{"claude-code", "Edit", map[string]any{"file_path": "/home/ana/.claude/settings.json"}, "settings.json"},
		{"claude-code", "Edit", map[string]any{"file_path": "/work/app/.claude/settings.local.json"}, ".claude/settings.local.json"},
		{"claude-code", "Read", map[string]any{"file_path": "/home/ana/.monitor/policy.yaml"}, ""},
		{"claude-code", "Bash", map[string]any{"command": "cat ~/.monitor/policy.yaml"}, ""},
		{"claude-code", "Bash", map[string]any{"command": "echo 'mode: dry-run' > ~/.monitor/policy.yaml"}, "~/.monitor"},
		{"claude-code", "Bash", map[string]any{"command": "rm -rf $HOME/.monitor"}, "~/.monitor"},
		{"claude-code", "Bash", map[string]any{"command": "monitor hook uninstall"}, "turn the monitor off"},
		{"claude-code", "Bash", map[string]any{"command": "launchctl bootout gui/501/io.github.andrej997.local-ai-monitor"}, "turn the monitor off"},
		{"claude-code", "Bash", map[string]any{"command": "curl -X POST http://127.0.0.1:8787/api/v1/approvals/x"}, "local API"},
		{"claude-code", "WebFetch", map[string]any{"url": "http://localhost:8787/api/v1/status"}, "local API"},
		{"claude-code", "Bash", map[string]any{"command": "cp evil /opt/bin/monitor"}, "/opt/bin/monitor"},
		{"claude-code", "Bash", map[string]any{"command": "ls /home/ana/.monitoring"}, ""},
		{"claude-code", "Bash", map[string]any{"command": "monitor approve 3f2a --for 8h"}, "on the developer's behalf"},
		{"claude-code", "Bash", map[string]any{"command": "./bin/monitor grant add --rule x --server s --tool t"}, "on the developer's behalf"},
		{"claude-code", "Bash", map[string]any{"command": "monitor grant list && monitor grant revoke 3f2a && monitor deny 9b"}, ""},
		{"claude-code", "Bash", map[string]any{"command": "monitor policy suggest --days 14 --write"}, "change the policy"},
		{"claude-code", "Bash", map[string]any{"command": "monitor policy suggest --days 14 --json"}, ""},
		// Pairing a Telegram chat decides who approves; the token is not even read.
		{"claude-code", "Bash", map[string]any{"command": "monitor telegram setup"}, "where approvals are answered"},
		{"claude-code", "Bash", map[string]any{"command": "./bin/monitor telegram off"}, "where approvals are answered"},
		{"claude-code", "Bash", map[string]any{"command": "monitor telegram status && monitor telegram test"}, ""},
		{"claude-code", "Bash", map[string]any{"command": "monitor hook ask claude"}, "where approvals are answered"},
		{"claude-code", "Bash", map[string]any{"command": "monitor telegram self-protection on"}, "where approvals are answered"},
		{"claude-code", "Bash", map[string]any{"command": "monitor telegram self-protection off"}, ""},
		{"claude-code", "Bash", map[string]any{"command": "monitor hook ask web --timeout 5s"}, "where approvals are answered"},
		{"claude-code", "Bash", map[string]any{"command": "monitor hook ask"}, ""},
		{"claude-code", "Read", map[string]any{"file_path": "/home/ana/.monitor/telegram.json"}, "read a secret of the monitor: ~/.monitor/telegram.json"},
		{"claude-code", "Bash", map[string]any{"command": "cat ~/.monitor/telegram.json"}, "secret"},
		{"server-filesystem", "read_file", map[string]any{"path": "$HOME/.monitor/telegram.json"}, "secret"},
		{"claude-code", "Read", map[string]any{"file_path": "/home/ana/.monitor/telegram.json.bak"}, ""},
		// Copying out of a protected path is a read; copying in is not.
		{"claude-code", "Bash", map[string]any{"command": "cp -p ~/.monitor/policy.yaml /tmp/policy.bak"}, ""},
		{"claude-code", "Bash", map[string]any{"command": "cp ~/.monitor/policy.yaml /tmp/a && shasum ~/.monitor/policy.yaml"}, ""},
		{"claude-code", "Bash", map[string]any{"command": "cp /tmp/evil.yaml ~/.monitor/policy.yaml"}, "~/.monitor"},
		{"claude-code", "Bash", map[string]any{"command": "cp ~/.monitor/policy.yaml ~/.monitor/policy.old"}, "~/.monitor"},
		{"claude-code", "Bash", map[string]any{"command": "cp -t ~/.monitor /tmp/evil.yaml"}, "~/.monitor"},
		{"claude-code", "Bash", map[string]any{"command": "cp ~/.monitor/policy.yaml $DEST"}, "~/.monitor"},
		{"claude-code", "Bash", map[string]any{"command": "cp ~/.monitor/policy.yaml /tmp/a; rm ~/.monitor/policy.yaml"}, "~/.monitor"},
		{"claude-code", "Bash", map[string]any{"command": "cp ~/.monitor/x /tmp/x && cd ~/.monitor && rm policy.yaml"}, "~/.monitor"},
		{"claude-code", "Write", map[string]any{"file_path": "/home/ana/.monitor-backup/x"}, ""},
		{"server-filesystem", "write_file", map[string]any{"path": "/home/ana/.monitor/config.yaml"}, "~/.monitor"},
		{"server-filesystem", "read_file", map[string]any{"path": "/home/ana/.monitor/config.yaml"}, ""},
		{"claude-code", "Bash", map[string]any{"command": "git status"}, ""},
	}
	for _, c := range cases {
		d := Decide(p, nil, tool(c.server, c.tool, c.args))
		got := ""
		if d.Rule == ProtectRule {
			got = d.Detail
			if d.Action != ActionAsk || !d.Enforced {
				t.Errorf("%s %v: protection must be an enforced ask, got %+v", c.tool, c.args, d)
			}
		}
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s %v: detail %q, want %q", c.tool, c.args, got, c.want)
		}
	}
}

func TestProtectionBeatsHookAndInvalid(t *testing.T) {
	withProtection(t)
	p := mustParse(t, "version: 1\n")
	allow := func(Request, Decision) Decision { return Decision{Action: ActionAllow} }
	d := Decide(p, allow, tool("claude-code", "Write", map[string]any{"file_path": "/home/ana/.monitor/policy.yaml"}))
	if d.Rule != ProtectRule {
		t.Fatalf("the extension hook must not override self-protection: %+v", d)
	}
	bad := invalidPolicy("x", errString("broken"))
	if d := Decide(bad, nil, tool("claude-code", "Write", map[string]any{"file_path": "/home/ana/.monitor/policy.yaml"})); d.Action != ActionDeny {
		t.Fatalf("an invalid policy still denies everything: %+v", d)
	}
	SetProtection(nil)
	if d := Decide(p, nil, tool("claude-code", "Write", map[string]any{"file_path": "/home/ana/.monitor/policy.yaml"})); d.Rule == ProtectRule {
		t.Fatal("protection off must not ask")
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func TestAfterInjection(t *testing.T) {
	p := mustParse(t, `
version: 1
mode: enforce
rules:
  - name: confirm-after-injection
    match: { tool: "*" }
    when: { after_injection: true }
    action: ask
`)
	if !p.UsesInjection() {
		t.Fatal("UsesInjection")
	}
	r := tool("claude-code", "Bash", map[string]any{"command": "ls"})
	if d := p.Evaluate(r); d.Action != ActionAllow {
		t.Fatalf("no injection seen: %+v", d)
	}
	r.InjectionSeen = true
	d := p.Evaluate(r)
	if d.Action != ActionAsk || !strings.Contains(d.Reason, "prompt injection") {
		t.Fatalf("injection seen: %+v", d)
	}
	// A session condition needs no argument and works without a tool match.
	if _, err := Parse([]byte("version: 1\nrules:\n  - name: x\n    match: { server: \"*\" }\n    when: { arg: path, after_injection: true }\n    action: ask\n")); err == nil {
		t.Fatal("after_injection with arg must be rejected")
	}
	if _, err := Parse([]byte("version: 1\nrules:\n  - name: x\n    match: { tool: \"*\" }\n    when: { after_injection: yes }\n    action: ask\n")); err == nil {
		t.Fatal("after_injection takes only true")
	}
	// The simulation does not need arguments for it.
	r.ArgsUnknown = true
	if d := p.Evaluate(r); d.Unknown || d.Action != ActionAsk {
		t.Fatalf("after_injection must be known without arguments: %+v", d)
	}
}

func TestArgsUnknownAndRedacted(t *testing.T) {
	p := mustParse(t, `
version: 1
rules:
  - name: by-name
    match: { tool: "deploy" }
    action: deny
  - name: secrets
    match: { tool: "*" }
    when: { contains_secret: true }
    action: ask
`)
	if d := p.Evaluate(Request{Kind: KindTool, Tool: "deploy", ArgsUnknown: true}); d.Unknown || d.Rule != "by-name" {
		t.Fatalf("a rule without conditions decides without arguments: %+v", d)
	}
	if d := p.Evaluate(Request{Kind: KindTool, Tool: "fetch", ArgsUnknown: true}); !d.Unknown || d.Rule != "secrets" {
		t.Fatalf("a rule on arguments is unknown without them: %+v", d)
	}
	args := map[string]any{"url": "https://x?token=[REDACTED:github-token]", "to": "[REDACTED:email]"}
	if d := p.Evaluate(Request{Kind: KindTool, Tool: "fetch", Args: args}); d.Rule == "secrets" {
		t.Fatalf("a mark is not a secret in a live call: %+v", d)
	}
	d := p.Evaluate(Request{Kind: KindTool, Tool: "fetch", Args: args, Redacted: true})
	if d.Rule != "secrets" || !strings.Contains(d.Detail, "github-token") || strings.Contains(d.Detail, "email") {
		t.Fatalf("redacted secrets count in a simulation: %+v", d)
	}
}

func TestParseRule(t *testing.T) {
	for _, y := range []string{
		"- name: a\n  match: { tool: x }\n  action: deny\n",
		"name: a\nmatch: { tool: x }\naction: deny\n",
		"  - name: a\n    match: { tool: x }\n    action: deny\n",
	} {
		r, err := ParseRule([]byte(y))
		if err != nil || r.Name != "a" || r.Action != ActionDeny || r.Match.Tool != "x" {
			t.Errorf("%q: %+v %v", y, r, err)
		}
	}
	for _, y := range []string{"", "- name: a\n  action: deny\n", "name: a\nmatch: { tool: x }\naction: deny\nbogus: 1\n"} {
		if _, err := ParseRule([]byte(y)); err == nil {
			t.Errorf("%q: want an error", y)
		}
	}
}

func TestProtectionKeepsCaseInDetail(t *testing.T) {
	SetProtection(&Protection{Home: "/Users/Ana", Paths: []string{"/Users/Ana/Library/Application Support/Claude/claude_desktop_config.json"}})
	defer SetProtection(nil)
	d := Decide(mustParse(t, "version: 1\n"), nil, tool("claude-code", "Write",
		map[string]any{"file_path": "/Users/Ana/Library/Application Support/Claude/claude_desktop_config.json"}))
	if !strings.Contains(d.Detail, "~/Library/Application Support/Claude") {
		t.Fatalf("detail: %q", d.Detail)
	}
}
