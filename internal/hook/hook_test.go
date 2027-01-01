// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package hook

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/approval"
	"github.com/Andrej997/local-ai-monitor/internal/config"
	"github.com/Andrej997/local-ai-monitor/internal/content"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

const pol = `
version: 1
mode: enforce
default: allow
rules:
  - name: no-rm
    match: { server: claude-code, tool: Bash }
    when: { arg: command, contains: "rm -rf" }
    action: deny
  - name: confirm-mail
    match: { server: claude_ai_Gmail, tool: send_message }
    action: ask
  - name: no-deploy
    match: { server: plugin_vercel_vercel, tool: "deploy*" }
    action: deny
`

func setup(t *testing.T, yaml string) (*Handler, *sqlite.Store) {
	t.Helper()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	p, err := policy.Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	return &Handler{Policy: func() (*policy.Policy, error) { return p, nil }, Store: st, Capture: content.New(true, 65536), AskIn: config.AskInClaude}, st
}

func in(tool, input, id string) Input {
	return Input{SessionID: "8f14e45f-ceea-467a-9a36-dedd4bea2543", HookEventName: "PreToolUse", ToolName: tool,
		ToolInput: json.RawMessage(input), ToolUseID: id, Cwd: "/work"}
}

func TestSplitToolName(t *testing.T) {
	for name, want := range map[string][3]string{
		"mcp__claude_ai_Gmail__send_message": {"claude_ai_Gmail", "send_message", "mcp"},
		"mcp__plugin_vercel_vercel__deploy":  {"plugin_vercel_vercel", "deploy", "mcp"},
		"mcp__fs__read__file":                {"fs", "read__file", "mcp"},
		"Bash":                               {"claude-code", "Bash", ""},
		"mcp__broken":                        {"claude-code", "mcp__broken", ""},
	} {
		s, tl, m := SplitToolName(name)
		if s != want[0] || tl != want[1] || m != (want[2] == "mcp") {
			t.Errorf("%s → %s %s %v", name, s, tl, m)
		}
	}
}

func TestPreDecisions(t *testing.T) {
	h, st := setup(t, pol)
	ctx := context.Background()

	if out := h.Pre(ctx, in("Bash", `{"command":"ls -la"}`, "toolu_1")); out != nil {
		t.Fatalf("allowed call must print nothing (never allow): %+v", out)
	}
	out := h.Pre(ctx, in("Bash", `{"command":"rm -rf /tmp/x"}`, "toolu_2"))
	if out == nil || out.HookSpecificOutput.PermissionDecision != "deny" {
		t.Fatalf("deny: %+v", out)
	}
	out = h.Pre(ctx, in("mcp__claude_ai_Gmail__send_message", `{"to":"ana@example.com","body":"hi"}`, "toolu_3"))
	if out == nil || out.HookSpecificOutput.PermissionDecision != "ask" {
		t.Fatalf("ask: %+v", out)
	}
	if out := h.Pre(ctx, in("mcp__plugin_vercel_vercel__deploy_project", `{}`, "toolu_4")); out == nil || out.HookSpecificOutput.PermissionDecision != "deny" {
		t.Fatalf("plugin deny: %+v", out)
	}

	rows, _ := st.Query(ctx, sqlite.Filter{Limit: 10})
	if len(rows) != 4 {
		t.Fatalf("rows = %d", len(rows))
	}
	by := map[string]sqlite.Row{}
	for _, r := range rows {
		by[r.Span.Attrs["tool_use_id"]] = r
	}
	if r := by["toolu_2"].Span; r.Status != "blocked" || r.PolicyRule != "no-rm" || r.Kind != "tool.call" || r.TraceID != "8f14e45fceea467a9a36dedd4bea2543" {
		t.Fatalf("deny span: %+v", r)
	}
	if r := by["toolu_3"].Span; r.Kind != "mcp.tool_call" || r.Server != "claude_ai_Gmail" || r.Attrs["approval"] != AskedInClaude || r.ClientName != "claude-code" {
		t.Fatalf("ask span: %+v", r)
	}

	// The asked call ran: Post completes it and marks it approved.
	dms := int64(42)
	h.Post(ctx, Input{ToolUseID: "toolu_3", ToolResponse: json.RawMessage(`{"ok":true,"to":"ana@example.com"}`), DurationMS: &dms}, false)
	h.Post(ctx, Input{ToolUseID: "toolu_1", Error: "exit 1: token=supersecret123"}, true)
	h.Post(ctx, Input{ToolUseID: "toolu_2"}, false) // blocked: must stay blocked

	rows, _ = st.Query(ctx, sqlite.Filter{Limit: 10})
	for _, r := range rows {
		by[r.Span.Attrs["tool_use_id"]] = r
	}
	if r := by["toolu_3"].Span; r.Attrs["approval"] != "approved" || r.Duration != 42*time.Millisecond || r.Status != "ok" {
		t.Fatalf("completed ask: %+v", r)
	}
	if r := by["toolu_1"].Span; r.Status != "error" || r.Error == "" || contains(r.Error, "supersecret") {
		t.Fatalf("failure: %+v", r)
	}
	if r := by["toolu_2"].Span; r.Status != "blocked" {
		t.Fatalf("blocked changed: %+v", r)
	}
	c, _ := st.Content(ctx, SpanID("toolu_3"))
	if c == nil || contains(c.Input+c.Output, "ana@example.com") || !contains(c.Output, "REDACTED") {
		t.Fatalf("content: %+v", c)
	}
}

func TestInvalidPolicyDenies(t *testing.T) {
	h, _ := setup(t, pol)
	h.Policy = func() (*policy.Policy, error) { return nil, errString("line 3: bad") }
	out := h.Pre(context.Background(), in("Read", `{"file_path":"/x"}`, "toolu_9"))
	if out == nil || out.HookSpecificOutput.PermissionDecision != "deny" {
		t.Fatalf("invalid policy must deny: %+v", out)
	}
}

type fixedApprover struct{ o approval.Outcome }

func (f fixedApprover) Ask(context.Context, approval.Request) approval.Outcome { return f.o }
func (f fixedApprover) Timeout() time.Duration                                 { return time.Minute }

func TestAskInWeb(t *testing.T) {
	h, _ := setup(t, pol)
	h.AskIn = config.AskInWeb
	mail := in("mcp__claude_ai_Gmail__send_message", `{"to":"x"}`, "toolu_5")
	h.Approver = fixedApprover{approval.Approved}
	if out := h.Pre(context.Background(), mail); out != nil {
		t.Fatalf("approved in web: %+v", out)
	}
	h.Approver = fixedApprover{approval.Denied}
	mail.ToolUseID = "toolu_6"
	if out := h.Pre(context.Background(), mail); out == nil || out.HookSpecificOutput.PermissionDecision != "deny" {
		t.Fatalf("denied in web: %+v", out)
	}
	h.Approver = nil
	mail.ToolUseID = "toolu_7"
	if out := h.Pre(context.Background(), mail); out == nil || out.HookSpecificOutput.PermissionDecision != "deny" {
		t.Fatalf("no approver: %+v", out)
	}
}

func TestDryRunIsSilent(t *testing.T) {
	h, st := setup(t, "version: 1\nmode: dry-run\nrules:\n  - name: no-bash\n    match: { tool: Bash }\n    action: deny\n")
	if out := h.Pre(context.Background(), in("Bash", `{"command":"ls"}`, "toolu_8")); out != nil {
		t.Fatalf("dry-run must not decide: %+v", out)
	}
	rows, _ := st.Query(context.Background(), sqlite.Filter{Limit: 1})
	if r := rows[0].Span; r.PolicyRule != "no-bash" || r.PolicyEnforced || r.Status != "ok" {
		t.Fatalf("would-block not recorded: %+v", r)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestRememberedApproval(t *testing.T) {
	h, st := setup(t, pol)
	h.Approver = &approval.Store{St: st, Wait: time.Second}
	ctx := context.Background()
	mail := in("mcp__claude_ai_Gmail__send_message", `{"to":"x"}`, "toolu_g1")
	if out := h.Pre(ctx, mail); out == nil || out.HookSpecificOutput.PermissionDecision != "ask" {
		t.Fatalf("before the grant: %+v", out)
	}
	g, err := approval.NewGrant(approval.GrantFor{Kind: "tool", Server: "claude_ai_Gmail", Tool: "send_message",
		Rule: "confirm-mail", SessionID: mail.SessionID}, approval.Scope{Session: true}, "ana", "web", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateGrant(ctx, g); err != nil {
		t.Fatal(err)
	}
	mail.ToolUseID = "toolu_g2"
	if out := h.Pre(ctx, mail); out != nil {
		t.Fatalf("with a grant the hook must stay silent (never allow): %+v", out)
	}
	sp, _ := st.Span(ctx, SpanID("toolu_g2"))
	if sp == nil || sp.Attrs["approval"] != "granted" || sp.Attrs["grant"] != g.ID {
		t.Fatalf("span: %+v", sp)
	}
	other := in("mcp__claude_ai_Gmail__send_message", `{"to":"x"}`, "toolu_g3")
	other.SessionID = "another-session"
	if out := h.Pre(ctx, other); out == nil || out.HookSpecificOutput.PermissionDecision != "ask" {
		t.Fatalf("grant leaked to another session: %+v", out)
	}
	// A grant never turns a deny into an allow.
	if out := h.Pre(ctx, in("Bash", `{"command":"rm -rf /tmp/x"}`, "toolu_g4")); out == nil || out.HookSpecificOutput.PermissionDecision != "deny" {
		t.Fatalf("deny: %+v", out)
	}
}

// Redaction must not touch the arguments the policy sees: with content
// capture on, a rule still finds the secret, and only its mark is stored.
func TestSecretRuleWithCapture(t *testing.T) {
	const yaml = `
version: 1
mode: enforce
default: allow
rules:
  - name: secrets
    match: { tool: "*" }
    when: { contains_secret: true }
    action: ask
  - name: no-work-mail
    match: { tool: "*" }
    when: { arg: to, contains: "@corp.example" }
    action: deny
`
	token := "gh" + "p_" + "Zk3vQ9sLx2Rt7Wm4Yb8Nc1Hd6Jf5Pg0Aa2Be" // made up
	for _, capture := range []bool{true, false} {
		h, st := setup(t, yaml)
		h.Capture = content.New(capture, 65536)
		ctx := context.Background()
		out := h.Pre(ctx, in("Bash", `{"command":"echo `+token+`"}`, "toolu_s"))
		if out == nil || out.HookSpecificOutput.PermissionDecision != "ask" {
			t.Errorf("capture %v: a secret in the arguments was not asked about: %+v", capture, out)
		}
		out = h.Pre(ctx, in("mcp__mail__send", `{"to":"ana@corp.example"}`, "toolu_m"))
		if out == nil || out.HookSpecificOutput.PermissionDecision != "deny" {
			t.Errorf("capture %v: a condition on a redacted value did not hold: %+v", capture, out)
		}
		if !capture {
			continue
		}
		c, err := st.Content(ctx, SpanID("toolu_s"))
		if err != nil || c == nil {
			t.Fatalf("content: %v %v", c, err)
		}
		if contains(c.Input, token) || !contains(c.Input, "[REDACTED:github-token]") {
			t.Errorf("stored input is not redacted: %s", c.Input)
		}
	}
}
