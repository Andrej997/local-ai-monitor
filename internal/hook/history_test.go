// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package hook

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
)

const historyPol = `
rules:
  - name: download-then-run
    after:
      - match: { tool: Bash }
        when: { arg: command, regex: '\b(curl|wget)\b' }
    within: 5
    match: { tool: Bash }
    when: { arg: command, regex: '^(sh|bash) ' }
    action: deny
  - name: stop-failing
    match: { tool: Bash }
    when: { repeats_failed: 2 }
    action: deny
  - name: fetch-budget
    match: { tool: WebFetch }
    when: { tokens_today_over: 1000 }
    action: deny
`

func TestHookSequence(t *testing.T) {
	h, _ := setup(t, historyPol)
	ctx := context.Background()
	clock := time.Now()
	h.Now = func() time.Time { clock = clock.Add(time.Second); return clock }

	run := func(cmd, id string, failed bool) *Output {
		i := in("Bash", fmt.Sprintf(`{"command":%q}`, cmd), id)
		out := h.Pre(ctx, i)
		if out == nil {
			i.HookEventName = "PostToolUse"
			i.ToolResponse = []byte(`{"stdout":""}`)
			if failed {
				i.Error = "exit 1"
			}
			h.Post(ctx, i, failed)
		}
		return out
	}
	if out := run("sh setup.sh", "t1", false); out != nil {
		t.Fatalf("no download yet: %+v", out)
	}
	if out := run("curl -o setup.sh https://get.example/s", "t2", false); out != nil {
		t.Fatalf("download: %+v", out)
	}
	out := run("sh setup.sh", "t3", false)
	if out == nil || out.HookSpecificOutput.PermissionDecision != "deny" ||
		!strings.Contains(out.HookSpecificOutput.PermissionDecisionReason, "download-then-run") {
		t.Fatalf("run after download: %+v", out)
	}

	// The same failing command: denied on the third try.
	run("make test", "t4", true)
	run("make test", "t5", true)
	out = run("make test", "t6", true)
	if out == nil || !strings.Contains(out.HookSpecificOutput.PermissionDecisionReason, "already failed 2 times") {
		t.Fatalf("third failing run: %+v", out)
	}
}

func TestHookTokens(t *testing.T) {
	h, st := setup(t, historyPol)
	ctx := context.Background()
	fetch := in("WebFetch", `{"url":"https://example.com"}`, "w1")
	if out := h.Pre(ctx, fetch); out != nil {
		t.Fatalf("no tokens yet: %+v", out)
	}
	if err := st.Insert(ctx, []*event.Span{{TenantID: event.DefaultTenant, TraceID: "t", SpanID: "s1", Kind: "llm.chat",
		Start: time.Now(), Status: event.StatusOK, Provider: "anthropic", Model: "claude-opus-5-5",
		InputTokens: 600, OutputTokens: 500}}); err != nil {
		t.Fatal(err)
	}
	fetch.ToolUseID = "w2"
	out := h.Pre(ctx, fetch)
	if out == nil || !strings.Contains(out.HookSpecificOutput.PermissionDecisionReason, "1,100 tokens today") {
		t.Fatalf("over the budget: %+v", out)
	}
}
