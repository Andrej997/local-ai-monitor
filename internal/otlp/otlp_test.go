// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package otlp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

type collector struct {
	mu     sync.Mutex
	bodies [][]byte
	hdr    http.Header
	fail   bool
}

func (c *collector) handler(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	defer c.mu.Unlock()
	if r.URL.Path != "/v1/traces" || r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "bad request", 400)
		return
	}
	if c.fail {
		http.Error(w, "unavailable", 503)
		return
	}
	c.bodies = append(c.bodies, b)
	c.hdr = r.Header.Clone()
	w.Write([]byte("{}"))
}

func (c *collector) spans(t *testing.T) []map[string]any {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []map[string]any
	for _, b := range c.bodies {
		var req struct {
			ResourceSpans []struct {
				ScopeSpans []struct {
					Spans []map[string]any `json:"spans"`
				} `json:"scopeSpans"`
			} `json:"resourceSpans"`
		}
		if err := json.Unmarshal(b, &req); err != nil {
			t.Fatal(err)
		}
		for _, rs := range req.ResourceSpans {
			for _, ss := range rs.ScopeSpans {
				out = append(out, ss.Spans...)
			}
		}
	}
	return out
}

func attr(sp map[string]any, key string) any {
	for _, a := range sp["attributes"].([]any) {
		m := a.(map[string]any)
		if m["key"] == key {
			for _, v := range m["value"].(map[string]any) {
				return v
			}
		}
	}
	return nil
}

func TestExport(t *testing.T) {
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	col := &collector{}
	srv := httptest.NewServer(http.HandlerFunc(col.handler))
	defer srv.Close()

	now := time.Now()
	exp := &Exporter{Endpoint: srv.URL, Headers: map[string]string{"X-Api-Key": "k"}, Source: st, Version: "test", Now: func() time.Time { return now }}
	ctx := context.Background()

	// Existing history is not replayed into a new collector.
	old := &event.Span{TenantID: "default", TraceID: "t-old", SpanID: "1111111111111111", Kind: "mcp.list", Method: "tools/list", Start: now.Add(-time.Hour), Status: "ok"}
	st.Insert(ctx, []*event.Span{old})
	if n, err := exp.Once(ctx); n != 0 || err != nil {
		t.Fatalf("first run: %d %v", n, err)
	}

	llmTrace := "5ba88e1f5f13dd68737baf5dabba7773"
	spans := []*event.Span{
		{TenantID: "default", TraceID: llmTrace, SpanID: "dea1c0de00000001", LinkKind: "heuristic", Kind: "llm.chat", Method: "/v1/messages",
			Start: now.Add(-30 * time.Second), Duration: 2 * time.Second, Status: "ok", Provider: "anthropic", Model: "claude-sonnet-4-5",
			InputTokens: 100, CacheReadTokens: 1000, OutputTokens: 42, ClientName: "claude-cli",
			Attrs:   map[string]string{"stop_reason": "tool_use", "tool_calls": `[{"id":"toolu_1","name":"read_file"}]`, "http_status": "200"},
			Content: &event.Content{Input: "SECRET PROMPT", Output: "SECRET ANSWER"}},
		{TenantID: "default", TraceID: llmTrace, SpanID: "abcdef0123456789", ParentID: "dea1c0de00000001", LinkKind: "heuristic",
			Kind: "mcp.tool_call", Method: "tools/call", Start: now.Add(-27 * time.Second), Duration: 30 * time.Millisecond,
			Status: "blocked", Server: "fs", Tool: "move_file", SessionID: "sess1", ArgsHash: "aa", PolicyRule: "no-moves",
			PolicyAction: "deny", PolicyEnforced: true, Error: `denied by rule "no-moves"`, Attrs: map[string]string{"tool_use_id": "toolu_1"}},
		{TenantID: "default", TraceID: "0123456789abcdef", SpanID: "fedcba9876543210", LinkKind: "session", Kind: "mcp.tool_call",
			Method: "tools/call", Start: now.Add(-20 * time.Second), Duration: time.Millisecond, Status: "ok", Server: "fs", Tool: "read_file", SessionID: "0123456789abcdef"},
		// Ended 1s ago: held back so the linker can still attach it.
		{TenantID: "default", TraceID: "x", SpanID: "9999999999999999", Kind: "mcp.tool_call", Method: "tools/call", Start: now.Add(-2 * time.Second),
			Duration: time.Second, Status: "ok", Server: "fs", Tool: "late"},
	}
	if err := st.Insert(ctx, spans); err != nil {
		t.Fatal(err)
	}
	if n, err := exp.Once(ctx); n != 3 || err != nil {
		t.Fatalf("export: %d %v", n, err)
	}
	got := col.spans(t)
	if len(got) != 3 || col.hdr.Get("X-Api-Key") != "k" {
		t.Fatalf("collector got %d spans, headers %v", len(got), col.hdr)
	}
	llm, tool, sess := got[0], got[1], got[2]
	if llm["traceId"] != llmTrace || llm["spanId"] != "dea1c0de00000001" || llm["name"] != "chat claude-sonnet-4-5" || llm["kind"] != float64(3) {
		t.Fatalf("llm span = %v", llm)
	}
	if attr(llm, "gen_ai.usage.input_tokens") != "1100" || attr(llm, "gen_ai.usage.output_tokens") != "42" ||
		attr(llm, "gen_ai.provider.name") != "anthropic" || attr(llm, "gen_ai.usage.cache_read.input_tokens") != "1000" {
		t.Fatalf("llm attrs = %v", llm["attributes"])
	}
	if tool["traceId"] != llmTrace || tool["parentSpanId"] != "dea1c0de00000001" || tool["name"] != "tools/call move_file" ||
		attr(tool, "gen_ai.tool.call.id") != "toolu_1" || attr(tool, "monitor.policy.rule") != "no-moves" {
		t.Fatalf("tool span = %v", tool)
	}
	if st := tool["status"].(map[string]any); st["code"] != float64(2) || !strings.Contains(st["message"].(string), "blocked") {
		t.Fatalf("tool status = %v", st)
	}
	if id := sess["traceId"].(string); len(id) != 32 || id == "0123456789abcdef" {
		t.Fatalf("session trace id must be widened to 16 bytes: %q", id)
	}
	for _, b := range col.bodies {
		if strings.Contains(string(b), "SECRET") {
			t.Fatal("captured content must never be exported")
		}
	}

	// Nothing is sent twice; the held-back span goes once it has settled.
	if n, _ := exp.Once(ctx); n != 0 {
		t.Fatalf("resent %d spans", n)
	}
	now = now.Add(10 * time.Second)
	col.fail = true
	if _, err := exp.Once(ctx); err == nil {
		t.Fatal("expected a collector error")
	}
	col.fail = false
	if n, err := exp.Once(ctx); n != 1 || err != nil {
		t.Fatalf("after recovery: %d %v", n, err)
	}
}

func TestURL(t *testing.T) {
	for in, want := range map[string]string{
		"http://localhost:4318":           "http://localhost:4318/v1/traces",
		"https://otel.example.com/":       "https://otel.example.com/v1/traces",
		"https://x.io/api/public/otel":    "https://x.io/api/public/otel/v1/traces",
		"http://localhost:4318/v1/traces": "http://localhost:4318/v1/traces",
	} {
		if got, err := URL(in); err != nil || got != want {
			t.Errorf("%s → %s %v", in, got, err)
		}
	}
	if _, err := URL("localhost:4318"); err == nil {
		t.Error("scheme required")
	}
}
