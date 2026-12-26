// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package correlate

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

func TestNameMatches(t *testing.T) {
	cases := []struct {
		model, server, tool string
		want                bool
	}{
		{"read_file", "filesystem", "read_file", true},
		{"mcp__filesystem__read_file", "filesystem", "read_file", true},
		{"mcp__my_server__search", "my.server", "search", true},
		{"github_search", "github", "search", true},
		{"research", "github", "search", false},
		{"mcp__filesystem__write_file", "filesystem", "read_file", false},
	}
	for _, c := range cases {
		if got := NameMatches(c.model, c.server, c.tool); got != c.want {
			t.Errorf("NameMatches(%q, %q, %q) = %v", c.model, c.server, c.tool, got)
		}
	}
}

func TestLinker(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	t0 := time.Now().Add(-time.Minute)
	hash := event.HashArgs(map[string]any{"path": "/tmp/a"})
	calls, _ := json.Marshal([]event.ToolCall{
		{ID: "toolu_1", Name: "mcp__filesystem__read_file", ArgsHash: hash},
		{ID: "toolu_2", Name: "mcp__filesystem__read_file", ArgsHash: hash}, // same call twice
	})
	llm := &event.Span{TenantID: event.DefaultTenant, TraceID: "T1", SpanID: "L1", Kind: "llm.chat",
		Start: t0, Duration: 2 * time.Second, Status: "ok", Provider: "anthropic",
		Attrs: map[string]string{"tool_calls": string(calls)}}
	mcpSpan := func(id string, start time.Time, tool, h, link string) *event.Span {
		return &event.Span{TenantID: event.DefaultTenant, TraceID: "S1", SpanID: id, LinkKind: link,
			Kind: "mcp.tool_call", Method: "tools/call", Start: start, Status: "ok",
			Server: "filesystem", Tool: tool, ArgsHash: h}
	}
	spans := []*event.Span{
		llm,
		mcpSpan("before", t0.Add(-10*time.Second), "read_file", hash, event.LinkSession), // before the model asked
		mcpSpan("m1", t0.Add(3*time.Second), "read_file", hash, event.LinkSession),
		mcpSpan("m2", t0.Add(4*time.Second), "read_file", hash, event.LinkSession),
		mcpSpan("m3", t0.Add(5*time.Second), "read_file", hash, event.LinkSession), // only two were asked for
		mcpSpan("other", t0.Add(3*time.Second), "read_file", "ffff", event.LinkSession),
		mcpSpan("expl", t0.Add(3*time.Second), "read_file", hash, event.LinkExplicit),
	}
	if err := st.Insert(ctx, spans); err != nil {
		t.Fatal(err)
	}

	l := &Linker{Store: st}
	n, err := l.Once(ctx)
	if err != nil || n != 2 {
		t.Fatalf("linked %d, err %v; want 2", n, err)
	}
	if n, _ := l.Once(ctx); n != 0 {
		t.Fatalf("second pass linked %d more", n)
	}

	rows, err := st.Trace(ctx, "T1")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]sqlite.Row{}
	for _, r := range rows {
		got[r.SpanID] = r
	}
	if len(rows) != 3 || got["m1"].ParentID != "L1" || got["m2"].ParentID != "L1" {
		t.Fatalf("trace T1 has %d spans: %+v", len(rows), got)
	}
	if got["m1"].LinkKind != event.LinkHeuristic || got["m1"].Attrs["tool_use_id"] == got["m2"].Attrs["tool_use_id"] {
		t.Fatalf("m1 %+v m2 %+v", got["m1"].Attrs, got["m2"].Attrs)
	}

	list, err := st.Traces(ctx, time.Now().Add(-time.Hour), 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, tr := range list {
		if tr.TraceID == "T1" && (tr.LLMCalls != 1 || tr.ToolCalls != 2) {
			t.Fatalf("summary = %+v", tr)
		}
	}
}

func TestMigrateOldDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	// The M1-M3 schema, without the LLM columns.
	if _, err := db.Exec(`CREATE TABLE spans (
		id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL DEFAULT 'default',
		trace_id TEXT NOT NULL, span_id TEXT NOT NULL, parent_id TEXT NOT NULL DEFAULT '',
		link_kind TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL, method TEXT NOT NULL DEFAULT '',
		start_ns INTEGER NOT NULL, duration_ns INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL,
		server TEXT NOT NULL DEFAULT '', tool TEXT NOT NULL DEFAULT '', resource TEXT NOT NULL DEFAULT '',
		client_name TEXT NOT NULL DEFAULT '', session_id TEXT NOT NULL DEFAULT '', args_hash TEXT NOT NULL DEFAULT '',
		policy_rule TEXT NOT NULL DEFAULT '', policy_action TEXT NOT NULL DEFAULT '',
		policy_enforced INTEGER NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '', attrs TEXT NOT NULL DEFAULT '{}');
		INSERT INTO spans (trace_id, span_id, kind, start_ns, status) VALUES ('s', 'x', 'mcp.list', 1, 'ok');`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rows, err := st.Query(context.Background(), sqlite.Filter{Limit: 10})
	if err != nil || len(rows) != 1 || rows[0].Model != "" {
		t.Fatalf("rows %+v err %v", rows, err)
	}
}

func TestExactToolUseID(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now()
	llm := func(trace, span, id, hash string, ago time.Duration) *event.Span {
		calls, _ := json.Marshal([]event.ToolCall{{ID: id, Name: "Bash", ArgsHash: hash}})
		return &event.Span{TenantID: event.DefaultTenant, TraceID: trace, SpanID: span, Kind: "llm.chat",
			Start: now.Add(-ago), Duration: time.Second, Status: "ok", Attrs: map[string]string{"tool_calls": string(calls)}}
	}
	hook := &event.Span{TenantID: event.DefaultTenant, TraceID: "SESSION", SpanID: "H1", LinkKind: event.LinkSession,
		Kind: "tool.call", Method: "tools/call", Start: now, Status: "ok", Server: "claude-code", Tool: "Bash",
		ArgsHash: "zz", Attrs: map[string]string{"tool_use_id": "toolu_B", "source": "hook"}}
	// toolu_A matches by name and hash and is newer, but the hook names toolu_B.
	st.Insert(ctx, []*event.Span{llm("TA", "LA", "toolu_A", "zz", 2*time.Second), llm("TB", "LB", "toolu_B", "other", 5*time.Second), hook})
	n, err := (&Linker{Store: st}).Once(ctx)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	rows, _ := st.Trace(ctx, "TB")
	var got *sqlite.Row
	for i := range rows {
		if rows[i].SpanID == "H1" {
			got = &rows[i]
		}
	}
	if got == nil || got.ParentID != "LB" || got.LinkKind != event.LinkToolUse {
		t.Fatalf("hook span not linked exactly: %+v", rows)
	}
}
