// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package sqlite

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
)

func TestContentAndPrune(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	now := time.Now()
	sp := func(id string, age time.Duration, c *event.Content) *event.Span {
		return &event.Span{TenantID: "default", TraceID: "t", SpanID: id, Kind: "mcp.tool_call", Start: now.Add(-age), Status: "ok", Content: c}
	}
	if err := st.Insert(ctx, []*event.Span{
		sp("old", 40*24*time.Hour, &event.Content{Input: "old in"}),
		sp("new", time.Hour, &event.Content{Input: `{"a":1}`, Output: "out"}),
		sp("bare", time.Minute, nil),
	}); err != nil {
		t.Fatal(err)
	}
	rows, _ := st.Query(ctx, Filter{Limit: 10})
	has := map[string]bool{}
	for _, r := range rows {
		has[r.SpanID] = r.HasContent
	}
	if !has["old"] || !has["new"] || has["bare"] {
		t.Fatalf("has_content = %v", has)
	}
	if c, _ := st.Content(ctx, "new"); c == nil || c.Input != `{"a":1}` || c.Output != "out" {
		t.Fatalf("content = %+v", c)
	}
	if c, _ := st.Content(ctx, "bare"); c != nil {
		t.Fatal("no content expected")
	}

	st.CreateApproval(ctx, &Approval{ID: "a-old", Created: now.Add(-40 * 24 * time.Hour), Expires: now.Add(-40 * 24 * time.Hour)})
	st.SettleApproval(ctx, "a-old", ApprovalExpired, now)

	n, err := st.Prune(ctx, now.Add(-30*24*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("pruned %d, %v", n, err)
	}
	if c, _ := st.Content(ctx, "old"); c != nil {
		t.Fatal("content of a pruned span must go too")
	}
	if rows, _ := st.Query(ctx, Filter{Limit: 10}); len(rows) != 2 {
		t.Fatalf("%d rows left", len(rows))
	}
	if s, _ := st.ApprovalState(ctx, "a-old"); s != "" {
		t.Fatal("old settled approval must be pruned")
	}
}

func TestRedactionCount(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	mk := func(id string, c *event.Content) *event.Span {
		return &event.Span{TenantID: "default", TraceID: "t", SpanID: id, Kind: "tool.call", Start: time.Now(), Status: "ok", Content: c}
	}
	if err := st.Insert(ctx, []*event.Span{
		mk("two", &event.Content{Input: "ja sam [REDACTED:religion], šifra [REDACTED:secret]", Output: "ok"}),
		mk("one", &event.Content{Output: "jmbg [REDACTED:jmbg]"}),
		mk("none", &event.Content{Input: "plain"}),
		mk("bare", nil),
	}); err != nil {
		t.Fatal(err)
	}
	rows, _ := st.Query(ctx, Filter{Limit: 10})
	got := map[string]int{}
	for _, r := range rows {
		got[r.SpanID] = r.Redactions
		if r.SpanID == "none" && !r.HasContent || r.SpanID == "bare" && r.HasContent {
			t.Errorf("%s: has_content = %v", r.SpanID, r.HasContent)
		}
	}
	if got["two"] != 2 || got["one"] != 1 || got["none"] != 0 || got["bare"] != 0 {
		t.Fatalf("redactions = %v", got)
	}
	if red, _ := st.Query(ctx, Filter{Status: "redacted", Limit: 10}); len(red) != 2 {
		t.Fatalf("status=redacted returned %d rows", len(red))
	}
	if c, err := st.CountsSince(ctx, time.Now().Add(-time.Hour)); err != nil || c.Redacted != 3 || c.Total != 4 {
		t.Fatalf("counts = %+v %v", c, err)
	}
}

func TestRedactionCountAfterHookOutput(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	start := time.Now()
	if err := st.Insert(ctx, []*event.Span{{TenantID: "default", TraceID: "t", SpanID: "h", Kind: "tool.call",
		Start: start, Status: "ok", Content: &event.Content{Input: "echo [REDACTED:jmbg]"}}}); err != nil {
		t.Fatal(err)
	}
	if ok, err := st.CompleteToolCall(ctx, "h", start.Add(time.Second), -1, "ok", "", "[REDACTED:jmbg] [REDACTED:religion]", nil); !ok || err != nil {
		t.Fatalf("complete: %v %v", ok, err)
	}
	rows, _ := st.Query(ctx, Filter{Limit: 1})
	if len(rows) != 1 || rows[0].Redactions != 3 {
		t.Fatalf("rows = %+v", rows)
	}
}
