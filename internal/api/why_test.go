// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
)

func TestWhyAskedByLLM(t *testing.T) {
	_, st, srv := newServer(t)
	base := time.Now().Add(-time.Minute)
	spans := []*event.Span{
		// The agent fetched a page; the result looked like an injection.
		{TenantID: event.DefaultTenant, TraceID: "tr", SpanID: "fetch", Kind: "tool.call", Start: base, Duration: time.Second,
			Status: event.StatusOK, Server: "claude-code", Tool: "WebFetch", SessionID: "s1", LinkKind: event.LinkToolUse,
			Attrs: map[string]string{"tool_use_id": "toolu_1", "injection": "exfiltration"}},
		// The model got that result and asked for a Bash call.
		{TenantID: event.DefaultTenant, TraceID: "tr", SpanID: "llm2", Kind: "llm.chat", Start: base.Add(2 * time.Second),
			Duration: time.Second, Status: event.StatusOK, Provider: "anthropic", Model: "claude-x", SessionID: "tr",
			Attrs: map[string]string{"tool_results": `["toolu_1"]`, "tool_calls": `[{"id":"toolu_2","name":"Bash"}]`}},
		{TenantID: event.DefaultTenant, TraceID: "tr", SpanID: "bash", ParentID: "llm2", Kind: "tool.call",
			Start: base.Add(4 * time.Second), Status: event.StatusOK, Server: "claude-code", Tool: "Bash", SessionID: "s1",
			LinkKind: event.LinkToolUse, Attrs: map[string]string{"tool_use_id": "toolu_2"}},
	}
	if err := st.Insert(context.Background(), spans); err != nil {
		t.Fatal(err)
	}
	code, body := do(t, "GET", srv.URL+"/api/v1/spans/bash/why", "", nil)
	var w Why
	if err := json.Unmarshal([]byte(body), &w); err != nil || code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	if w.AskedBy == nil || w.AskedBy.Span.SpanID != "llm2" || w.AskedBy.Link != "tool_use" || w.AskedBy.Calls != 1 {
		t.Fatalf("asked_by: %+v", w.AskedBy)
	}
	if len(w.Seen) != 1 || w.Seen[0].SpanID != "fetch" {
		t.Fatalf("seen: %+v", w.Seen)
	}
	if len(w.Signals) != 1 || w.Signals[0].Kind != "injection" || !w.Signals[0].Immediate || w.Signals[0].SpanID != "fetch" {
		t.Fatalf("signals: %+v", w.Signals)
	}
	if code, _ := do(t, "GET", srv.URL+"/api/v1/spans/llm2/why", "", nil); code != 400 {
		t.Fatalf("LLM call explained: %d", code)
	}
	if code, _ := do(t, "GET", srv.URL+"/api/v1/spans/nope/why", "", nil); code != 404 {
		t.Fatalf("missing: %d", code)
	}
}

func TestWhyHookOnly(t *testing.T) {
	_, st, srv := newServer(t)
	base := time.Now().Add(-time.Hour)
	call := func(id string, at time.Duration, tool string, attrs map[string]string) *event.Span {
		return &event.Span{TenantID: event.DefaultTenant, TraceID: "s1", SpanID: id, Kind: "tool.call", Start: base.Add(at),
			Duration: time.Second, Status: event.StatusOK, Server: "claude-code", Tool: tool, SessionID: "s1", Attrs: attrs}
	}
	st.Insert(context.Background(), []*event.Span{
		call("env", 0, "Read", map[string]string{"taint": "secrets", "taint_source": "~/app/.env"}),
		call("ls", time.Minute, "Bash", nil),
		call("curl", 2*time.Minute, "Bash", nil),
	})
	_, body := do(t, "GET", srv.URL+"/api/v1/spans/curl/why", "", nil)
	var w Why
	json.Unmarshal([]byte(body), &w)
	if w.AskedBy != nil || len(w.Before) != 2 || w.Before[0].SpanID != "ls" {
		t.Fatalf("before: %s", body)
	}
	if len(w.Signals) != 1 || w.Signals[0].Kind != "taint" || w.Signals[0].Immediate || w.Signals[0].Detail != "~/app/.env" {
		t.Fatalf("signals: %+v", w.Signals)
	}
}

func TestTraceChanges(t *testing.T) {
	_, st, srv := newServer(t)
	base := time.Now().Add(-time.Minute)
	edit := func(id string, at time.Duration, status string, attrs map[string]string, in, out string) *event.Span {
		return &event.Span{TenantID: event.DefaultTenant, TraceID: "tr", SpanID: id, Kind: "tool.call", Start: base.Add(at),
			Duration: time.Millisecond, Status: status, Server: "claude-code", Tool: "Edit", SessionID: "s1", Attrs: attrs,
			Content: &event.Content{Input: in, Output: out}}
	}
	st.Insert(context.Background(), []*event.Span{
		edit("e1", 0, event.StatusOK, nil, `{"file_path":"/w/a.go","old_string":"a","new_string":"b"}`,
			`{"filePath":"/w/a.go","structuredPatch":[{"oldStart":3,"oldLines":1,"newStart":3,"newLines":1,"lines":["-a","+b"]}]}`),
		edit("e2", time.Second, event.StatusBlocked, nil, `{"file_path":"/w/a.go","old_string":"b","new_string":"c"}`, ""),
		edit("e3", 2*time.Second, event.StatusOK, nil, `{"file_path":"/w/b.go","old_string":"x","new_string":"y\nz"}`, ""),
		{TenantID: event.DefaultTenant, TraceID: "tr", SpanID: "r", Kind: "tool.call", Start: base, Status: event.StatusOK,
			Server: "claude-code", Tool: "Read", SessionID: "s1"},
		{TenantID: event.DefaultTenant, TraceID: "tr", SpanID: "e4", Kind: "tool.call", Start: base.Add(3 * time.Second),
			Status: event.StatusOK, Server: "claude-code", Tool: "Write", SessionID: "s1"}, // no content
	})
	code, body := do(t, "GET", srv.URL+"/api/v1/traces/tr/changes", "", nil)
	var c Changes
	if err := json.Unmarshal([]byte(body), &c); err != nil || code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	if c.Calls != 4 || c.Unreadable != 1 || len(c.Files) != 2 {
		t.Fatalf("summary: %s", body)
	}
	a := c.Files[0]
	if a.File != "/w/a.go" || len(a.Changes) != 2 || !a.Changes[0].Exact || a.Changes[1].Applied || a.Added != 1 || a.Removed != 1 {
		t.Fatalf("a.go: %+v", a)
	}
	if b := c.Files[1]; b.Added != 2 || b.Removed != 1 || b.Changes[0].Exact {
		t.Fatalf("b.go: %+v", b)
	}
	code, body = do(t, "GET", srv.URL+"/api/v1/spans/e3/changes", "", nil)
	if json.Unmarshal([]byte(body), &c); code != 200 || len(c.Files) != 1 || c.Files[0].File != "/w/b.go" {
		t.Fatalf("span changes: %d %s", code, body)
	}
}
