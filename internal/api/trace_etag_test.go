// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
)

// The Paths screen asks for its trace every few seconds: while nothing in
// the trace changed, the answer is a bodiless 304.
func TestTraceNotModified(t *testing.T) {
	_, st, srv := newServer(t)
	ctx := context.Background()
	span := func(id string) *event.Span {
		return &event.Span{TenantID: event.DefaultTenant, TraceID: "t1", SpanID: id, Kind: "tool.call", Start: time.Now(),
			Status: event.StatusOK, Server: "claude-code", Tool: "Edit", Attrs: map[string]string{"source": "hook"}}
	}
	if err := st.Insert(ctx, []*event.Span{span("a")}); err != nil {
		t.Fatal(err)
	}
	get := func(path, tag string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		if tag != "" {
			req.Header.Set("If-None-Match", tag)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("ETag")
	}
	for _, path := range []string{"/api/v1/traces/t1", "/api/v1/traces/t1/changes"} {
		code, tag := get(path, "")
		if code != http.StatusOK || tag == "" {
			t.Fatalf("%s: %d, tag %q", path, code, tag)
		}
		if code, _ := get(path, tag); code != http.StatusNotModified {
			t.Fatalf("%s unchanged: %d, want 304", path, code)
		}
	}
	_, tag := get("/api/v1/traces/t1", "")
	if _, changesTag := get("/api/v1/traces/t1/changes", ""); changesTag == tag {
		t.Fatalf("trace and changes share the tag %s", tag)
	}

	// A new call, then an update of an existing one, change the version.
	if err := st.Insert(ctx, []*event.Span{span("b")}); err != nil {
		t.Fatal(err)
	}
	code, tag2 := get("/api/v1/traces/t1", tag)
	if code != http.StatusOK || tag2 == tag {
		t.Fatalf("after insert: %d, tag %s (was %s)", code, tag2, tag)
	}
	if _, err := st.CompleteToolCall(ctx, "a", time.Now(), -1, event.StatusError, "boom", "", nil); err != nil {
		t.Fatal(err)
	}
	if code, tag3 := get("/api/v1/traces/t1", tag2); code != http.StatusOK || tag3 == tag2 {
		t.Fatalf("after update: %d, tag %s (was %s)", code, tag3, tag2)
	}
	// Unknown trace: still a 404, no tag.
	if code, tag := get("/api/v1/traces/nope", ""); code != http.StatusNotFound || tag != "" {
		t.Fatalf("unknown trace: %d, tag %q", code, tag)
	}
}
