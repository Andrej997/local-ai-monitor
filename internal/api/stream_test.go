// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bufio"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
)

// A row that changes after it was sent goes out again as an update.
func TestStreamUpdates(t *testing.T) {
	_, st, srv := newServer(t)
	ctx := context.Background()
	sp := &event.Span{TenantID: event.DefaultTenant, TraceID: "t", SpanID: "call", Kind: "tool.call", Start: time.Now(),
		Status: event.StatusOK, Server: "claude-code", Tool: "Bash", Attrs: map[string]string{"dest": "example.com", "source": "hook"}}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/api/v1/stream", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	lines := bufio.NewScanner(resp.Body)
	next := func(prefix string) string {
		t.Helper()
		for lines.Scan() {
			if strings.HasPrefix(lines.Text(), prefix) {
				return lines.Text()
			}
		}
		t.Fatalf("stream ended before %q: %v", prefix, lines.Err())
		return ""
	}
	next(": connected")
	if err := st.Insert(ctx, []*event.Span{sp}); err != nil {
		t.Fatal(err)
	}
	next("event: span")
	if _, err := st.CompleteToolCall(ctx, "call", time.Now(), -1, event.StatusOK, "", "", map[string]string{"ran": "true"}); err != nil {
		t.Fatal(err)
	}
	next("event: update")
	if d := next("data: "); !strings.Contains(d, `"ran":"true"`) {
		t.Fatalf("update: %s", d)
	}
	if err := st.SetDestIP(ctx, "call", "example.com=192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	next("event: update")
	if d := next("data: "); !strings.Contains(d, `192.0.2.1`) {
		t.Fatalf("update: %s", d)
	}
}
