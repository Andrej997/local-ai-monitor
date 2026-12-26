// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package mcp

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/approval"
	"github.com/Andrej997/local-ai-monitor/internal/content"
	"github.com/Andrej997/local-ai-monitor/internal/event"
)

// fakeApprover answers from a channel the test controls.
type fakeApprover struct {
	mu       sync.Mutex
	requests []approval.Request
	answers  chan approval.Outcome
	asked    chan struct{}
}

func newFakeApprover() *fakeApprover {
	return &fakeApprover{answers: make(chan approval.Outcome, 4), asked: make(chan struct{}, 4)}
}

func (f *fakeApprover) Timeout() time.Duration { return time.Minute }

func (f *fakeApprover) Ask(ctx context.Context, r approval.Request) approval.Outcome {
	f.mu.Lock()
	f.requests = append(f.requests, r)
	f.mu.Unlock()
	f.asked <- struct{}{}
	select {
	case o := <-f.answers:
		return o
	case <-ctx.Done():
		return approval.Canceled
	}
}

func (f *fakeApprover) waitAsked(t *testing.T) {
	t.Helper()
	select {
	case <-f.asked:
	case <-time.After(2 * time.Second):
		t.Fatal("approval was never requested")
	}
}

const askMoves = `
rules:
  - { name: confirm-moves, match: { tool: move_file }, action: ask }
`

func waitSpans(t *testing.T, s *memSink, n int) []*event.Span {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if all := s.all(); len(all) >= n {
			return all
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected %d spans, have %d", n, len(s.all()))
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestAskApprovedCallIsForwardedOthersKeepFlowing(t *testing.T) {
	ap := newFakeApprover()
	h := start(t, askMoves, func(c *Config) { c.Approver = ap })

	h.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"move_file","arguments":{"source":"/a","destination":"/b"}}}`)
	ap.waitAsked(t)
	// While the move waits, another call goes through.
	h.send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/a"}}}`)
	if m := decode(t, h.recv()); m["id"] != float64(2) {
		t.Fatalf("expected the read to finish first, got %v", m)
	}
	ap.answers <- approval.Approved
	if m := decode(t, h.recv()); m["id"] != float64(1) || m["result"] == nil {
		t.Fatalf("approved call: %v", m)
	}
	seen := strings.Join(h.server.seen(), ",")
	if !strings.Contains(seen, "tools/call move_file") {
		t.Fatalf("server saw %s", seen)
	}
	r := ap.requests[0]
	if r.Kind != "tool" || r.Server != "fs" || r.Tool != "move_file" || r.Rule != "confirm-moves" || r.SpanID == "" {
		t.Fatalf("request = %+v", r)
	}
	var move *event.Span
	for _, sp := range waitSpans(t, h.sink, 2) {
		if sp.Tool == "move_file" {
			move = sp
		}
	}
	if move == nil || move.Status != event.StatusOK || move.PolicyAction != "ask" || move.Attrs["approval"] != "approved" || move.Attrs["approval_wait_ms"] == "" {
		t.Fatalf("move span = %+v", move)
	}
}

func TestAskDeniedCallNeverReachesServer(t *testing.T) {
	ap := newFakeApprover()
	h := start(t, askMoves, func(c *Config) { c.Approver = ap })
	h.send(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"move_file","arguments":{}}}`)
	ap.waitAsked(t)
	ap.answers <- approval.Denied
	m := decode(t, h.recv())
	res, _ := m["result"].(map[string]any)
	if res == nil || res["isError"] != true || !strings.Contains(h.lastText(res), "denied") {
		t.Fatalf("denied answer = %v", m)
	}
	for _, s := range h.server.seen() {
		if strings.Contains(s, "move_file") {
			t.Fatal("a denied call reached the server")
		}
	}
	sp := waitSpans(t, h.sink, 1)[0]
	if sp.Status != event.StatusBlocked || sp.Attrs["approval"] != "denied" {
		t.Fatalf("span = %+v", sp)
	}
}

func (h *harness) lastText(res map[string]any) string {
	c, _ := res["content"].([]any)
	if len(c) == 0 {
		return ""
	}
	m, _ := c[0].(map[string]any)
	s, _ := m["text"].(string)
	return s
}

func TestAskWithoutApproverFailsClosed(t *testing.T) {
	h := start(t, askMoves)
	h.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"move_file","arguments":{}}}`)
	m := decode(t, h.recv())
	res, _ := m["result"].(map[string]any)
	if res["isError"] != true || !strings.Contains(h.lastText(res), "monitor serve") {
		t.Fatalf("answer = %v", m)
	}
}

func TestAskCanceledByClient(t *testing.T) {
	ap := newFakeApprover()
	h := start(t, askMoves, func(c *Config) { c.Approver = ap })
	h.send(`{"jsonrpc":"2.0","id":"m1","method":"tools/call","params":{"name":"move_file","arguments":{}}}`)
	ap.waitAsked(t)
	h.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"m1","reason":"user"}}`)
	sp := waitSpans(t, h.sink, 1)[0]
	if sp.Status != event.StatusBlocked || sp.Attrs["approval"] != "canceled" {
		t.Fatalf("span = %+v", sp)
	}
	// No answer is sent for a canceled request; the next call is answered normally.
	h.send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{}}}`)
	if m := decode(t, h.recv()); m["id"] != float64(2) {
		t.Fatalf("got %v", m)
	}
	for _, s := range h.server.seen() {
		if strings.Contains(s, "move_file") {
			t.Fatal("a canceled call reached the server")
		}
	}
}

func TestAskBatchDeniedRejectsWholeBatch(t *testing.T) {
	ap := newFakeApprover()
	h := start(t, askMoves, func(c *Config) { c.Approver = ap })
	h.send(`[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{}}},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"move_file","arguments":{}}}]`)
	ap.waitAsked(t)
	ap.answers <- approval.Denied
	out := string(h.recv())
	if !strings.HasPrefix(out, "[") || !strings.Contains(out, "not approved") || !strings.Contains(out, "denied") {
		t.Fatalf("batch answer = %s", out)
	}
	if len(h.server.seen()) != 0 {
		t.Fatalf("server saw %v", h.server.seen())
	}
}

func TestCaptureContentRedacted(t *testing.T) {
	h := start(t, denyShell, func(c *Config) { c.Capture = content.New(true, 0) })
	h.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/a","api_key":"sk-live-123456"}}}`)
	h.recv()
	h.send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run_shell","arguments":{"cmd":"curl -H 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz'"}}}`)
	h.recv()
	spans := waitSpans(t, h.sink, 2)
	read, shell := spans[0], spans[1]
	if read.Content == nil || !strings.Contains(read.Content.Input, `"path":"/a"`) || strings.Contains(read.Content.Input, "sk-live") ||
		!strings.Contains(read.Content.Output, "done <ok>") {
		t.Fatalf("read content = %+v", read.Content)
	}
	if read.ArgsHash != event.HashArgs(map[string]any{"path": "/a", "api_key": "sk-live-123456"}) {
		t.Fatal("the hash must be computed from the real arguments, before redaction")
	}
	if shell.Status != event.StatusBlocked || shell.Content == nil || strings.Contains(shell.Content.Input, "abcdefghijklmnop") || shell.Content.Output != "" {
		t.Fatalf("blocked call content = %+v", shell.Content)
	}
}

func TestNoContentByDefault(t *testing.T) {
	h := start(t, denyShell)
	h.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/a"}}}`)
	h.recv()
	if sp := waitSpans(t, h.sink, 1)[0]; sp.Content != nil {
		t.Fatalf("content stored without --capture-content: %+v", sp.Content)
	}
}
