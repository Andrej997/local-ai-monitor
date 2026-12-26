// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
)

// fakeServer is a minimal MCP server on stdio.
type fakeServer struct {
	mu       sync.Mutex
	received []string // methods (and tool names) it saw
}

func (f *fakeServer) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.received...)
}

func (f *fakeServer) serve(in io.Reader, out io.WriteCloser) {
	defer out.Close()
	_ = readLines(in, func(line []byte) error {
		if line[0] == '[' {
			var items []json.RawMessage
			json.Unmarshal(line, &items)
			var resps []json.RawMessage
			for _, it := range items {
				if r := f.answer(it); r != nil {
					resps = append(resps, r)
				}
			}
			b, _ := json.Marshal(resps)
			out.Write(append(b, '\n'))
			return nil
		}
		if r := f.answer(line); r != nil {
			out.Write(append(r, '\n'))
		}
		return nil
	})
}

func (f *fakeServer) answer(raw []byte) []byte {
	var m message
	json.Unmarshal(raw, &m)
	var p struct {
		Name string `json:"name"`
	}
	json.Unmarshal(m.Params, &p)
	f.mu.Lock()
	f.received = append(f.received, strings.TrimSuffix(m.Method+" "+p.Name, " "))
	f.mu.Unlock()
	if !m.hasID() {
		return nil
	}
	var result string
	switch m.Method {
	case "initialize":
		result = `{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"fake","version":"1.0"}}`
	case "tools/list":
		result = `{"tools":[{"name":"read_file","inputSchema":{}},{"name":"run_shell","inputSchema":{}},{"name":"write_file","inputSchema":{}}]}`
	case "tools/call":
		result = `{"content":[{"type":"text","text":"done <ok>"}]}`
	default:
		result = `{}`
	}
	return []byte(`{"jsonrpc":"2.0","id":` + string(m.ID) + `,"result":` + result + `}`)
}

type memSink struct {
	mu    sync.Mutex
	spans []*event.Span
}

func (s *memSink) Emit(sp *event.Span, _ bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.spans = append(s.spans, sp)
}

func (s *memSink) all() []*event.Span {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*event.Span(nil), s.spans...)
}

type harness struct {
	t        *testing.T
	clientIn *io.PipeWriter
	lines    chan []byte
	server   *fakeServer
	sink     *memSink
	done     chan error
}

func start(t *testing.T, policyYAML string, opts ...func(*Config)) *harness {
	t.Helper()
	pol, err := policy.Parse([]byte(policyYAML))
	if err != nil {
		t.Fatal(err)
	}
	cInR, cInW := io.Pipe()
	cOutR, cOutW := io.Pipe()
	sInR, sInW := io.Pipe()
	sOutR, sOutW := io.Pipe()

	h := &harness{t: t, clientIn: cInW, lines: make(chan []byte, 16), server: &fakeServer{}, sink: &memSink{}, done: make(chan error, 1)}
	go h.server.serve(sInR, sOutW)

	cfg := Config{ServerName: "fs", SessionID: "sess", Policy: func() *policy.Policy { return pol }, Sink: h.sink}
	for _, o := range opts {
		o(&cfg)
	}
	px := NewProxy(cfg)
	go func() {
		h.done <- px.Run(cInR, cOutW, sInW, sOutR)
		cOutW.Close()
	}()
	go func() {
		br := bufio.NewReader(cOutR)
		for {
			line, err := br.ReadBytes('\n')
			if len(line) > 0 {
				h.lines <- bytes.TrimSpace(line)
			}
			if err != nil {
				close(h.lines)
				return
			}
		}
	}()
	t.Cleanup(h.stop)
	return h
}

func (h *harness) send(s string) {
	h.t.Helper()
	if _, err := h.clientIn.Write([]byte(s + "\n")); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) recv() []byte {
	h.t.Helper()
	select {
	case l, ok := <-h.lines:
		if !ok {
			h.t.Fatal("client output closed")
		}
		return l
	case <-time.After(2 * time.Second):
		h.t.Fatal("timed out waiting for a response")
	}
	return nil
}

func (h *harness) stop() {
	h.clientIn.Close()
	select {
	case <-h.done:
	case <-time.After(2 * time.Second):
		h.t.Error("proxy did not stop after the client closed")
	}
}

func decode(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("bad JSON %s: %v", b, err)
	}
	return m
}

const denyShell = `
rules:
  - { name: no-shell, match: { tool: "*shell*" }, action: deny }
`

func TestAllowedCallReachesServer(t *testing.T) {
	h := start(t, denyShell)
	h.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/a"}}}`)
	resp := decode(t, h.recv())
	if resp["error"] != nil || resp["result"].(map[string]any)["isError"] == true {
		t.Fatalf("unexpected: %v", resp)
	}
	if got := h.server.seen(); len(got) != 1 || got[0] != "tools/call read_file" {
		t.Fatalf("server saw %v", got)
	}
	sp := h.sink.all()
	if len(sp) != 1 || sp[0].Status != event.StatusOK || sp[0].Tool != "read_file" || sp[0].ArgsHash == "" {
		t.Fatalf("span: %+v", sp[0])
	}
}

func TestBlockedCallNeverReachesServer(t *testing.T) {
	h := start(t, denyShell)
	h.send(`{"jsonrpc":"2.0","id":"abc","method":"tools/call","params":{"name":"run_shell","arguments":{"cmd":"rm -rf /"}}}`)
	resp := decode(t, h.recv())
	if resp["id"] != "abc" {
		t.Fatalf("id not echoed: %v", resp)
	}
	res := resp["result"].(map[string]any)
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)
	if res["isError"] != true || !strings.Contains(text, "no-shell") {
		t.Fatalf("want a tool error naming the rule, got %v", resp)
	}
	// Sync on a later allowed call, then check the server never saw run_shell.
	h.send(`{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	h.recv()
	for _, m := range h.server.seen() {
		if strings.Contains(m, "run_shell") {
			t.Fatal("blocked call reached the server")
		}
	}
	sp := h.sink.all()
	if sp[0].Status != event.StatusBlocked || sp[0].PolicyRule != "no-shell" {
		t.Fatalf("span: %+v", sp[0])
	}
}

func TestToolsListHidesDeniedTools(t *testing.T) {
	h := start(t, denyShell)
	h.send(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	resp := decode(t, h.recv())
	tools := resp["result"].(map[string]any)["tools"].([]any)
	var names []string
	for _, tl := range tools {
		names = append(names, tl.(map[string]any)["name"].(string))
	}
	if strings.Join(names, ",") != "read_file,write_file" {
		t.Fatalf("tools: %v", names)
	}
	if h.sink.all()[0].Attrs["hidden_tools"] != "1" {
		t.Fatalf("attrs: %v", h.sink.all()[0].Attrs)
	}
}

func TestResponsesPassThroughByteForByte(t *testing.T) {
	h := start(t, denyShell)
	h.send(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read_file"}}`)
	got := string(h.recv())
	want := `{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"done <ok>"}]}}`
	if got != want {
		t.Fatalf("response altered:\n got %s\nwant %s", got, want)
	}
}

func TestDryRunRecordsButDoesNotBlock(t *testing.T) {
	h := start(t, "mode: dry-run\n"+denyShell)
	h.send(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if n := len(decode(t, h.recv())["result"].(map[string]any)["tools"].([]any)); n != 3 {
		t.Fatalf("dry-run must not hide tools, got %d", n)
	}
	h.send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run_shell"}}`)
	h.recv()
	sp := h.sink.all()[1]
	if sp.Status != event.StatusOK || sp.PolicyAction != "deny" || sp.PolicyEnforced {
		t.Fatalf("want a would-block span, got %+v", sp)
	}
}

func TestBlockedNotificationIsDropped(t *testing.T) {
	h := start(t, denyShell)
	h.send(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"run_shell"}}`)
	h.send(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	h.recv()
	for _, m := range h.server.seen() {
		if strings.Contains(m, "run_shell") {
			t.Fatal("a tools/call without an id bypassed the policy")
		}
	}
}

func TestBatchWithBlockedCallIsRejectedWhole(t *testing.T) {
	h := start(t, denyShell)
	h.send(`[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"}},` +
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run_shell"}}]`)
	var resps []map[string]any
	if err := json.Unmarshal(h.recv(), &resps); err != nil || len(resps) != 2 {
		t.Fatalf("want 2 responses, got %v (%v)", resps, err)
	}
	h.send(`{"jsonrpc":"2.0","id":3,"method":"ping"}`)
	h.recv()
	if got := h.server.seen(); len(got) != 1 || got[0] != "ping" {
		t.Fatalf("nothing from the batch may reach the server, it saw %v", got)
	}
}

func TestAllowedBatchIsForwarded(t *testing.T) {
	h := start(t, denyShell)
	h.send(`[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"}},` +
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}]`)
	var resps []map[string]any
	json.Unmarshal(h.recv(), &resps)
	if len(resps) != 2 {
		t.Fatalf("got %v", resps)
	}
	// tools/list inside a batch is filtered too.
	tools := resps[1]["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 2 {
		t.Fatalf("batched tools/list not filtered: %v", tools)
	}
}

func TestMalformedCallIsBlocked(t *testing.T) {
	h := start(t, denyShell)
	h.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":["not","an","object"]}}`)
	resp := decode(t, h.recv())
	if resp["error"] == nil {
		t.Fatalf("want a JSON-RPC error, got %v", resp)
	}
}

func TestInitializeCapturesClientAndServer(t *testing.T) {
	h := start(t, "")
	h.send(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"claude-ai","version":"0.1"},"capabilities":{}}}`)
	h.recv()
	sp := h.sink.all()[0]
	if sp.ClientName != "claude-ai" || sp.Attrs["server_info"] != "fake@1.0" || sp.Kind != "mcp.initialize" {
		t.Fatalf("span: %+v", sp)
	}
}
