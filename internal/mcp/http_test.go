// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package mcp

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
)

// fakeUpstream is a Streamable HTTP MCP server. Requests whose body
// contains "sse" are answered as an event stream, the rest as JSON.
type fakeUpstream struct {
	mu       sync.Mutex
	received []string
	headers  []http.Header
}

func (f *fakeUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.received = append(f.received, string(body))
	f.headers = append(f.headers, r.Header.Clone())
	f.mu.Unlock()

	var m message
	json.Unmarshal(body, &m)
	if !m.hasID() {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	result := `{}`
	switch m.Method {
	case "initialize":
		w.Header().Set("Mcp-Session-Id", "sess-42")
		result = `{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"up","version":"2"}}`
	case "tools/list":
		result = `{"tools":[{"name":"search"},{"name":"delete_everything"}]}`
	case "tools/call":
		result = `{"content":[{"type":"text","text":"ok"}]}`
	}
	resp := `{"jsonrpc":"2.0","id":` + string(m.ID) + `,"result":` + result + `}`
	if strings.Contains(string(body), "sse") {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, ": keepalive\n\nid: 1\nevent: message\ndata: "+resp+"\n\n")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, resp)
}

func (f *fakeUpstream) bodies() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.received...)
}

func newHTTPHarness(t *testing.T, policyYAML string) (*httptest.Server, *fakeUpstream, *memSink) {
	t.Helper()
	pol, err := policy.Parse([]byte(policyYAML))
	if err != nil {
		t.Fatal(err)
	}
	up := &fakeUpstream{}
	upSrv := httptest.NewServer(up)
	t.Cleanup(upSrv.Close)
	upURL, _ := url.Parse(upSrv.URL + "/mcp")

	sink := &memSink{}
	px := NewHTTPProxy(HTTPConfig{
		Upstream: func(name string) (*url.URL, bool) { return upURL, name == "remote" },
		Policy:   func() *policy.Policy { return pol },
		Sink:     sink,
	})
	srv := httptest.NewServer(px)
	t.Cleanup(srv.Close)
	return srv, up, sink
}

func post(t *testing.T, srv *httptest.Server, path, body string, hdr map[string]string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", srv.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

const denyDelete = `
rules:
  - { name: no-delete, match: { server: remote, tool: "delete_*" }, action: deny }
`

func TestHTTPAllowedCallAndHeaders(t *testing.T) {
	srv, up, sink := newHTTPHarness(t, denyDelete)
	resp, body := post(t, srv, "/mcp/remote",
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search"}}`,
		map[string]string{"Authorization": "Bearer secret", "Origin": "http://localhost:3000"})
	if resp.StatusCode != 200 || !strings.Contains(body, `"text":"ok"`) {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	h := up.headers[0]
	if h.Get("Authorization") != "Bearer secret" {
		t.Error("Authorization must reach the upstream")
	}
	if h.Get("Origin") != "" {
		t.Error("the local Origin must not be sent upstream")
	}
	if sp := sink.all(); len(sp) != 1 || sp[0].Status != event.StatusOK || sp[0].Server != "remote" {
		t.Fatalf("spans: %+v", sp)
	}
}

func TestHTTPBlockedCallNeverReachesUpstream(t *testing.T) {
	srv, up, sink := newHTTPHarness(t, denyDelete)
	resp, body := post(t, srv, "/mcp/remote",
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"delete_everything"}}`, nil)
	if resp.StatusCode != 200 || !strings.Contains(body, `"isError":true`) || !strings.Contains(body, "no-delete") {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	if len(up.bodies()) != 0 {
		t.Fatal("blocked call reached the upstream")
	}
	if sink.all()[0].Status != event.StatusBlocked {
		t.Fatal("blocked span not recorded")
	}
}

func TestHTTPFiltersToolsListInJSONAndSSE(t *testing.T) {
	srv, _, sink := newHTTPHarness(t, denyDelete)
	_, body := post(t, srv, "/mcp/remote", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, nil)
	if strings.Contains(body, "delete_everything") || !strings.Contains(body, "search") {
		t.Fatalf("JSON tools/list not filtered: %s", body)
	}

	resp, body := post(t, srv, "/mcp/remote", `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"x":"sse"}}}`, nil)
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type %q", ct)
	}
	if strings.Contains(body, "delete_everything") || !strings.Contains(body, "search") {
		t.Fatalf("SSE tools/list not filtered: %s", body)
	}
	// SSE framing survives: comment, id and event lines, blank-line separators.
	for _, want := range []string{": keepalive\n\n", "id: 1\n", "event: message\n", "data: {"} {
		if !strings.Contains(body, want) {
			t.Errorf("SSE stream lost %q:\n%s", want, body)
		}
	}
	if n := len(sink.all()); n != 2 {
		t.Fatalf("want 2 spans, got %d", n)
	}
}

func TestHTTPSessionKeepsClientName(t *testing.T) {
	srv, _, sink := newHTTPHarness(t, denyDelete)
	resp, _ := post(t, srv, "/mcp/remote",
		`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"clientInfo":{"name":"cursor"}}}`, nil)
	sid := resp.Header.Get("Mcp-Session-Id")
	if sid != "sess-42" {
		t.Fatalf("session id not passed through: %q", sid)
	}
	post(t, srv, "/mcp/remote", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search"}}`,
		map[string]string{"Mcp-Session-Id": sid})
	sp := sink.all()
	if sp[1].ClientName != "cursor" || sp[1].TraceID != sp[0].TraceID {
		t.Fatalf("session not kept: %+v", sp[1])
	}
}

func TestHTTPRejectsNonLocalCallers(t *testing.T) {
	srv, up, _ := newHTTPHarness(t, denyDelete)
	for name, hdr := range map[string]map[string]string{
		"foreign origin (browser page)": {"Origin": "https://evil.example"},
		"null origin":                   {"Origin": "null"},
	} {
		resp, _ := post(t, srv, "/mcp/remote", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, hdr)
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: status %d", name, resp.StatusCode)
		}
	}
	// DNS rebinding: a request that names another host.
	req, _ := http.NewRequest("POST", srv.URL+"/mcp/remote", strings.NewReader(`{}`))
	req.Host = "evil.example:8787"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("foreign Host: status %d", resp.StatusCode)
	}
	if len(up.bodies()) != 0 {
		t.Fatal("rejected requests reached the upstream")
	}
}

func TestHTTPUnknownServer(t *testing.T) {
	srv, _, _ := newHTTPHarness(t, denyDelete)
	resp, _ := post(t, srv, "/mcp/nope", `{}`, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d", resp.StatusCode)
	}
}
