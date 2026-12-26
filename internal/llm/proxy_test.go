// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package llm

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
)

type captureSink struct {
	mu    sync.Mutex
	spans []*event.Span
}

func (c *captureSink) Emit(s *event.Span, _ bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.spans = append(c.spans, s)
}

// last returns the newest span once n spans exist: the proxy records a call
// after the client may already have read the whole response.
func (c *captureSink) wait(t *testing.T, n int) *event.Span {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		c.mu.Lock()
		if len(c.spans) >= n {
			sp := c.spans[n-1]
			c.mu.Unlock()
			return sp
		}
		c.mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatalf("expected %d spans", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (c *captureSink) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.spans)
}

type upstreamCall struct {
	path    string
	headers http.Header
	body    []byte
}

// fakeUpstream answers with handler and records what it received.
func fakeUpstream(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, body []byte)) (*httptest.Server, *[]upstreamCall) {
	t.Helper()
	var mu sync.Mutex
	var calls []upstreamCall
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, upstreamCall{path: r.URL.Path, headers: r.Header.Clone(), body: b})
		mu.Unlock()
		handler(w, r, b)
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func newTestProxy(t *testing.T, provider, upstream string, pol *policy.Policy) (*httptest.Server, *captureSink) {
	t.Helper()
	u, _ := url.Parse(upstream)
	sink := &captureSink{}
	if pol == nil {
		pol = policy.AllowAll()
	}
	p := New(Config{Upstreams: map[string]*url.URL{provider: u}, Policy: func() *policy.Policy { return pol }, Sink: sink})
	mux := http.NewServeMux()
	for _, pre := range p.Prefixes() {
		mux.Handle(pre, p)
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, sink
}

func post(t *testing.T, url, body string, hdr map[string]string) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

const anthropicStream = `event: message_start
data: {"type":"message_start","message":{"id":"msg_1","model":"claude-sonnet-4-5-20250929","usage":{"input_tokens":120,"cache_read_input_tokens":1000,"cache_creation_input_tokens":0,"output_tokens":1}}}

event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Reading it."}}

event: content_block_start
data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_A","name":"mcp__filesystem__read_file","input":{}}}

event: content_block_delta
data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"path\": \"/tmp/"}}

event: content_block_delta
data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"a.txt\", \"limit\": 5}"}}

event: content_block_stop
data: {"type":"content_block_stop","index":1}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":42}}

event: message_stop
data: {"type":"message_stop"}

`

func TestAnthropicStreamToolUseAndContinuation(t *testing.T) {
	up, calls := fakeUpstream(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		if strings.Contains(string(body), "tool_result") {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"id":"msg_2","model":"claude-sonnet-4-5-20250929","stop_reason":"end_turn","content":[{"type":"text","text":"done"}],"usage":{"input_tokens":200,"output_tokens":5}}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Request-Id", "req_123")
		// Arbitrary chunk boundaries must not matter.
		for i := 0; i < len(anthropicStream); i += 37 {
			end := min(i+37, len(anthropicStream))
			io.WriteString(w, anthropicStream[i:end])
			w.(http.Flusher).Flush()
		}
	})
	px, sink := newTestProxy(t, "anthropic", up.URL, nil)

	resp, got := post(t, px.URL+"/anthropic/v1/messages",
		`{"model":"claude-sonnet-4-5","stream":true,"max_tokens":100,"tools":[{"name":"mcp__filesystem__read_file"}],"messages":[{"role":"user","content":"read /tmp/a.txt"}]}`,
		map[string]string{"x-api-key": "sk-ant-secret", "anthropic-version": "2023-06-01", "User-Agent": "claude-cli/2.0.0 (external, cli)", "Origin": "http://localhost:3000"})
	if resp.StatusCode != 200 || string(got) != anthropicStream {
		t.Fatalf("client got %d and different bytes:\n%s", resp.StatusCode, got)
	}
	c := (*calls)[0]
	if c.path != "/v1/messages" || c.headers.Get("X-Api-Key") != "sk-ant-secret" || c.headers.Get("Anthropic-Version") != "2023-06-01" {
		t.Fatalf("upstream got path %q headers %v", c.path, c.headers)
	}
	if c.headers.Get("Origin") != "" {
		t.Fatal("Origin must not be forwarded")
	}

	sp := sink.wait(t, 1)
	if sp.Kind != "llm.chat" || sp.Provider != "anthropic" || sp.Model != "claude-sonnet-4-5-20250929" || sp.Status != event.StatusOK {
		t.Fatalf("span = %+v", sp)
	}
	if sp.InputTokens != 120 || sp.CacheReadTokens != 1000 || sp.OutputTokens != 42 {
		t.Fatalf("tokens in=%d cache=%d out=%d", sp.InputTokens, sp.CacheReadTokens, sp.OutputTokens)
	}
	if sp.ClientName != "claude-cli" || sp.Attrs["stop_reason"] != "tool_use" || sp.Attrs["request_id"] != "req_123" {
		t.Fatalf("attrs = %v client=%q", sp.Attrs, sp.ClientName)
	}
	if k := sp.Attrs["api_key"]; !strings.HasPrefix(k, "sha256:") || strings.Contains(k, "secret") {
		t.Fatalf("api key attr = %q", k)
	}
	var tcs []event.ToolCall
	_ = json.Unmarshal([]byte(sp.Attrs["tool_calls"]), &tcs)
	want := event.HashArgs(map[string]any{"path": "/tmp/a.txt", "limit": float64(5)})
	if len(tcs) != 1 || tcs[0].ID != "toolu_A" || tcs[0].Name != "mcp__filesystem__read_file" || tcs[0].ArgsHash != want {
		t.Fatalf("tool calls = %+v, want hash %s", tcs, want)
	}
	first := sp

	// The next request answers toolu_A, so it continues the same trace.
	post(t, px.URL+"/anthropic/v1/messages",
		`{"model":"claude-sonnet-4-5","messages":[{"role":"user","content":"read /tmp/a.txt"},{"role":"assistant","content":[{"type":"tool_use","id":"toolu_A","name":"x","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_A","content":"hi"}]}]}`, nil)
	sp = sink.wait(t, 2)
	if sp.TraceID != first.TraceID || sp.ParentID != first.SpanID || sp.LinkKind != event.LinkHeuristic {
		t.Fatalf("continuation: trace %s parent %s link %s; first trace %s span %s", sp.TraceID, sp.ParentID, sp.LinkKind, first.TraceID, first.SpanID)
	}
	if sp.Attrs["stop_reason"] != "end_turn" || sp.InputTokens != 200 {
		t.Fatalf("non-stream span = %+v", sp)
	}

	// A fresh prompt starts a new trace.
	post(t, px.URL+"/anthropic/v1/messages", `{"model":"claude-sonnet-4-5","messages":[{"role":"user","content":"tool_result? no, new task"}]}`, nil)
	if sp2 := sink.wait(t, 3); sp2.TraceID == first.TraceID {
		t.Fatal("a new prompt must start a new trace")
	}
}

func TestBlockedModel(t *testing.T) {
	up, calls := fakeUpstream(t, func(w http.ResponseWriter, r *http.Request, body []byte) {})
	pol, err := policy.Parse([]byte(`
rules:
  - name: no-opus
    match: { provider: anthropic, model: "claude-opus*" }
    action: deny
`))
	if err != nil {
		t.Fatal(err)
	}
	px, sink := newTestProxy(t, "anthropic", up.URL, pol)
	resp, body := post(t, px.URL+"/anthropic/v1/messages", `{"model":"claude-opus-4-1","stream":true,"messages":[]}`, nil)
	if resp.StatusCode != 403 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var e struct {
		Type  string `json:"type"`
		Error struct {
			Type, Message string
		} `json:"error"`
	}
	if json.Unmarshal(body, &e) != nil || e.Type != "error" || e.Error.Type != "permission_error" || !strings.Contains(e.Error.Message, "no-opus") {
		t.Fatalf("body = %s", body)
	}
	if len(*calls) != 0 {
		t.Fatal("a blocked request reached the provider")
	}
	sp := sink.wait(t, 1)
	if sp.Status != event.StatusBlocked || sp.PolicyRule != "no-opus" || !sp.PolicyEnforced {
		t.Fatalf("span = %+v", sp)
	}

	// count_tokens for an allowed model is passed through and not recorded.
	n := sink.count()
	post(t, px.URL+"/anthropic/v1/messages/count_tokens", `{"model":"claude-haiku-4-5","messages":[]}`, nil)
	if len(*calls) != 1 || sink.count() != n {
		t.Fatalf("count_tokens: upstream calls %d, spans %d→%d", len(*calls), n, sink.count())
	}
}

func TestDryRunRecordsWouldBlock(t *testing.T) {
	up, calls := fakeUpstream(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		io.WriteString(w, `{"id":"m","model":"gpt-4o","choices":[]}`)
	})
	pol, _ := policy.Parse([]byte("mode: dry-run\nrules:\n  - {name: no-gpt4, match: {model: 'gpt-4*'}, action: deny}\n"))
	px, sink := newTestProxy(t, "openai", up.URL, pol)
	resp, _ := post(t, px.URL+"/openai/v1/chat/completions", `{"model":"gpt-4o","messages":[]}`, nil)
	if resp.StatusCode != 200 || len(*calls) != 1 {
		t.Fatalf("dry-run must forward: status %d calls %d", resp.StatusCode, len(*calls))
	}
	sp := sink.wait(t, 1)
	if sp.Status != event.StatusOK || sp.PolicyAction != "deny" || sp.PolicyEnforced {
		t.Fatalf("span = %+v", sp)
	}
}

func TestOpenAIChatStreamToolCalls(t *testing.T) {
	stream := strings.Join([]string{
		`data: {"id":"c1","model":"gpt-4.1-2025","choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"read_file","arguments":""}}]}}]}`,
		`data: {"id":"c1","model":"gpt-4.1-2025","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"path\":"}}]}}]}`,
		`data: {"id":"c1","model":"gpt-4.1-2025","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"/x\"}"}}]}}]}`,
		`data: {"id":"c1","model":"gpt-4.1-2025","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
		`data: {"id":"c1","model":"gpt-4.1-2025","choices":[],"usage":{"prompt_tokens":50,"completion_tokens":9,"prompt_tokens_details":{"cached_tokens":20}}}`,
		`data: [DONE]`, ``, ``}, "\n\n")
	up, _ := fakeUpstream(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		if strings.Contains(string(body), `"role":"tool"`) {
			io.WriteString(w, `{"id":"c2","model":"gpt-4.1-2025","choices":[{"index":0,"message":{"content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":70,"completion_tokens":2}}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		io.WriteString(w, stream)
	})
	px, sink := newTestProxy(t, "openai", up.URL+"/v1", nil)
	_, got := post(t, px.URL+"/openai/chat/completions", `{"model":"gpt-4.1","stream":true,"messages":[{"role":"user","content":"hi"}]}`, map[string]string{"Authorization": "Bearer sk-proj-x"})
	if string(got) != stream {
		t.Fatalf("client got different bytes")
	}
	sp := sink.wait(t, 1)
	if sp.Model != "gpt-4.1-2025" || sp.InputTokens != 30 || sp.CacheReadTokens != 20 || sp.OutputTokens != 9 || sp.Attrs["stop_reason"] != "tool_calls" {
		t.Fatalf("span = %+v", sp)
	}
	var tcs []event.ToolCall
	_ = json.Unmarshal([]byte(sp.Attrs["tool_calls"]), &tcs)
	if len(tcs) != 1 || tcs[0].ID != "call_1" || tcs[0].ArgsHash != event.HashArgs(map[string]any{"path": "/x"}) {
		t.Fatalf("tool calls = %+v", tcs)
	}
	first := sp
	post(t, px.URL+"/openai/chat/completions", `{"model":"gpt-4.1","messages":[{"role":"user","content":"hi"},{"role":"assistant","tool_calls":[{"id":"call_1"}]},{"role":"tool","tool_call_id":"call_1","content":"data"}]}`, nil)
	if sp := sink.wait(t, 2); sp.TraceID != first.TraceID || sp.ParentID != first.SpanID {
		t.Fatalf("continuation not linked: %+v", sp)
	}
}

func TestOpenAIResponsesAndErrors(t *testing.T) {
	up, _ := fakeUpstream(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		if strings.Contains(string(body), "overload") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(429)
			io.WriteString(w, `{"error":{"message":"Rate limit reached","type":"rate_limit_error"}}`)
			return
		}
		io.WriteString(w, `{"id":"resp_1","model":"o4-mini","status":"completed","output":[{"type":"function_call","call_id":"fc_1","name":"search","arguments":"{\"q\":\"go\"}"}],"usage":{"input_tokens":10,"output_tokens":3}}`)
	})
	px, sink := newTestProxy(t, "openai", up.URL, nil)
	post(t, px.URL+"/openai/v1/responses", `{"model":"o4-mini","input":"find go"}`, map[string]string{"X-Monitor-Trace": "task-42"})
	sp := sink.wait(t, 1)
	if sp.TraceID != "task-42" || sp.LinkKind != event.LinkExplicit || !strings.Contains(sp.Attrs["tool_calls"], "fc_1") || sp.InputTokens != 10 {
		t.Fatalf("responses span = %+v", sp)
	}
	post(t, px.URL+"/openai/v1/responses", `{"model":"o4-mini","previous_response_id":"resp_1","input":[{"type":"function_call_output","call_id":"fc_1","output":"x"}]}`, nil)
	if sp2 := sink.wait(t, 2); sp2.TraceID != "task-42" || sp2.ParentID != sp.SpanID {
		t.Fatalf("previous_response_id not linked: %+v", sp2)
	}

	resp, body := post(t, px.URL+"/openai/v1/chat/completions", `{"model":"gpt-4.1","messages":[{"role":"user","content":"overload"}]}`, nil)
	if resp.StatusCode != 429 || !bytes.Contains(body, []byte("Rate limit")) {
		t.Fatalf("error not passed through: %d %s", resp.StatusCode, body)
	}
	if sp := sink.wait(t, 3); sp.Status != event.StatusError || sp.Error != "HTTP 429: Rate limit reached" {
		t.Fatalf("error span = %+v", sp)
	}
}

func TestForeignOriginRejected(t *testing.T) {
	up, calls := fakeUpstream(t, func(w http.ResponseWriter, r *http.Request, body []byte) {})
	px, _ := newTestProxy(t, "anthropic", up.URL, nil)
	resp, _ := post(t, px.URL+"/anthropic/v1/messages", `{"model":"m"}`, map[string]string{"Origin": "https://evil.example"})
	if resp.StatusCode != 403 || len(*calls) != 0 {
		t.Fatalf("status %d, upstream calls %d", resp.StatusCode, len(*calls))
	}
}

func TestSSEParserSplitsAnywhere(t *testing.T) {
	in := "event: a\ndata: 1\r\ndata: 2\n\n: comment\n\nevent: b\ndata: {\"x\":1}\n\ndata: tail"
	for size := 1; size < len(in); size++ {
		var got []string
		p := newSSEParser(func(n string, d []byte) { got = append(got, n+"="+string(d)) })
		for i := 0; i < len(in); i += size {
			p.write([]byte(in[i:min(i+size, len(in))]))
		}
		p.close()
		if strings.Join(got, "|") != "a=1\n2|b={\"x\":1}|=tail" {
			t.Fatalf("chunk %d: %q", size, got)
		}
	}
}
