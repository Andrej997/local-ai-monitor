// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/approval"
	"github.com/Andrej997/local-ai-monitor/internal/content"
	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
)

func newProxyWith(t *testing.T, provider, upstream string, cfg Config) (*httptest.Server, *captureSink) {
	t.Helper()
	u, _ := url.Parse(upstream)
	sink := &captureSink{}
	cfg.Upstreams = map[string]*url.URL{provider: u}
	cfg.Sink = sink
	if cfg.Policy == nil {
		cfg.Policy = policy.AllowAll
	}
	p := New(cfg)
	mux := http.NewServeMux()
	for _, pre := range p.Prefixes() {
		mux.Handle(pre, p)
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, sink
}

func TestCaptureAnthropicStream(t *testing.T) {
	up, _ := fakeUpstream(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, anthropicStream)
	})
	px, sink := newProxyWith(t, "anthropic", up.URL, Config{Capture: content.New(true, 0)})

	// First turn: the system prompt is captured with the user message.
	post(t, px.URL+"/anthropic/v1/messages",
		`{"model":"m","stream":true,"system":"You are terse.","messages":[{"role":"user","content":"read /tmp/a.txt, my key is sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAA"}]}`, nil)
	sp := sink.wait(t, 1)
	if sp.Content == nil {
		t.Fatal("no content captured")
	}
	var in map[string]any
	if err := json.Unmarshal([]byte(sp.Content.Input), &in); err != nil {
		t.Fatalf("input is not JSON: %s", sp.Content.Input)
	}
	if in["system"] != "You are terse." || strings.Contains(sp.Content.Input, "sk-ant-api03") || !strings.Contains(sp.Content.Input, "[REDACTED:anthropic-key]") {
		t.Fatalf("input = %s", sp.Content.Input)
	}
	var out struct {
		Text      string `json:"text"`
		ToolCalls []struct {
			ID        string         `json:"id"`
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		} `json:"tool_calls"`
	}
	if err := json.Unmarshal([]byte(sp.Content.Output), &out); err != nil {
		t.Fatalf("output is not JSON: %s", sp.Content.Output)
	}
	if out.Text != "Reading it." || len(out.ToolCalls) != 1 || out.ToolCalls[0].Arguments["path"] != "/tmp/a.txt" {
		t.Fatalf("output = %s", sp.Content.Output)
	}

	// A later turn: only what follows the assistant's last message.
	post(t, px.URL+"/anthropic/v1/messages",
		`{"model":"m","stream":true,"system":"You are terse.","messages":[{"role":"user","content":"old question"},{"role":"assistant","content":"old answer"},{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_A","content":"file text"}]}]}`, nil)
	sp = sink.wait(t, 2)
	if strings.Contains(sp.Content.Input, "old question") || strings.Contains(sp.Content.Input, "terse") || !strings.Contains(sp.Content.Input, "file text") {
		t.Fatalf("later turn input = %s", sp.Content.Input)
	}
}

func TestCaptureOpenAIChatAndResponses(t *testing.T) {
	up, _ := fakeUpstream(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/responses") {
			io.WriteString(w, `{"id":"resp_1","model":"gpt-x","status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"Hi there"}]},{"type":"function_call","call_id":"c1","name":"lookup","arguments":"{\"q\":\"x\"}"}],"usage":{"input_tokens":3,"output_tokens":4}}`)
			return
		}
		io.WriteString(w, `{"id":"cc_1","model":"gpt-x","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"Hello!"}}],"usage":{"prompt_tokens":5,"completion_tokens":2}}`)
	})
	px, sink := newProxyWith(t, "openai", up.URL, Config{Capture: content.New(true, 0)})

	post(t, px.URL+"/openai/v1/chat/completions", `{"model":"gpt-x","messages":[{"role":"system","content":"sys"},{"role":"user","content":"hi, mail me at a@b.co"}]}`, nil)
	sp := sink.wait(t, 1)
	if !strings.Contains(sp.Content.Input, `"sys"`) || !strings.Contains(sp.Content.Input, "[REDACTED:email]") || !strings.Contains(sp.Content.Output, "Hello!") {
		t.Fatalf("chat content = %+v", sp.Content)
	}

	post(t, px.URL+"/openai/v1/responses", `{"model":"gpt-x","instructions":"be brief","input":"question"}`, nil)
	sp = sink.wait(t, 2)
	if !strings.Contains(sp.Content.Input, "be brief") || !strings.Contains(sp.Content.Output, "Hi there") || !strings.Contains(sp.Content.Output, `"q":"x"`) {
		t.Fatalf("responses content = %+v", sp.Content)
	}
}

type answerApprover struct {
	o   approval.Outcome
	got []approval.Request
}

func (a *answerApprover) Timeout() time.Duration { return 30 * time.Second }
func (a *answerApprover) Ask(_ context.Context, r approval.Request) approval.Outcome {
	a.got = append(a.got, r)
	return a.o
}

func TestAskModel(t *testing.T) {
	up, calls := fakeUpstream(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"msg_1","model":"claude-opus-4-1","stop_reason":"end_turn","content":[],"usage":{"input_tokens":1,"output_tokens":1}}`)
	})
	pol, err := policy.Parse([]byte(`
rules:
  - { name: confirm-opus, match: { provider: anthropic, model: "claude-opus*" }, action: ask }
`))
	if err != nil {
		t.Fatal(err)
	}
	ap := &answerApprover{o: approval.Denied}
	px, sink := newProxyWith(t, "anthropic", up.URL, Config{Policy: func() *policy.Policy { return pol }, Approver: ap})

	body := `{"model":"claude-opus-4-1","messages":[{"role":"user","content":"hi"}]}`
	resp, b := post(t, px.URL+"/anthropic/v1/messages", body, map[string]string{"User-Agent": "claude-cli/2"})
	if resp.StatusCode != 403 || !strings.Contains(string(b), "permission_error") || !strings.Contains(string(b), "denied") {
		t.Fatalf("denied: %d %s", resp.StatusCode, b)
	}
	if len(*calls) != 0 {
		t.Fatal("a denied call reached the provider")
	}
	sp := sink.wait(t, 1)
	if sp.Status != event.StatusBlocked || sp.Attrs["approval"] != "denied" || sp.PolicyAction != "ask" {
		t.Fatalf("span = %+v", sp)
	}
	if r := ap.got[0]; r.Kind != "llm" || r.Provider != "anthropic" || r.Model != "claude-opus-4-1" || r.Client != "claude-cli" || r.Rule != "confirm-opus" {
		t.Fatalf("request = %+v", r)
	}

	ap.o = approval.Approved
	resp, _ = post(t, px.URL+"/anthropic/v1/messages", body, nil)
	if resp.StatusCode != 200 || len(*calls) != 1 {
		t.Fatalf("approved: %d, upstream calls %d", resp.StatusCode, len(*calls))
	}
	if sp := sink.wait(t, 2); sp.Status != event.StatusOK || sp.Attrs["approval"] != "approved" {
		t.Fatalf("span = %+v", sp)
	}

	// No approver at all: denied with a hint.
	px2, _ := newProxyWith(t, "anthropic", up.URL, Config{Policy: func() *policy.Policy { return pol }})
	resp, b = post(t, px2.URL+"/anthropic/v1/messages", body, nil)
	if resp.StatusCode != 403 || !strings.Contains(string(b), "monitor serve") {
		t.Fatalf("no approver: %d %s", resp.StatusCode, b)
	}
}

// The model's tool-call arguments are redacted when the response is captured.
func TestOutputToolCallArgsRedacted(t *testing.T) {
	c := content.New(true, 0)
	r := respInfo{
		ToolCalls: []event.ToolCall{{ID: "toolu_1", Name: "Bash"}},
		CallArgs:  []string{`{"command":"echo jmbg 0101990710008 lozinka je Hunter2Tajna"}`},
	}
	got := c.Value(output(r))
	for _, gone := range []string{"0101990710008", "Hunter2Tajna"} {
		if strings.Contains(got, gone) {
			t.Errorf("%q not redacted: %s", gone, got)
		}
	}
	if !strings.Contains(got, "toolu_1") || !strings.Contains(got, "[REDACTED:jmbg]") {
		t.Errorf("unexpected output: %s", got)
	}
}
