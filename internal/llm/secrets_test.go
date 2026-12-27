// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package llm

import (
	"strings"
	"testing"

	"github.com/Andrej997/local-ai-monitor/internal/policy"
)

const awsKey = "AKIAABCDEFGHIJKLMNOP"

func TestSecretInRequestRecorded(t *testing.T) {
	up, calls := fakeUpstream(t, okAnthropic)
	srv, sink := newProxyWith(t, "anthropic", up.URL, Config{})

	post(t, srv.URL+"/anthropic/v1/messages", anthropicTurn("AWS_ACCESS_KEY_ID="+awsKey), nil)
	sp := sink.wait(t, 1)
	if sp.Attrs["secrets"] != "aws-key" || sp.Attrs["taint"] != "secrets" {
		t.Fatalf("attrs: %v", sp.Attrs)
	}
	// Recording only: the key still goes out.
	if !strings.Contains(string((*calls)[0].body), awsKey) {
		t.Fatal("body changed without masking")
	}
	// Only the new turn counts: the next turn, with the key in the history, is clean.
	next := `{"model":"claude-x","messages":[{"role":"user","content":"` + awsKey + `"},{"role":"assistant","content":"ok"},{"role":"user","content":"thanks"}]}`
	post(t, srv.URL+"/anthropic/v1/messages", next, nil)
	if sp := sink.wait(t, 2); sp.Attrs["secrets"] != "" {
		t.Fatalf("history counted again: %v", sp.Attrs)
	}
}

func TestSecretInRequestBlocked(t *testing.T) {
	pol, err := policy.Parse([]byte(`
version: 1
mode: enforce
rules:
  - name: no-secrets-to-models
    match: { provider: "*" }
    when: { contains_secret: true }
    action: deny
`))
	if err != nil {
		t.Fatal(err)
	}
	up, calls := fakeUpstream(t, okAnthropic)
	srv, sink := newProxyWith(t, "anthropic", up.URL, Config{Policy: func() *policy.Policy { return pol }})
	resp, _ := post(t, srv.URL+"/anthropic/v1/messages", anthropicTurn("key: "+awsKey), nil)
	if resp.StatusCode != 403 || len(*calls) != 0 {
		t.Fatalf("status %d, %d upstream calls", resp.StatusCode, len(*calls))
	}
	if sp := sink.wait(t, 1); !strings.Contains(sp.Error, "aws-key") {
		t.Fatalf("reason: %q", sp.Error)
	}

	// With masking on, what is sent holds no secret: the rule lets it through.
	up2, calls2 := fakeUpstream(t, okAnthropic)
	srv2, sink2 := newProxyWith(t, "anthropic", up2.URL, Config{Policy: func() *policy.Policy { return pol }, MaskSecrets: true})
	resp, _ = post(t, srv2.URL+"/anthropic/v1/messages", anthropicTurn("key: "+awsKey), nil)
	if resp.StatusCode != 200 || strings.Contains(string((*calls2)[0].body), awsKey) ||
		!strings.Contains(string((*calls2)[0].body), "[REDACTED:aws-key]") {
		t.Fatalf("masked: %d %s", resp.StatusCode, (*calls2)[0].body)
	}
	if sp := sink2.wait(t, 1); sp.Attrs["secrets_masked"] != "aws-key" || sp.Attrs["secrets"] != "" {
		t.Fatalf("attrs: %v", sp.Attrs)
	}
}

func TestMaskBodyKeepsSignedAndBinary(t *testing.T) {
	body := `{"model":"claude-x","max_tokens":1024,"temperature":0.30000000000000004,"messages":[` +
		`{"role":"user","content":[{"type":"text","text":"token ghp_abcdefghijklmnopqrstuvwxyz0123456789 <b>"},` +
		`{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AKIAABCDEFGHIJKLMNOPxx"}}]},` +
		`{"role":"assistant","content":[{"type":"thinking","thinking":"the user gave ` + awsKey + `","signature":"sig"},{"type":"text","text":"ok"}]}]}`
	out, kinds, ok := maskBody([]byte(body))
	s := string(out)
	if !ok || strings.Join(kinds, ",") != "github-token" {
		t.Fatalf("kinds %v ok %v", kinds, ok)
	}
	if strings.Contains(s, "ghp_") || !strings.Contains(s, `"data":"AKIAABCDEFGHIJKLMNOPxx"`) ||
		!strings.Contains(s, "the user gave "+awsKey) || !strings.Contains(s, "0.30000000000000004") || !strings.Contains(s, "<b>") {
		t.Fatalf("masked body: %s", s)
	}
	if _, _, ok := maskBody([]byte(`{"messages":[{"role":"user","content":"hello"}]}`)); ok {
		t.Fatal("clean body rewritten")
	}
}
