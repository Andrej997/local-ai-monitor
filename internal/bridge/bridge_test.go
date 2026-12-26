// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package bridge

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
	"github.com/Andrej997/local-ai-monitor/pkg/ext"
)

type orgPolicy struct {
	mu  sync.Mutex
	got []ext.PolicyRequest
	fn  func(ext.PolicyRequest, ext.Decision) ext.Decision
}

func (o *orgPolicy) Decide(_ context.Context, r ext.PolicyRequest, local ext.Decision) ext.Decision {
	o.mu.Lock()
	o.got = append(o.got, r)
	o.mu.Unlock()
	return o.fn(r, local)
}

func TestPolicyHook(t *testing.T) {
	if PolicyHook(ext.LocalPolicy{}, nil) != nil || PolicyHook(nil, nil) != nil {
		t.Fatal("the default must not add a hook")
	}
	pol, _ := policy.Parse([]byte("default: allow"))
	org := &orgPolicy{fn: func(r ext.PolicyRequest, local ext.Decision) ext.Decision {
		if r.Tool == "run_shell" {
			return ext.Decision{Action: ext.Deny, Rule: "org:no-shell", Enforced: true}
		}
		return local
	}}
	hook := PolicyHook(org, nil)
	d := policy.Decide(pol, hook, policy.Request{Kind: policy.KindTool, Server: "fs", Tool: "run_shell", Client: "cursor", Session: "s1",
		Args: map[string]any{"cmd": "ls"}})
	if !d.Blocked() || d.Rule != "org:no-shell" || d.Reason == "" {
		t.Fatalf("org deny: %+v", d)
	}
	if r := org.got[0]; r.Kind != ext.KindTool || r.Client != "cursor" || r.Session != "s1" || r.Args["cmd"] != "ls" {
		t.Fatalf("request = %+v", r)
	}
	if d := policy.Decide(pol, hook, policy.Request{Kind: policy.KindTool, Tool: "read_file"}); d.Action != policy.ActionAllow {
		t.Fatalf("local decision must pass through: %+v", d)
	}

	panics := PolicyHook(&orgPolicy{fn: func(ext.PolicyRequest, ext.Decision) ext.Decision { panic("boom") }}, func(string, ...any) {})
	if d := policy.Decide(pol, panics, policy.Request{Kind: policy.KindLLM}); !d.Blocked() || d.Rule != "policy-extension-error" {
		t.Fatalf("panic must deny: %+v", d)
	}
	bad := PolicyHook(&orgPolicy{fn: func(ext.PolicyRequest, ext.Decision) ext.Decision { return ext.Decision{Action: "maybe"} }}, nil)
	if d := policy.Decide(pol, bad, policy.Request{}); !d.Blocked() {
		t.Fatalf("unknown action must deny: %+v", d)
	}
	ask := PolicyHook(&orgPolicy{fn: func(ext.PolicyRequest, ext.Decision) ext.Decision {
		return ext.Decision{Action: ext.Ask, Rule: "org:confirm", Enforced: true}
	}}, nil)
	if d := policy.Decide(pol, ask, policy.Request{}); !d.NeedsApproval() || d.Reason == "" {
		t.Fatalf("ask: %+v", d)
	}
}

type memSink struct {
	mu     sync.Mutex
	events []ext.AuditEvent
	err    error
}

func (m *memSink) Record(_ context.Context, ev []ext.AuditEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, ev...)
	return m.err
}

type memStore struct{ n int }

func (m *memStore) Insert(_ context.Context, s []*event.Span) error { m.n += len(s); return nil }

func TestInserterFansOut(t *testing.T) {
	failing := &memSink{err: errors.New("disk full")}
	good := &memSink{}
	st := &memStore{}
	var logged []string
	in := &Inserter{Store: st, Sinks: []ext.AuditSink{failing, good}, Logf: func(f string, a ...any) { logged = append(logged, f) }}
	sp := &event.Span{SpanID: "s1", Kind: "mcp.tool_call", Tool: "read_file", Start: time.Now(), Status: "ok",
		Attrs: map[string]string{"a": "1"}, Content: &event.Content{Input: "secret"}}
	if err := in.Insert(context.Background(), []*event.Span{sp}); err != nil {
		t.Fatal(err)
	}
	if st.n != 1 || len(good.events) != 1 || len(failing.events) != 1 || len(logged) != 1 {
		t.Fatalf("store=%d good=%d failing=%d logged=%v", st.n, len(good.events), len(failing.events), logged)
	}
	e := good.events[0]
	if e.Kind != ext.AuditSpan || e.Span.Tool != "read_file" || e.Span.Attrs["a"] != "1" {
		t.Fatalf("event = %+v", e)
	}
	e.Span.Attrs["a"] = "changed"
	if sp.Attrs["a"] != "1" {
		t.Fatal("sinks must get a copy of the attributes")
	}
}
