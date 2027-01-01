// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/approval"
	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

func TestStatusNamesAMissingOrBrokenPolicy(t *testing.T) {
	s, _, srv := newServer(t)
	get := func(path string) map[string]any {
		t.Helper()
		_, body := do(t, "GET", srv.URL+path, "", nil)
		m := map[string]any{}
		if err := json.Unmarshal([]byte(body), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	if m := get("/api/v1/status"); m["policy_exists"] != false || m["policy_error"] != "" {
		t.Errorf("no policy file: exists %v, error %q", m["policy_exists"], m["policy_error"])
	}
	s.Policy = func() *policy.Policy { return &policy.Policy{Version: 1, Mode: policy.ModeEnforce, Source: "/p.yaml"} }
	s.PolicyError = func() string { return "line 3: bad" }
	if m := get("/api/v1/status"); m["policy_exists"] != true || m["policy_error"] != "line 3: bad" {
		t.Errorf("broken edit: exists %v, error %q", m["policy_exists"], m["policy_error"])
	}
	if m := get("/api/v1/policy"); m["load_error"] != "line 3: bad" {
		t.Errorf("policy load_error: %v", m["load_error"])
	}
}

func TestHitsCountAllowedAndWouldAsk(t *testing.T) {
	s, st, srv := newServer(t)
	s.Policy = func() *policy.Policy {
		return &policy.Policy{Version: 1, Mode: policy.ModeDryRun, Default: policy.ActionAllow,
			Rules: []policy.Rule{{Name: "mail", Match: policy.Match{Tool: "send"}, Action: policy.ActionAsk}}}
	}
	span := func(id, rule, action string, enforced bool) *event.Span {
		return &event.Span{TenantID: event.DefaultTenant, SpanID: id, TraceID: "t1", Kind: "tool.call", Tool: "x", Status: "ok", Start: time.Now(),
			PolicyRule: rule, PolicyAction: action, PolicyEnforced: enforced, Attrs: map[string]string{"cwd": "/work/shop"}}
	}
	if err := st.Insert(context.Background(), []*event.Span{span("a", "", "allow", false), span("b", "", "allow", false),
		span("c", "mail", "ask", false)}); err != nil {
		t.Fatal(err)
	}
	_, body := do(t, "GET", srv.URL+"/api/v1/policy", "", nil)
	var p struct {
		Rules       []Rule `json:"rules"`
		DefaultHits Hits   `json:"default_hits"`
	}
	json.Unmarshal([]byte(body), &p)
	if p.DefaultHits.Allowed != 2 || p.Rules[0].Hits.WouldAsk != 1 || p.Rules[0].Hits.Asked != 0 {
		t.Errorf("hits: %s", body)
	}
	_, body = do(t, "GET", srv.URL+"/api/v1/traces", "", nil)
	if !strings.Contains(body, `"cwd":"/work/shop"`) {
		t.Errorf("trace has no folder: %s", body)
	}
}

// The reason goes with the request while it waits, redacted, and is
// cleared with the arguments once it is settled.
func TestApprovalCarriesTheReason(t *testing.T) {
	_, st, srv := newServer(t)
	ap := &approval.Store{St: st, Wait: time.Minute, Local: true}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		ap.Ask(ctx, approval.Request{Kind: "tool", Server: "s", Tool: "t", Rule: "r",
			Detail: "the arguments contain a secret (github-token); it sends data to ana@corp.example"})
		close(done)
	}()
	list := func() (out []Approval) {
		_, body := do(t, "GET", srv.URL+"/api/v1/approvals", "", nil)
		json.Unmarshal([]byte(body), &out)
		return
	}
	var got []Approval
	for i := 0; i < 100 && len(got) == 0; i++ {
		time.Sleep(20 * time.Millisecond)
		got = list()
	}
	cancel()
	<-done
	if len(got) != 1 || got[0].Detail != "the arguments contain a secret (github-token); it sends data to [REDACTED:email]" {
		t.Fatalf("pending: %+v", got)
	}
	if got = list(); len(got) != 1 || got[0].State != sqlite.ApprovalCanceled || got[0].Detail != "" {
		t.Errorf("settled: %+v", got)
	}
}
