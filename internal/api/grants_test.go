// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

var okHeaders = map[string]string{"X-Monitor-Token": "tok123", "Origin": "http://127.0.0.1:8787", "Content-Type": "application/json"}

func TestApproveAndRemember(t *testing.T) {
	_, st, srv := newServer(t)
	ctx := context.Background()
	now := time.Now()
	for _, id := range []string{"a1", "a2", "a3", "a4"} {
		rule := "confirm-mail"
		if id == "a4" {
			rule = policy.ProtectRule
		}
		st.CreateApproval(ctx, &sqlite.Approval{ID: id, Created: now, Expires: now.Add(time.Minute), Kind: "tool",
			Server: "claude_ai_Gmail", Tool: "send_message", Rule: rule, SessionID: "s1"})
	}
	url := srv.URL + "/api/v1/approvals/"

	// A bad scope is refused before the decision: the request stays pending.
	if code, body := do(t, "POST", url+"a1", `{"decision":"approve","remember":{"for":"48h"}}`, okHeaders); code != 400 {
		t.Fatalf("too long: %d %s", code, body)
	}
	if code, _ := do(t, "POST", url+"a1", `{"decision":"deny","remember":{"session":true}}`, okHeaders); code != 400 {
		t.Fatal("remembering a denial was accepted")
	}
	if code, body := do(t, "POST", url+"a4", `{"decision":"approve","remember":{"for":"1h"}}`, okHeaders); code != 400 || !strings.Contains(body, "self-protection") {
		t.Fatalf("self-protection grant: %d %s", code, body)
	}
	for _, id := range []string{"a1", "a4"} {
		if s, _ := st.ApprovalState(ctx, id); s != "pending" {
			t.Fatalf("%s settled by a refused request: %s", id, s)
		}
	}

	if code, body := do(t, "POST", url+"a1", `{"decision":"approve","remember":{"session":true}}`, okHeaders); code != 200 {
		t.Fatalf("approve and remember: %d %s", code, body)
	}
	if code, body := do(t, "POST", url+"a2", `{"decision":"approve","remember":{"for":"15m"}}`, okHeaders); code != 200 {
		t.Fatalf("approve for 15m: %d %s", code, body)
	}

	code, body := do(t, "GET", srv.URL+"/api/v1/grants", "", nil)
	var list []Grant
	json.Unmarshal([]byte(body), &list)
	if code != 200 || len(list) != 2 {
		t.Fatalf("grants: %d %s", code, body)
	}
	var session, timed Grant
	for _, g := range list {
		if g.Session != "" {
			session = g
		} else {
			timed = g
		}
	}
	if session.Session != "s1" || session.State != "active" || session.Rule != "confirm-mail" || session.Tool != "send_message" {
		t.Fatalf("session grant: %+v", session)
	}
	if d := timed.Expires.Sub(timed.Created); d != 15*time.Minute {
		t.Fatalf("timed grant lasts %s", d)
	}

	// Revoking needs the token too.
	if code, _ := do(t, "POST", srv.URL+"/api/v1/grants/"+timed.ID+"/revoke", `{}`, map[string]string{"Origin": "x", "Content-Type": "application/json"}); code != 403 {
		t.Fatalf("revoke without token: %d", code)
	}
	if code, body := do(t, "POST", srv.URL+"/api/v1/grants/"+timed.ID+"/revoke", `{}`, okHeaders); code != 200 || !strings.Contains(body, `"revoked"`) {
		t.Fatalf("revoke: %d %s", code, body)
	}
	if code, _ := do(t, "POST", srv.URL+"/api/v1/grants/"+timed.ID+"/revoke", `{}`, okHeaders); code != 409 {
		t.Fatalf("second revoke: %d", code)
	}
	if code, _ := do(t, "POST", srv.URL+"/api/v1/grants/nope/revoke", `{}`, okHeaders); code != 404 {
		t.Fatalf("unknown grant: %d", code)
	}
}

func TestGrantFromSpan(t *testing.T) {
	_, st, srv := newServer(t)
	ctx := context.Background()
	now := time.Now()
	spans := []*event.Span{
		{TenantID: event.DefaultTenant, TraceID: "t1", SpanID: "asked", Kind: "mcp.tool_call", Start: now, Status: event.StatusOK,
			Server: "claude_ai_Gmail", Tool: "send_message", SessionID: "s1", PolicyRule: "confirm-mail", PolicyAction: "ask",
			Attrs: map[string]string{"approval": "asked_in_claude"}},
		{TenantID: event.DefaultTenant, TraceID: "t1", SpanID: "plain", Kind: "tool.call", Start: now, Status: event.StatusOK,
			Server: "claude-code", Tool: "Read", SessionID: "s1"},
		{TenantID: event.DefaultTenant, TraceID: "t1", SpanID: "protect", Kind: "tool.call", Start: now, Status: event.StatusOK,
			Server: "claude-code", Tool: "Bash", SessionID: "s1", PolicyRule: policy.ProtectRule, PolicyAction: "ask"},
	}
	if err := st.Insert(ctx, spans); err != nil {
		t.Fatal(err)
	}
	url := srv.URL + "/api/v1/grants"
	for name, c := range map[string]struct {
		hdr  map[string]string
		body string
		want int
	}{
		"no token":         {map[string]string{"Origin": "x", "Content-Type": "application/json"}, `{"span_id":"asked","session":true}`, 403},
		"no scope":         {okHeaders, `{"span_id":"asked"}`, 400},
		"not an ask":       {okHeaders, `{"span_id":"plain","for":"1h"}`, 400},
		"self-protection":  {okHeaders, `{"span_id":"protect","for":"1h"}`, 400},
		"unknown span":     {okHeaders, `{"span_id":"nope","for":"1h"}`, 404},
		"session + folder": {okHeaders, `{"span_id":"asked","session":true,"path":"/work"}`, 200},
	} {
		if code, body := do(t, "POST", url, c.body, c.hdr); code != c.want {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	list, _ := st.Grants(ctx, time.Now())
	if len(list) != 1 || list[0].SessionID != "s1" || list[0].Path != "/work" || list[0].Kind != "tool" || list[0].Source != "web" {
		t.Fatalf("grants: %+v", list)
	}
}
