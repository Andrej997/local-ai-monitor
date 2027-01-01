// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
	"github.com/Andrej997/local-ai-monitor/pkg/ext"
)

func newServer(t *testing.T) (*Server, *sqlite.Store, *httptest.Server) {
	t.Helper()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	s := &Server{Store: st, Policy: policy.AllowAll, Token: "tok123", Info: Info{CaptureContent: true}}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return s, st, srv
}

func do(t *testing.T, method, url, body string, hdr map[string]string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestDecideApproval(t *testing.T) {
	_, st, srv := newServer(t)
	now := time.Now()
	st.CreateApproval(context.Background(), &sqlite.Approval{ID: "a1", Created: now, Expires: now.Add(time.Minute), Kind: "tool",
		Server: "fs", Tool: "move_file", Rule: "r", ArgsPreview: `{"source":"/a"}`})

	code, body := do(t, "GET", srv.URL+"/api/v1/approvals", "", nil)
	var list []Approval
	json.Unmarshal([]byte(body), &list)
	if code != 200 || len(list) != 1 || list[0].State != "pending" || list[0].Args == "" || list[0].RemainingS <= 0 {
		t.Fatalf("list: %d %s", code, body)
	}

	ok := map[string]string{"X-Monitor-Token": "tok123", "Origin": "http://127.0.0.1:8787", "Content-Type": "application/json"}
	without := func(k string) map[string]string {
		h := map[string]string{}
		for kk, v := range ok {
			if kk != k {
				h[kk] = v
			}
		}
		return h
	}
	url := srv.URL + "/api/v1/approvals/a1"
	for name, c := range map[string]struct {
		hdr  map[string]string
		body string
		want int
	}{
		"no token":     {without("X-Monitor-Token"), `{"decision":"approve"}`, 403},
		"wrong token":  {map[string]string{"X-Monitor-Token": "nope", "Origin": ok["Origin"], "Content-Type": "application/json"}, `{"decision":"approve"}`, 403},
		"no origin":    {without("Origin"), `{"decision":"approve"}`, 403},
		"form post":    {map[string]string{"X-Monitor-Token": "tok123", "Origin": ok["Origin"], "Content-Type": "application/x-www-form-urlencoded"}, `decision=approve`, 415},
		"bad decision": {ok, `{"decision":"maybe"}`, 400},
	} {
		if code, body := do(t, "POST", url, c.body, c.hdr); code != c.want {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	if s, _ := st.ApprovalState(context.Background(), "a1"); s != "pending" {
		t.Fatalf("rejected requests changed the state to %s", s)
	}
	if code, body := do(t, "POST", url, `{"decision":"approve"}`, ok); code != 200 {
		t.Fatalf("approve: %d %s", code, body)
	}
	if code, _ := do(t, "POST", url, `{"decision":"deny"}`, ok); code != 409 {
		t.Fatalf("second decision: %d", code)
	}
	if code, _ := do(t, "POST", srv.URL+"/api/v1/approvals/nope", `{"decision":"deny"}`, ok); code != 404 {
		t.Fatalf("unknown id: %d", code)
	}
	if code, _ := do(t, "GET", url, "", nil); code != 405 {
		t.Fatalf("GET on decision route: %d", code)
	}
}

func TestContentEndpoint(t *testing.T) {
	_, st, srv := newServer(t)
	st.Insert(context.Background(), []*event.Span{
		{TenantID: "default", TraceID: "t", SpanID: "s1", Kind: "mcp.tool_call", Start: time.Now(), Status: "ok",
			Content: &event.Content{Input: `{"path":"/a"}`, Output: "x"}},
		{TenantID: "default", TraceID: "t", SpanID: "s2", Kind: "mcp.tool_call", Start: time.Now(), Status: "ok"},
	})
	code, body := do(t, "GET", srv.URL+"/api/v1/spans/s1/content", "", nil)
	if code != 200 || !strings.Contains(body, `"input":"{\"path\":\"/a\"}"`) {
		t.Fatalf("content: %d %s", code, body)
	}
	if code, _ := do(t, "GET", srv.URL+"/api/v1/spans/s2/content", "", nil); code != 404 {
		t.Fatalf("no content: %d", code)
	}
	_, body = do(t, "GET", srv.URL+"/api/v1/spans", "", nil)
	if !strings.Contains(body, `"has_content":true`) {
		t.Fatalf("spans: %s", body)
	}
	_, body = do(t, "GET", srv.URL+"/api/v1/status", "", nil)
	if !strings.Contains(body, `"token":"tok123"`) || !strings.Contains(body, `"capture_content":true`) {
		t.Fatalf("status: %s", body)
	}
}

func TestStatusTelegram(t *testing.T) {
	s, _, srv := newServer(t)
	s.Info.HookAsk = "web"
	_, body := do(t, "GET", srv.URL+"/api/v1/status", "", nil)
	if !strings.Contains(body, `"telegram":""`) || !strings.Contains(body, `"hook_ask":"web"`) {
		t.Fatalf("status without a bot: %s", body)
	}
	s.Telegram = func() string { return "dev_bot" }
	_, body = do(t, "GET", srv.URL+"/api/v1/status", "", nil)
	if !strings.Contains(body, `"telegram":"dev_bot"`) {
		t.Fatalf("status with a bot: %s", body)
	}
}

type headerAuth struct{}

func (headerAuth) Authenticate(r *http.Request) (ext.Principal, error) {
	switch r.Header.Get("X-User") {
	case "ana":
		return ext.Principal{ID: "u-ana", Name: "Ana", Roles: []string{"admin"}}, nil
	case "viewer":
		return ext.Principal{ID: "u-v", Name: "Viewer", Roles: []string{"viewer"}}, nil
	}
	return ext.Principal{}, ext.ErrUnauthenticated
}

type roleAuthz struct{}

func (roleAuthz) Authorize(_ context.Context, p ext.Principal, a ext.Action, _ string) error {
	if p.Roles[0] == "admin" || a == ext.ActionReadEvents {
		return nil
	}
	return ext.ErrForbidden
}

func TestExtensionsAuth(t *testing.T) {
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var audit []ext.AuditEvent
	s := &Server{Store: st, Policy: policy.AllowAll, Token: "tok", Auth: headerAuth{}, Authz: roleAuthz{},
		Audit: func(e ext.AuditEvent) { audit = append(audit, e) }, Build: Build{Name: "my-monitor", About: "custom build"}}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	now := time.Now()
	st.CreateApproval(context.Background(), &sqlite.Approval{ID: "a1", Created: now, Expires: now.Add(time.Minute), Kind: "tool", Server: "fs", Tool: "move_file", Rule: "r"})

	if code, _ := do(t, "GET", srv.URL+"/api/v1/spans", "", nil); code != 401 {
		t.Fatalf("anonymous: %d", code)
	}
	if code, _ := do(t, "GET", srv.URL+"/api/v1/spans", "", map[string]string{"X-User": "viewer"}); code != 200 {
		t.Fatalf("viewer reads events: %d", code)
	}
	if code, _ := do(t, "GET", srv.URL+"/api/v1/policy", "", map[string]string{"X-User": "viewer"}); code != 403 {
		t.Fatalf("viewer reads policy: %d", code)
	}
	dec := map[string]string{"X-Monitor-Token": "tok", "Origin": "http://127.0.0.1:8787", "Content-Type": "application/json"}
	dec["X-User"] = "viewer"
	if code, _ := do(t, "POST", srv.URL+"/api/v1/approvals/a1", `{"decision":"approve"}`, dec); code != 403 {
		t.Fatalf("viewer decides: %d", code)
	}
	dec["X-User"] = "ana"
	if code, body := do(t, "POST", srv.URL+"/api/v1/approvals/a1", `{"decision":"approve"}`, dec); code != 200 {
		t.Fatalf("admin decides: %d %s", code, body)
	}
	_, body := do(t, "GET", srv.URL+"/api/v1/approvals", "", map[string]string{"X-User": "ana"})
	if !strings.Contains(body, `"decided_by":"Ana"`) {
		t.Fatalf("approvals: %s", body)
	}
	if len(audit) != 1 || audit[0].Kind != ext.AuditApproval || audit[0].Principal != "u-ana" ||
		audit[0].Data["tool"] != "move_file" || audit[0].Data["decision"] != "approved" {
		t.Fatalf("audit = %+v", audit)
	}
	_, body = do(t, "GET", srv.URL+"/api/v1/status", "", map[string]string{"X-User": "viewer"})
	if !strings.Contains(body, `"about":"custom build"`) || !strings.Contains(body, `"principal":"Viewer"`) {
		t.Fatalf("status: %s", body)
	}
}

func TestSetAskIn(t *testing.T) {
	s, _, srv := newServer(t)
	url := srv.URL + "/api/v1/settings/approvals"
	ok := map[string]string{"X-Monitor-Token": "tok123", "Origin": "http://127.0.0.1:8787", "Content-Type": "application/json"}
	if code, _ := do(t, "POST", url, `{"ask":"web"}`, ok); code != 501 {
		t.Fatalf("without SetAskIn: %d", code)
	}
	mode, wait := "claude", 60
	s.AskIn = func() (string, int) { return mode, wait }
	s.SetAskIn = func(m string) (string, error) { mode, wait = m, 600; return "longer wait", nil }
	if code, _ := do(t, "POST", url, `{"ask":"web"}`, map[string]string{"Origin": ok["Origin"], "Content-Type": "application/json"}); code != 403 {
		t.Fatalf("without token: %d", code)
	}
	if code, _ := do(t, "POST", url, `{"ask":"phone"}`, ok); code != 400 {
		t.Fatalf("bad value: %d", code)
	}
	if mode != "claude" {
		t.Fatal("changed by a refused request")
	}
	code, body := do(t, "POST", url, `{"ask":"web"}`, ok)
	if code != 200 || !strings.Contains(body, `"ask":"web"`) || !strings.Contains(body, `"timeout_s":600`) || !strings.Contains(body, "longer wait") {
		t.Fatalf("switch: %d %s", code, body)
	}
	_, body = do(t, "GET", srv.URL+"/api/v1/status", "", nil)
	if !strings.Contains(body, `"hook_ask":"web"`) || !strings.Contains(body, `"ask_timeout_s":600`) {
		t.Fatalf("status after the switch: %s", body)
	}
}
