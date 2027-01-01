// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
)

func TestSuggest(t *testing.T) {
	s, st, srv := newServer(t)
	s.Info.PolicyPath = filepath.Join(t.TempDir(), "policy.yaml")
	os.WriteFile(s.Info.PolicyPath, []byte("version: 1\n# mine\nrules:\n  - name: no-deploy\n    match: { tool: deploy }\n    action: deny\n"), 0o600)
	now := time.Now()
	span := func(id, host, cmd string, ago time.Duration) *event.Span {
		return &event.Span{TenantID: event.DefaultTenant, TraceID: "t", SpanID: id, Kind: "tool.call", Start: now.Add(-ago),
			Status: "ok", Server: "claude-code", Tool: "Bash", Attrs: map[string]string{"dest": host},
			Content: &event.Content{Input: `{"command":"` + cmd + `"}`}}
	}
	st.Insert(context.Background(), []*event.Span{
		span("a", "github.com", "git push https://github.com/x/y", time.Hour),
		span("b", "?", "git push origin", 30*time.Minute),
		{TenantID: event.DefaultTenant, TraceID: "t", SpanID: "c", Kind: "mcp.tool_call", Start: now.Add(-20 * time.Minute),
			Status: "ok", Server: "gmail", Tool: "search"},
	})
	var out struct {
		Report struct {
			Suggestions []struct {
				ID   string
				Asks int
				YAML string
			}
		}
		YAML        string
		Days        int
		PolicyAfter string `json:"policy_after"`
		Simulation  struct {
			Calls int
			Asks  int
		}
		Examples []SimulateExample
	}
	code, body := do(t, "GET", srv.URL+"/api/v1/policy/suggest", "", nil)
	decode(t, body, &out)
	if code != 200 || out.Days != 7 || len(out.Report.Suggestions) != 2 ||
		out.Report.Suggestions[0].ID != "hosts" || out.Report.Suggestions[0].Asks != 1 || out.Report.Suggestions[1].ID != "tools" {
		t.Fatalf("%d %s", code, body)
	}
	if out.Simulation.Calls != 3 || out.Simulation.Asks != 1 || len(out.Examples) != 1 || out.Examples[0].Span.SpanID != "b" {
		t.Fatalf("simulation: %s", body)
	}
	if !strings.HasPrefix(out.PolicyAfter, "version: 1\n# mine\nrules:\n  - name: no-deploy") ||
		!strings.HasSuffix(out.PolicyAfter, out.YAML) {
		t.Fatalf("policy after:\n%s", out.PolicyAfter)
	}

	code, body = do(t, "GET", srv.URL+"/api/v1/policy/suggest?only=tools&days=1", "", nil)
	decode(t, body, &out)
	if code != 200 || len(out.Report.Suggestions) != 1 || out.Days != 1 || strings.Contains(out.YAML, "hosts") {
		t.Fatalf("only tools: %d %s", code, body)
	}
	if code, _ := do(t, "GET", srv.URL+"/api/v1/policy/suggest?only=files", "", nil); code != 400 {
		t.Fatalf("unknown group: %d", code)
	}
	b, _ := os.ReadFile(s.Info.PolicyPath)
	if strings.Contains(string(b), "learned") {
		t.Fatal("the policy file was changed")
	}
}
