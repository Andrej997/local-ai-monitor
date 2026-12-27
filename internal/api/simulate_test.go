// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
)

func TestSimulate(t *testing.T) {
	s, st, srv := newServer(t)
	s.Info.PolicyPath = filepath.Join(t.TempDir(), "policy.yaml")
	os.WriteFile(s.Info.PolicyPath, []byte("version: 1\nrules:\n  - name: no-deploy\n    match: { tool: deploy }\n    action: deny\n"), 0o600)
	now := time.Now()
	st.Insert(context.Background(), []*event.Span{
		{TenantID: event.DefaultTenant, TraceID: "t", SpanID: "a", Kind: "tool.call", Start: now.Add(-time.Hour), Status: "ok",
			Server: "claude-code", Tool: "Bash", Content: &event.Content{Input: `{"command":"git push --force"}`}},
		{TenantID: event.DefaultTenant, TraceID: "t", SpanID: "b", Kind: "tool.call", Start: now.Add(-30 * time.Minute), Status: "ok",
			Server: "claude-code", Tool: "Bash", Content: &event.Content{Input: `{"command":"git status"}`}},
		{TenantID: event.DefaultTenant, TraceID: "t", SpanID: "c", Kind: "tool.call", Start: now.Add(-10 * 24 * time.Hour), Status: "ok",
			Server: "claude-code", Tool: "Bash", Content: &event.Content{Input: `{"command":"git push --force"}`}},
	})
	json := map[string]string{"Content-Type": "application/json"}
	url := srv.URL + "/api/v1/policy/simulate"

	// A new rule on top of the policy file: its hits and examples.
	rule := "- name: no-force-push\n  match: { server: claude-code, tool: Bash }\n  when: { arg: command, contains: \"--force\" }\n  action: deny\n"
	code, body := do(t, "POST", url, mustJSON(map[string]any{"add_rule": rule}), json)
	var out struct {
		Report struct {
			Calls, NewlyDenied int
			Rules              []struct {
				Name string
				Hits int
			}
		}
		Examples []SimulateExample
		Rule     string
		Days     int
	}
	decode(t, body, &out)
	if code != 200 || out.Days != 7 || out.Rule != "no-force-push" || out.Report.Calls != 2 ||
		len(out.Report.Rules) != 2 || out.Report.Rules[0].Hits != 1 || out.Report.Rules[1].Name != "no-deploy" {
		t.Fatalf("%d %s", code, body)
	}
	if len(out.Examples) != 1 || out.Examples[0].Span.SpanID != "a" || out.Examples[0].Change != "newly-denied" {
		t.Fatalf("examples: %s", body)
	}

	// A whole draft, over 30 days.
	code, body = do(t, "POST", url, mustJSON(map[string]any{"policy": "version: 1\ndefault: ask\n", "days": 30}), json)
	if code != 200 || !strings.Contains(body, `"newly_asked":3`) {
		t.Fatalf("draft: %d %s", code, body)
	}

	for name, c := range map[string]struct {
		body string
		hdr  map[string]string
		want int
	}{
		"bad policy":   {mustJSON(map[string]any{"policy": "mode: sometimes\n"}), json, 400},
		"bad rule":     {mustJSON(map[string]any{"add_rule": "- name: x\n  action: deny\n"}), json, 400},
		"not json":     {`{"policy":`, json, 400},
		"no json type": {`{}`, nil, 415},
	} {
		if code, body := do(t, "POST", url, c.body, c.hdr); code != c.want {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}

	// GET /policy carries the file text, for the editor.
	_, body = do(t, "GET", srv.URL+"/api/v1/policy", "", nil)
	if !strings.Contains(body, `"text":"version: 1\nrules:`) {
		t.Fatalf("policy text: %s", body)
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func decode(t *testing.T, body string, v any) {
	t.Helper()
	if err := json.Unmarshal([]byte(body), v); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
}
