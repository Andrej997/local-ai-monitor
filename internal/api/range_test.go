// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
)

func TestTimeRangeAndPaging(t *testing.T) {
	_, st, srv := newServer(t)
	now := time.Now()
	var spans []*event.Span
	for i, age := range []time.Duration{72 * time.Hour, 30 * time.Hour, 3 * time.Hour, 2 * time.Hour, time.Minute} {
		status := "ok"
		if i == 1 {
			status = "blocked"
		}
		spans = append(spans, &event.Span{TenantID: "default", TraceID: "t", SpanID: "s" + strconv.Itoa(i),
			Kind: "mcp.tool_call", Tool: "t" + strconv.Itoa(i), Start: now.Add(-age), Status: status})
	}
	if err := st.Insert(context.Background(), spans); err != nil {
		t.Fatal(err)
	}
	ms := func(d time.Duration) string { return strconv.FormatInt(now.Add(-d).UnixMilli(), 10) }
	tools := func(query string) []string {
		t.Helper()
		code, body := do(t, "GET", srv.URL+"/api/v1/spans?"+query, "", nil)
		if code != 200 {
			t.Fatalf("%s: %d %s", query, code, body)
		}
		var out []Span
		_ = json.Unmarshal([]byte(body), &out)
		var names []string
		for _, s := range out {
			names = append(names, s.Tool)
		}
		return names
	}
	eq := func(got []string, want ...string) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("got %v, want %v", got, want)
		}
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("got %v, want %v", got, want)
			}
		}
	}

	eq(tools("since="+ms(24*time.Hour)), "t4", "t3", "t2")                                       // newest first
	eq(tools("since="+ms(48*time.Hour)+"&until="+ms(24*time.Hour)), "t1")                        // a window in the past
	eq(tools("until="+url.QueryEscape(now.Add(-10*time.Hour).Format(time.RFC3339))), "t1", "t0") // RFC 3339
	eq(tools("until="+now.Add(-10*time.Hour).Format(time.RFC3339)), "t1", "t0")                  // "+" unescaped
	eq(tools("limit=2"), "t4", "t3")                                                             // first page
	eq(tools("limit=2&before_id=4"), "t2", "t1")                                                 // next page back
	eq(tools("since=not-a-time"), "t4", "t3", "t2", "t1", "t0")                                  // ignored

	// A call that started first but ended last is recorded last (id 6):
	// it still sorts by its start time, also across pages.
	late := &event.Span{TenantID: "default", TraceID: "t", SpanID: "late", Kind: "mcp.tool_call", Tool: "late",
		Start: now.Add(-100 * time.Hour), Status: "ok"}
	if err := st.Insert(context.Background(), []*event.Span{late}); err != nil {
		t.Fatal(err)
	}
	eq(tools(""), "t4", "t3", "t2", "t1", "t0", "late")
	eq(tools("limit=2&before_id=2"), "t0", "late")

	_, body := do(t, "GET", srv.URL+"/api/v1/stats?since="+ms(48*time.Hour)+"&until="+ms(24*time.Hour), "", nil)
	var stats struct {
		Last24h struct{ Total int } `json:"last_24h"`
		Range   *struct {
			Total, Blocked int
		} `json:"range"`
	}
	if err := json.Unmarshal([]byte(body), &stats); err != nil || stats.Range == nil {
		t.Fatalf("stats: %s", body)
	}
	if stats.Last24h.Total != 3 || stats.Range.Total != 1 || stats.Range.Blocked != 1 {
		t.Fatalf("stats: %s", body)
	}
	_, body = do(t, "GET", srv.URL+"/api/v1/stats", "", nil)
	var plain map[string]json.RawMessage
	if _ = json.Unmarshal([]byte(body), &plain); plain["range"] != nil {
		t.Fatalf("range without since/until: %s", body)
	}
}
