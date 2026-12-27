// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package destip

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

func TestOnce(t *testing.T) {
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	now := time.Now()
	span := func(id, status string, ago time.Duration, attrs map[string]string) *event.Span {
		return &event.Span{TenantID: event.DefaultTenant, TraceID: "t", SpanID: id, Kind: "tool.call",
			Start: now.Add(-ago), Status: status, Server: "claude-code", Tool: "Bash", Attrs: attrs}
	}
	spans := []*event.Span{
		span("ok", event.StatusOK, time.Minute, map[string]string{"dest": "github.com,?,mcp:mail"}),
		span("multi", event.StatusOK, time.Minute, map[string]string{"dest": "pypi.org,203.0.113.9,nowhere.example"}),
		span("blocked", event.StatusBlocked, time.Minute, map[string]string{"dest": "c2VjcmV0.evil.example"}),
		span("refused", event.StatusOK, time.Minute, map[string]string{"dest": "x.example", "approval": "asked_in_claude"}),
		span("hook-pending", event.StatusOK, time.Minute, map[string]string{"dest": "y.example", "source": "hook"}),
		span("hook-ran", event.StatusError, time.Minute, map[string]string{"dest": "z.example", "source": "hook", "ran": "true"}),
		span("old", event.StatusOK, time.Hour, map[string]string{"dest": "old.example"}),
		span("local", event.StatusOK, time.Minute, nil),
	}
	if err := st.Insert(ctx, spans); err != nil {
		t.Fatal(err)
	}
	var asked []string
	r := &Resolver{Store: st, Lookup: func(_ context.Context, host string) ([]string, error) {
		asked = append(asked, host)
		switch host {
		case "github.com":
			return []string{"140.82.121.4", "2606:50c0::1", "140.82.121.3"}, nil
		case "pypi.org":
			return []string{"::ffff:151.101.0.223", "151.101.0.223", "151.101.64.223", "151.101.128.223", "151.101.192.223"}, nil
		case "z.example":
			return []string{"198.51.100.7"}, nil
		}
		return nil, errors.New("no such host")
	}}
	if err := r.Once(ctx); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"ok":           "github.com=140.82.121.3 140.82.121.4 2606:50c0::1",
		"multi":        "pypi.org=151.101.0.223 151.101.128.223 151.101.192.223 151.101.64.223;203.0.113.9=203.0.113.9;nowhere.example=",
		"hook-ran":     "z.example=198.51.100.7",
		"blocked":      "",
		"refused":      "",
		"hook-pending": "",
		"old":          "",
		"local":        "",
	}
	for id, w := range want {
		sp, err := st.Span(ctx, id)
		if err != nil || sp == nil {
			t.Fatalf("%s: %v", id, err)
		}
		if got := sp.Attrs["dest_ip_dns"]; got != w {
			t.Errorf("%s: dest_ip_dns %q, want %q", id, got, w)
		}
	}
	for _, h := range asked {
		if h == "c2VjcmV0.evil.example" || h == "x.example" || h == "y.example" || h == "old.example" {
			t.Errorf("looked up %s, a call that did not run (or is too old)", h)
		}
	}
	// Done once: nothing is looked up again.
	asked = nil
	if err := r.Once(ctx); err != nil || len(asked) != 0 {
		t.Errorf("second pass looked up %v (%v)", asked, err)
	}
}
