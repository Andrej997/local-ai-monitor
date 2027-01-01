// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"math"
	"strings"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
)

// Counts are request totals for a period.
type Counts struct {
	Total      int64 `json:"total"`
	Blocked    int64 `json:"blocked"`
	WouldBlock int64 `json:"would_block"`
	Errors     int64 `json:"errors"`
	// Redacted counts the values redacted in captured content.
	Redacted int64 `json:"redacted"`
	// Injection counts results that looked like a prompt injection.
	Injection int64 `json:"injection"`
}

// CountsSince totals the requests that started at or after since.
func (s *Store) CountsSince(ctx context.Context, since time.Time) (Counts, error) {
	return s.CountsBetween(ctx, since, time.Time{})
}

// CountsBetween counts the spans that started in [since, until); a zero
// time leaves that end open.
func (s *Store) CountsBetween(ctx context.Context, since, until time.Time) (Counts, error) {
	var c Counts
	lo, hi := int64(math.MinInt64), int64(math.MaxInt64)
	if !since.IsZero() {
		lo = since.UnixNano()
	}
	if !until.IsZero() {
		hi = until.UnixNano()
	}
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*),
		       COALESCE(SUM(status = 'blocked'), 0),
		       COALESCE(SUM(`+wouldBlockSQL+`), 0),
		       COALESCE(SUM(status = 'error'), 0),
		       COALESCE(SUM(`+injectionSQL+`), 0),
		       (SELECT COALESCE(SUM(redactions), 0) FROM span_content WHERE tenant_id = ? AND start_ns >= ? AND start_ns < ?)
		FROM spans WHERE tenant_id = ? AND start_ns >= ? AND start_ns < ?`,
		event.DefaultTenant, lo, hi, event.DefaultTenant, lo, hi,
	).Scan(&c.Total, &c.Blocked, &c.WouldBlock, &c.Errors, &c.Injection, &c.Redacted)
	return c, err
}

// ToolStat aggregates the calls to one tool.
type ToolStat struct {
	Server     string
	Tool       string
	Calls      int64
	Blocked    int64
	WouldBlock int64
	Errors     int64
	LastUsed   time.Time
	AvgDur     time.Duration
}

// ToolStats aggregates tools/call spans per server and tool.
func (s *Store) ToolStats(ctx context.Context) ([]ToolStat, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT server, tool, COUNT(*),
		       COALESCE(SUM(status = 'blocked'), 0),
		       COALESCE(SUM(`+wouldBlockSQL+`), 0),
		       COALESCE(SUM(status = 'error'), 0),
		       MAX(start_ns),
		       COALESCE(AVG(CASE WHEN status != 'blocked' THEN duration_ns END), 0)
		FROM spans
		WHERE tenant_id = ? AND method = 'tools/call' AND tool != ''
		GROUP BY server, tool`, event.DefaultTenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ToolStat
	for rows.Next() {
		var t ToolStat
		var last int64
		var avg float64
		if err := rows.Scan(&t.Server, &t.Tool, &t.Calls, &t.Blocked, &t.WouldBlock, &t.Errors, &last, &avg); err != nil {
			return nil, err
		}
		t.LastUsed, t.AvgDur = time.Unix(0, last), time.Duration(avg)
		out = append(out, t)
	}
	return out, rows.Err()
}

// ServerSummary describes one MCP server as seen in the recorded traffic.
type ServerSummary struct {
	Name       string
	Requests   int64
	LastSeen   time.Time
	Clients    []string
	ServerInfo string   // name@version from the latest initialize
	Advertised []string // tools from the latest tools/list (nil if never listed)
}

// Servers summarizes every server that has traffic.
func (s *Store) Servers(ctx context.Context) ([]ServerSummary, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT server, COUNT(*), MAX(start_ns), COALESCE(GROUP_CONCAT(DISTINCT client_name), '')
		FROM spans WHERE tenant_id = ? AND server != ''
		GROUP BY server ORDER BY server`, event.DefaultTenant)
	if err != nil {
		return nil, err
	}
	var out []ServerSummary
	idx := map[string]int{}
	for rows.Next() {
		var sm ServerSummary
		var last int64
		var clients string
		if err := rows.Scan(&sm.Name, &sm.Requests, &last, &clients); err != nil {
			rows.Close()
			return nil, err
		}
		sm.LastSeen = time.Unix(0, last)
		for _, c := range strings.Split(clients, ",") {
			if c != "" {
				sm.Clients = append(sm.Clients, c)
			}
		}
		idx[sm.Name] = len(out)
		out = append(out, sm)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Latest attrs per server for two methods. SQLite returns the bare
	// column (attrs) from the row that holds MAX(id).
	latest := func(method string, apply func(sm *ServerSummary, attrs map[string]string)) error {
		r, err := s.db.QueryContext(ctx, `
			SELECT server, attrs, MAX(id) FROM spans
			WHERE tenant_id = ? AND method = ? AND status = 'ok'
			GROUP BY server`, event.DefaultTenant, method)
		if err != nil {
			return err
		}
		defer r.Close()
		for r.Next() {
			var name, attrs string
			var id sql.NullInt64
			if err := r.Scan(&name, &attrs, &id); err != nil {
				return err
			}
			i, ok := idx[name]
			if !ok {
				continue
			}
			var m map[string]string
			if json.Unmarshal([]byte(attrs), &m) == nil {
				apply(&out[i], m)
			}
		}
		return r.Err()
	}
	if err := latest("initialize", func(sm *ServerSummary, a map[string]string) {
		if a["server_info"] != "@" {
			sm.ServerInfo = a["server_info"]
		}
	}); err != nil {
		return nil, err
	}
	if err := latest("tools/list", func(sm *ServerSummary, a map[string]string) {
		if t := a["tools"]; t != "" {
			_ = json.Unmarshal([]byte(t), &sm.Advertised)
		}
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// RuleHit counts the requests a policy rule denied, or asked about.
type RuleHit struct {
	Blocked    int64
	WouldBlock int64
	Asked      int64 // ask rules: calls held for approval
	Approved   int64
	Allowed    int64 // allow rules and the default
	WouldAsk   int64 // ask rules in dry-run: recorded, never held
	Last       time.Time
}

// RuleHits counts the decisions per rule name ("" is the default action).
func (s *Store) RuleHits(ctx context.Context) (map[string]RuleHit, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT policy_rule,
			COALESCE(SUM(policy_action = 'deny' AND status = 'blocked'), 0),
			COALESCE(SUM(`+wouldBlockSQL+`), 0),
			COALESCE(SUM(policy_action = 'ask' AND policy_enforced = 1), 0),
			COALESCE(SUM(policy_action = 'ask' AND json_extract(attrs, '$.approval') IN ('approved', 'granted')), 0),
			COALESCE(SUM(policy_action = 'allow'), 0),
			COALESCE(SUM(policy_action = 'ask' AND policy_enforced = 0), 0),
			MAX(start_ns)
		FROM spans WHERE tenant_id = ? AND policy_action != ''
		GROUP BY policy_rule`, event.DefaultTenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]RuleHit{}
	for rows.Next() {
		var name string
		var h RuleHit
		var last int64
		if err := rows.Scan(&name, &h.Blocked, &h.WouldBlock, &h.Asked, &h.Approved, &h.Allowed, &h.WouldAsk, &last); err != nil {
			return nil, err
		}
		h.Last = time.Unix(0, last)
		out[name] = h
	}
	return out, rows.Err()
}
