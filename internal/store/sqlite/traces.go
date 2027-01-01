// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package sqlite

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
)

// TraceSummary describes one request path (one agent task, or one MCP
// session when no LLM layer is visible).
type TraceSummary struct {
	TraceID      string
	Start, End   time.Time
	Spans        int64
	LLMCalls     int64
	ToolCalls    int64
	Blocked      int64
	WouldBlock   int64
	Errors       int64
	InputTokens  int64
	OutputTokens int64
	Models       []string
	Servers      []string
	Clients      []string
	Cwd          string // working directory of its first Claude Code call, or ""
}

// Traces returns the most recently active traces that contain at least one
// LLM call, tool call or resource read, newest first.
func (s *Store) Traces(ctx context.Context, since time.Time, limit int) ([]TraceSummary, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT t.*, COALESCE((SELECT json_extract(c.attrs, '$.cwd') FROM spans c
			WHERE c.tenant_id = ? AND c.trace_id = t.trace_id AND c.attrs LIKE '%"cwd"%'
			ORDER BY c.start_ns LIMIT 1), '')
		FROM (SELECT trace_id, MIN(start_ns), MAX(start_ns + duration_ns), COUNT(*),
		       COALESCE(SUM(kind LIKE 'llm.%'), 0),
		       COALESCE(SUM(kind IN ('mcp.tool_call', 'tool.call')), 0),
		       COALESCE(SUM(status = 'blocked'), 0),
		       COALESCE(SUM(`+wouldBlockSQL+`), 0),
		       COALESCE(SUM(status = 'error'), 0),
		       COALESCE(SUM(input_tokens + cache_read_tokens + cache_write_tokens), 0),
		       COALESCE(SUM(output_tokens), 0),
		       COALESCE(GROUP_CONCAT(DISTINCT NULLIF(model, '')), ''),
		       COALESCE(GROUP_CONCAT(DISTINCT NULLIF(server, '')), ''),
		       COALESCE(GROUP_CONCAT(DISTINCT NULLIF(client_name, '')), '')
		FROM spans
		WHERE tenant_id = ? AND start_ns >= ?
		GROUP BY trace_id
		HAVING SUM(kind IN ('llm.chat', 'llm.request', 'mcp.tool_call', 'tool.call', 'mcp.resource')) > 0
		ORDER BY MAX(start_ns) DESC
		LIMIT ?) t`, event.DefaultTenant, event.DefaultTenant, since.UnixNano(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TraceSummary
	for rows.Next() {
		var t TraceSummary
		var start, end int64
		var models, servers, clients string
		if err := rows.Scan(&t.TraceID, &start, &end, &t.Spans, &t.LLMCalls, &t.ToolCalls,
			&t.Blocked, &t.WouldBlock, &t.Errors, &t.InputTokens, &t.OutputTokens,
			&models, &servers, &clients, &t.Cwd); err != nil {
			return nil, err
		}
		t.Start, t.End = time.Unix(0, start), time.Unix(0, end)
		t.Models, t.Servers, t.Clients = splitList(models), splitList(servers), splitList(clients)
		out = append(out, t)
	}
	return out, rows.Err()
}

func splitList(s string) []string {
	out := []string{}
	for _, v := range strings.Split(s, ",") {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

// Trace returns every span of one trace in start order.
func (s *Store) Trace(ctx context.Context, traceID string) ([]Row, error) {
	return s.scan(ctx, `SELECT id, `+selectCols+` FROM spans
		WHERE tenant_id = ? AND trace_id = ? ORDER BY start_ns, id LIMIT 5000`,
		event.DefaultTenant, traceID)
}

// TraceVersion changes whenever a request of the trace is added or
// updated: new rows raise the count and the highest id, updates raise rev.
func (s *Store) TraceVersion(ctx context.Context, traceID string) (string, error) {
	var n, rev, id int64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MAX(rev), 0), COALESCE(MAX(id), 0) FROM spans
		WHERE tenant_id = ? AND trace_id = ?`, event.DefaultTenant, traceID).Scan(&n, &rev, &id)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d-%d-%d", n, rev, id), nil
}

// ---- correlation support ----

// PendingToolCall is a recorded MCP tools/call not yet tied to an LLM call.
type PendingToolCall struct {
	ID        int64
	Start     time.Time
	Server    string
	Tool      string
	ArgsHash  string
	ToolUseID string // known when the call came from a Claude Code hook
}

// UnlinkedToolCalls returns MCP tool calls started at or after since that
// are only linked to their MCP session, oldest first.
func (s *Store) UnlinkedToolCalls(ctx context.Context, since time.Time) ([]PendingToolCall, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, start_ns, server, tool, args_hash, COALESCE(json_extract(attrs, '$.tool_use_id'), '') FROM spans
		WHERE kind IN ('mcp.tool_call', 'tool.call') AND start_ns >= ? AND link_kind = ? AND tenant_id = ?
		ORDER BY start_ns, id LIMIT 2000`, since.UnixNano(), event.LinkSession, event.DefaultTenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PendingToolCall
	for rows.Next() {
		var p PendingToolCall
		var start int64
		if err := rows.Scan(&p.ID, &start, &p.Server, &p.Tool, &p.ArgsHash, &p.ToolUseID); err != nil {
			return nil, err
		}
		p.Start = time.Unix(0, start)
		out = append(out, p)
	}
	return out, rows.Err()
}

// IssuedToolCall is a tool use requested by a recorded LLM response.
type IssuedToolCall struct {
	event.ToolCall
	TraceID string
	SpanID  string
	Issued  time.Time // when the LLM response finished
	Used    bool      // already linked to an MCP tool call
}

// IssuedToolCalls returns the tool uses requested by LLM calls that started
// at or after since, marking those already linked to an MCP call.
func (s *Store) IssuedToolCalls(ctx context.Context, since time.Time) ([]IssuedToolCall, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT trace_id, span_id, start_ns + duration_ns, json_extract(attrs, '$.tool_calls') FROM spans
		WHERE kind = 'llm.chat' AND start_ns >= ? AND tenant_id = ?
		  AND json_extract(attrs, '$.tool_calls') IS NOT NULL`, since.UnixNano(), event.DefaultTenant)
	if err != nil {
		return nil, err
	}
	var out []IssuedToolCall
	for rows.Next() {
		var trace, span, calls string
		var end int64
		if err := rows.Scan(&trace, &span, &end, &calls); err != nil {
			rows.Close()
			return nil, err
		}
		var tcs []event.ToolCall
		if json.Unmarshal([]byte(calls), &tcs) != nil {
			continue
		}
		for _, tc := range tcs {
			out = append(out, IssuedToolCall{ToolCall: tc, TraceID: trace, SpanID: span, Issued: time.Unix(0, end)})
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	used := map[string]bool{}
	r2, err := s.db.QueryContext(ctx, `
		SELECT json_extract(attrs, '$.tool_use_id') FROM spans
		WHERE kind IN ('mcp.tool_call', 'tool.call') AND start_ns >= ? AND link_kind != ? AND tenant_id = ?
		  AND json_extract(attrs, '$.tool_use_id') IS NOT NULL`, since.UnixNano(), event.LinkSession, event.DefaultTenant)
	if err != nil {
		return nil, err
	}
	defer r2.Close()
	for r2.Next() {
		var id string
		if err := r2.Scan(&id); err != nil {
			return nil, err
		}
		used[id] = true
	}
	for i := range out {
		out[i].Used = used[out[i].ID]
	}
	return out, r2.Err()
}

// LinkToolCall attaches an MCP tool call span to the LLM call that asked
// for it. It only changes a span that is still session-linked, so it never
// overrides an explicit link.
func (s *Store) LinkToolCall(ctx context.Context, rowID int64, traceID, parentSpanID, toolUseID string) (bool, error) {
	return s.LinkToolCallAs(ctx, rowID, traceID, parentSpanID, toolUseID, event.LinkHeuristic)
}

// LinkToolCallAs is LinkToolCall with the link kind to record.
func (s *Store) LinkToolCallAs(ctx context.Context, rowID int64, traceID, parentSpanID, toolUseID, kind string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `
		UPDATE spans SET trace_id = ?, parent_id = ?, link_kind = ?, rev = `+revNext+`,
		       attrs = json_set(attrs, '$.tool_use_id', ?)
		WHERE id = ? AND link_kind = ?`,
		traceID, parentSpanID, kind, toolUseID, rowID, event.LinkSession)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// Span returns one span by its span id, nil when there is none.
func (s *Store) Span(ctx context.Context, spanID string) (*Row, error) {
	rows, err := s.scan(ctx, `SELECT id, `+selectCols+` FROM spans
		WHERE tenant_id = ? AND span_id = ? ORDER BY id DESC LIMIT 1`,
		event.DefaultTenant, spanID)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return &rows[0], nil
}

// SessionCallsBefore returns the tool and resource calls of a session that
// started before t, newest first: what the agent had done just before.
func (s *Store) SessionCallsBefore(ctx context.Context, session string, t time.Time, limit int) ([]Row, error) {
	if session == "" {
		return nil, nil
	}
	return s.scan(ctx, `SELECT id, `+selectCols+` FROM spans
		WHERE tenant_id = ? AND session_id = ? AND start_ns < ?
		  AND kind IN ('tool.call', 'mcp.tool_call', 'mcp.resource')
		ORDER BY start_ns DESC, id DESC LIMIT ?`,
		event.DefaultTenant, session, t.UnixNano(), limit)
}
