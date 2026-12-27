// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
)

// CompleteToolCall records the result of a call that was stored when it
// started (Claude Code reports start and end in separate hook processes).
// dur < 0 means: measure from the stored start to end. A call that was
// handed to the client's own prompt ("asked_in_claude") ran, so it was
// approved. attrs are added to the span's attributes (may be nil). It
// returns false when no such span exists.
func (s *Store) CompleteToolCall(ctx context.Context, spanID string, end time.Time, dur time.Duration, status, errMsg, output string, attrs map[string]string) (bool, error) {
	extra := "{}"
	if len(attrs) > 0 {
		b, _ := json.Marshal(attrs)
		extra = string(b)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `
		UPDATE spans SET
		    rev = `+revNext+`,
		    duration_ns = CASE WHEN ? >= 0 THEN ? ELSE MAX(0, ? - start_ns) END,
		    status = ?, error = ?,
		    attrs = json_patch(CASE WHEN json_extract(attrs, '$.approval') = 'asked_in_claude'
		                 THEN json_set(attrs, '$.approval', 'approved') ELSE attrs END, ?)
		WHERE span_id = ? AND tenant_id = ? AND status != 'blocked'`,
		int64(dur), int64(dur), end.UnixNano(), status, errMsg, extra, spanID, event.DefaultTenant)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil
	}
	if output != "" {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO span_content (tenant_id, span_id, start_ns, input, output, redactions)
			SELECT tenant_id, span_id, start_ns, '', ?, ? FROM spans WHERE span_id = ? AND tenant_id = ?
			ON CONFLICT(span_id) DO UPDATE SET output = excluded.output,
			    redactions = (length(span_content.input) - length(replace(span_content.input, '[REDACTED:', ''))) / 10 + excluded.redactions`,
			output, Marks(output), spanID, event.DefaultTenant); err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}

// InjectionSince reports whether a call in the session, started at or after
// since, returned a result that looked like a prompt injection.
func (s *Store) InjectionSince(ctx context.Context, session string, since time.Time) (bool, error) {
	if session == "" {
		return false, nil
	}
	var found bool
	err := s.db.QueryRowContext(ctx, `
		SELECT EXISTS(SELECT 1 FROM spans WHERE tenant_id = ? AND start_ns >= ? AND session_id = ?
		    AND json_extract(attrs, '$.injection') IS NOT NULL)`,
		event.DefaultTenant, since.UnixNano(), session).Scan(&found)
	return found, err
}

// TaintSince reports whether a call in the session, started at or after
// since, read secrets (attribute taint), and where: the source of the
// latest one.
func (s *Store) TaintSince(ctx context.Context, session string, since time.Time) (bool, string, error) {
	if session == "" {
		return false, "", nil
	}
	var source string
	err := s.db.QueryRowContext(ctx, `
		SELECT COALESCE(json_extract(attrs, '$.taint_source'), '') FROM spans
		WHERE tenant_id = ? AND start_ns >= ? AND session_id = ? AND json_extract(attrs, '$.taint') IS NOT NULL
		ORDER BY start_ns DESC LIMIT 1`,
		event.DefaultTenant, since.UnixNano(), session).Scan(&source)
	if errors.Is(err, sql.ErrNoRows) {
		return false, "", nil
	}
	return err == nil, source, err
}

// SessionHistory returns the tool calls of the session that started at or
// after since and ran (were not blocked, and were not left waiting for an
// answer in the client), oldest first, at most limit of the newest: the
// history that sequence, loop and rate rules look at.
func (s *Store) SessionHistory(ctx context.Context, session string, since time.Time, limit int) ([]policy.Call, error) {
	if session == "" {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT server, tool, args_hash, status, start_ns, COALESCE(json_extract(attrs, '$.steps'), '') FROM spans
		WHERE tenant_id = ? AND start_ns >= ? AND session_id = ? AND kind IN ('tool.call', 'mcp.tool_call')
		  AND status != 'blocked' AND COALESCE(json_extract(attrs, '$.approval'), '') != 'asked_in_claude'
		ORDER BY start_ns DESC LIMIT ?`,
		event.DefaultTenant, since.UnixNano(), session, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []policy.Call
	for rows.Next() {
		var c policy.Call
		var status, steps string
		var start int64
		if err := rows.Scan(&c.Server, &c.Tool, &c.ArgsHash, &status, &start, &steps); err != nil {
			return nil, err
		}
		c.Failed, c.Time, c.Steps = status == event.StatusError, time.Unix(0, start), policy.SplitSteps(steps)
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// TokensSince sums the tokens each model used in LLM calls that started at
// or after since: input (with cached input, as the UI counts it) plus output.
func (s *Store) TokensSince(ctx context.Context, since time.Time) ([]policy.ModelTokens, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT provider, model, SUM(input_tokens + cache_read_tokens + cache_write_tokens + output_tokens) FROM spans
		WHERE tenant_id = ? AND start_ns >= ? AND provider != ''
		GROUP BY provider, model`,
		event.DefaultTenant, since.UnixNano())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []policy.ModelTokens
	for rows.Next() {
		var t policy.ModelTokens
		if err := rows.Scan(&t.Provider, &t.Model, &t.Tokens); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// DestRow is a call that sent data out and whose destination has not been
// resolved yet (attribute dest, no dest_ip_dns).
type DestRow struct {
	SpanID string
	Dest   string
}

// PendingDest returns the calls started at or after since that send data
// out (attribute dest) and have no dest_ip_dns yet, newest first. Calls
// that did not run are left out: a blocked call, one handed to the
// client's prompt and not answered, or a hook call with no result yet
// (attribute ran: the client may still refuse it) never reached its
// destination, and looking its name up could itself leak data (a secret
// in a subdomain).
func (s *Store) PendingDest(ctx context.Context, since time.Time, limit int) ([]DestRow, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT span_id, json_extract(attrs, '$.dest') FROM spans
		WHERE tenant_id = ? AND start_ns >= ? AND json_extract(attrs, '$.dest') IS NOT NULL
		  AND json_extract(attrs, '$.dest_ip_dns') IS NULL
		  AND status != 'blocked'
		  AND COALESCE(json_extract(attrs, '$.approval'), '') != 'asked_in_claude'
		  AND (COALESCE(json_extract(attrs, '$.source'), '') != 'hook' OR json_extract(attrs, '$.ran') IS NOT NULL)
		ORDER BY start_ns DESC LIMIT ?`,
		event.DefaultTenant, since.UnixNano(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DestRow
	for rows.Next() {
		var d DestRow
		if err := rows.Scan(&d.SpanID, &d.Dest); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// SetDestIP records the resolved addresses of a call's destination
// (attribute dest_ip_dns), unless the call was blocked in the meantime.
func (s *Store) SetDestIP(ctx context.Context, spanID, value string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE spans SET attrs = json_set(attrs, '$.dest_ip_dns', ?), rev = `+revNext+`
		WHERE span_id = ? AND tenant_id = ? AND status != 'blocked'`,
		value, spanID, event.DefaultTenant)
	return err
}
