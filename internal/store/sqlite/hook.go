// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package sqlite

import (
	"context"
	"encoding/json"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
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
