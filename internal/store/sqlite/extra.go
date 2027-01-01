// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
)

// ---- captured content ----

// Content returns the captured content of a span (nil when none was stored).
func (s *Store) Content(ctx context.Context, spanID string) (*event.Content, error) {
	var c event.Content
	err := s.db.QueryRowContext(ctx, `SELECT input, output FROM span_content WHERE tenant_id = ? AND span_id = ?`,
		event.DefaultTenant, spanID).Scan(&c.Input, &c.Output)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// ---- retention ----

// pruneBatch keeps each delete short so writers (other processes) are not
// held up for long.
const pruneBatch = 5000

// Prune deletes spans, captured content and settled approvals that started
// before t, and grants that expired before t. It returns the number of spans deleted.
func (s *Store) Prune(ctx context.Context, before time.Time) (int64, error) {
	ns := before.UnixNano()
	var total int64
	for _, q := range []struct {
		sql   string
		count bool
	}{
		{`DELETE FROM spans WHERE id IN (SELECT id FROM spans WHERE start_ns < ? LIMIT ` + strconv.Itoa(pruneBatch) + `)`, true},
		{`DELETE FROM span_content WHERE span_id IN (SELECT span_id FROM span_content WHERE start_ns < ? LIMIT ` + strconv.Itoa(pruneBatch) + `)`, false},
		{`DELETE FROM approvals WHERE id IN (SELECT id FROM approvals WHERE created_ns < ? AND state != 'pending' LIMIT ` + strconv.Itoa(pruneBatch) + `)`, false},
		{`DELETE FROM grants WHERE id IN (SELECT id FROM grants WHERE expires_ns < ? LIMIT ` + strconv.Itoa(pruneBatch) + `)`, false},
	} {
		for {
			res, err := s.db.ExecContext(ctx, q.sql, ns)
			if err != nil {
				return total, err
			}
			n, _ := res.RowsAffected()
			if q.count {
				total += n
			}
			if n < pruneBatch {
				break
			}
			select {
			case <-ctx.Done():
				return total, ctx.Err()
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	return total, nil
}

// ---- meta ----

// GetMeta returns a stored value ("" when unset).
func (s *Store) GetMeta(ctx context.Context, key string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// SetMeta stores a value.
func (s *Store) SetMeta(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// Rows after a cursor, for exporters: spans with id > after, oldest first.
func (s *Store) After(ctx context.Context, after int64, limit int) ([]Row, error) {
	return s.scan(ctx, `SELECT id, `+selectCols+` FROM spans WHERE id > ? ORDER BY id LIMIT ?`, after, limit)
}

// ---- approvals ----

// Approval states.
const (
	ApprovalPending  = "pending"
	ApprovalApproved = "approved"
	ApprovalDenied   = "denied"
	ApprovalExpired  = "expired"  // nobody decided in time
	ApprovalCanceled = "canceled" // the client gave up, or the process ended
)

// Approval is a call waiting for (or settled by) the developer's decision.
type Approval struct {
	ID          string
	Created     time.Time
	Expires     time.Time
	State       string
	Decided     time.Time
	Kind        string // tool | resource | llm
	Server      string
	Tool        string
	Resource    string
	Provider    string
	Model       string
	Rule        string
	ClientName  string
	SessionID   string
	SpanID      string
	ArgsPreview string // redacted; cleared once the request is settled
	Detail      string // what the rule found, redacted; cleared with ArgsPreview
	DecidedBy   string // principal who decided; "" for expiry and cancellation
}

const approvalCols = `id, created_ns, expires_ns, state, decided_ns, kind, server, tool, resource,
	provider, model, rule, client_name, session_id, span_id, args_preview, decided_by, detail`

// CreateApproval records a pending request.
func (s *Store) CreateApproval(ctx context.Context, a *Approval) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO approvals (tenant_id, `+approvalCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		event.DefaultTenant, a.ID, a.Created.UnixNano(), a.Expires.UnixNano(), ApprovalPending, 0,
		a.Kind, a.Server, a.Tool, a.Resource, a.Provider, a.Model, a.Rule, a.ClientName, a.SessionID, a.SpanID, a.ArgsPreview, "", a.Detail)
	return err
}

// ApprovalState returns the state of a request ("" when it does not exist).
func (s *Store) ApprovalState(ctx context.Context, id string) (string, error) {
	var st string
	err := s.db.QueryRowContext(ctx, `SELECT state FROM approvals WHERE id = ?`, id).Scan(&st)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return st, err
}

// SettleApproval moves a pending, unexpired request to state. It reports
// false when the request was already settled or has expired, so a decision
// can never overwrite another one. The argument preview and the detail are cleared.
func (s *Store) SettleApproval(ctx context.Context, id, state string, now time.Time) (bool, error) {
	return s.SettleApprovalBy(ctx, id, state, "", now)
}

// SettleApprovalBy is SettleApproval that records who decided.
func (s *Store) SettleApprovalBy(ctx context.Context, id, state, by string, now time.Time) (bool, error) {
	q := `UPDATE approvals SET state = ?, decided_ns = ?, decided_by = ?, args_preview = '', detail = '' WHERE id = ? AND state = 'pending'`
	args := []any{state, now.UnixNano(), by, id}
	if state == ApprovalApproved || state == ApprovalDenied {
		q += ` AND expires_ns > ?` // a late click must not approve an expired request
		args = append(args, now.UnixNano())
	}
	res, err := s.db.ExecContext(ctx, q, args...)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// Approvals returns pending requests and the most recently settled ones.
func (s *Store) Approvals(ctx context.Context, recent int) ([]Approval, error) {
	return s.approvalsWhere(ctx, `SELECT `+approvalCols+` FROM (
			SELECT * FROM approvals WHERE tenant_id = ? AND state = 'pending'
			UNION ALL
			SELECT * FROM (SELECT * FROM approvals WHERE tenant_id = ? AND state != 'pending' ORDER BY created_ns DESC LIMIT ?)
		) ORDER BY created_ns`, event.DefaultTenant, event.DefaultTenant, recent)
}

func (s *Store) approvalsWhere(ctx context.Context, q string, args ...any) ([]Approval, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Approval
	for rows.Next() {
		var a Approval
		var created, expires, decided int64
		if err := rows.Scan(&a.ID, &created, &expires, &a.State, &decided, &a.Kind, &a.Server, &a.Tool,
			&a.Resource, &a.Provider, &a.Model, &a.Rule, &a.ClientName, &a.SessionID, &a.SpanID, &a.ArgsPreview, &a.DecidedBy, &a.Detail); err != nil {
			return nil, err
		}
		a.Created, a.Expires = time.Unix(0, created), time.Unix(0, expires)
		if decided > 0 {
			a.Decided = time.Unix(0, decided)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Approval returns one request (nil when it does not exist).
func (s *Store) Approval(ctx context.Context, id string) (*Approval, error) {
	list, err := s.approvalsWhere(ctx, `SELECT `+approvalCols+` FROM approvals WHERE id = ?`, id)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return &list[0], nil
}

// ExpireApprovals settles pending requests past their deadline (for
// processes that died while waiting).
func (s *Store) ExpireApprovals(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE approvals SET state = 'expired', decided_ns = ?, args_preview = ''
		WHERE state = 'pending' AND expires_ns < ?`, now.UnixNano(), now.Add(-5*time.Second).UnixNano())
	return err
}
