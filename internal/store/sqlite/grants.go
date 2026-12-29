// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package sqlite

import (
	"context"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
)

// Grant is a remembered approval: calls under the ask rule Rule that match
// it go through without asking until Expires, or until it is revoked.
// Empty Server, Tool, Resource, Provider and Model never act as wildcards:
// a grant matches exactly the call it was made for. SessionID, when set,
// limits it to one session; Path, when set, to calls whose paths are all
// under it (internal/approval checks that).
type Grant struct {
	ID        string
	Created   time.Time
	Expires   time.Time
	Revoked   time.Time // zero while active
	Kind      string    // tool | resource | llm
	Server    string
	Tool      string
	Resource  string
	Provider  string
	Model     string
	Rule      string
	SessionID string
	Path      string
	CreatedBy string // principal, or "terminal"
	Source    string // web | terminal
	Uses      int64
	LastUsed  time.Time
}

const grantCols = `id, created_ns, expires_ns, revoked_ns, kind, server, tool, resource, provider, model,
	rule, session_id, path, created_by, source, uses, last_used_ns`

// CreateGrant records a grant.
func (s *Store) CreateGrant(ctx context.Context, g *Grant) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO grants (tenant_id, `+grantCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		event.DefaultTenant, g.ID, g.Created.UnixNano(), g.Expires.UnixNano(), 0, g.Kind, g.Server, g.Tool, g.Resource,
		g.Provider, g.Model, g.Rule, g.SessionID, g.Path, g.CreatedBy, g.Source, 0, 0)
	return err
}

// ActiveGrants returns the unrevoked, unexpired grants for one rule and
// call, newest first. The caller checks session and path.
func (s *Store) ActiveGrants(ctx context.Context, kind, rule, server, tool, resource, provider, model string, now time.Time) ([]Grant, error) {
	return s.grantsWhere(ctx, `SELECT `+grantCols+` FROM grants
		WHERE tenant_id = ? AND rule = ? AND kind = ? AND server = ? AND tool = ? AND resource = ? AND provider = ? AND model = ?
		  AND revoked_ns = 0 AND expires_ns > ?
		ORDER BY created_ns DESC LIMIT 50`,
		event.DefaultTenant, rule, kind, server, tool, resource, provider, model, now.UnixNano())
}

// UseGrant counts one call allowed by the grant.
func (s *Store) UseGrant(ctx context.Context, id string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE grants SET uses = uses + 1, last_used_ns = ? WHERE id = ?`, now.UnixNano(), id)
	return err
}

// Grants returns the active grants and those revoked or expired in the
// last day, newest first.
func (s *Store) Grants(ctx context.Context, now time.Time) ([]Grant, error) {
	since := now.Add(-24 * time.Hour).UnixNano()
	return s.grantsWhere(ctx, `SELECT `+grantCols+` FROM grants
		WHERE tenant_id = ? AND (expires_ns > ? OR revoked_ns > ?)
		ORDER BY created_ns DESC LIMIT 200`, event.DefaultTenant, since, since)
}

// Grant returns one grant (nil when it does not exist).
func (s *Store) Grant(ctx context.Context, id string) (*Grant, error) {
	list, err := s.grantsWhere(ctx, `SELECT `+grantCols+` FROM grants WHERE id = ?`, id)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return &list[0], nil
}

// RevokeGrant ends an active grant. It reports false when the grant does
// not exist or has already ended.
func (s *Store) RevokeGrant(ctx context.Context, id string, now time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE grants SET revoked_ns = ? WHERE id = ? AND revoked_ns = 0 AND expires_ns > ?`,
		now.UnixNano(), id, now.UnixNano())
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (s *Store) grantsWhere(ctx context.Context, q string, args ...any) ([]Grant, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Grant
	for rows.Next() {
		var g Grant
		var created, expires, revoked, lastUsed int64
		if err := rows.Scan(&g.ID, &created, &expires, &revoked, &g.Kind, &g.Server, &g.Tool, &g.Resource,
			&g.Provider, &g.Model, &g.Rule, &g.SessionID, &g.Path, &g.CreatedBy, &g.Source, &g.Uses, &lastUsed); err != nil {
			return nil, err
		}
		g.Created, g.Expires = time.Unix(0, created), time.Unix(0, expires)
		if revoked > 0 {
			g.Revoked = time.Unix(0, revoked)
		}
		if lastUsed > 0 {
			g.LastUsed = time.Unix(0, lastUsed)
		}
		out = append(out, g)
	}
	return out, rows.Err()
}
