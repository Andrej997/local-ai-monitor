// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package sqlite stores spans in a local SQLite file. Several `monitor wrap`
// processes (one per MCP server) write to the same file concurrently; WAL
// mode and a busy timeout make that safe.
package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go driver: no cgo, easy cross-compiles

	"github.com/Andrej997/local-ai-monitor/internal/event"
)

const schema = `
CREATE TABLE IF NOT EXISTS spans (
	id              INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id       TEXT    NOT NULL DEFAULT 'default',
	trace_id        TEXT    NOT NULL,
	span_id         TEXT    NOT NULL,
	parent_id       TEXT    NOT NULL DEFAULT '',
	link_kind       TEXT    NOT NULL DEFAULT '',
	kind            TEXT    NOT NULL,
	method          TEXT    NOT NULL DEFAULT '',
	start_ns        INTEGER NOT NULL,
	duration_ns     INTEGER NOT NULL DEFAULT 0,
	status          TEXT    NOT NULL,
	server          TEXT    NOT NULL DEFAULT '',
	tool            TEXT    NOT NULL DEFAULT '',
	resource        TEXT    NOT NULL DEFAULT '',
	client_name     TEXT    NOT NULL DEFAULT '',
	session_id      TEXT    NOT NULL DEFAULT '',
	args_hash       TEXT    NOT NULL DEFAULT '',
	policy_rule     TEXT    NOT NULL DEFAULT '',
	policy_action   TEXT    NOT NULL DEFAULT '',
	policy_enforced INTEGER NOT NULL DEFAULT 0,
	error           TEXT    NOT NULL DEFAULT '',
	attrs           TEXT    NOT NULL DEFAULT '{}',
	provider        TEXT    NOT NULL DEFAULT '',
	model           TEXT    NOT NULL DEFAULT '',
	input_tokens    INTEGER NOT NULL DEFAULT 0,
	output_tokens   INTEGER NOT NULL DEFAULT 0,
	cache_read_tokens  INTEGER NOT NULL DEFAULT 0,
	cache_write_tokens INTEGER NOT NULL DEFAULT 0,
	rev             INTEGER NOT NULL DEFAULT 0 -- see revNext
);
CREATE INDEX IF NOT EXISTS spans_tenant_start ON spans(tenant_id, start_ns);
CREATE INDEX IF NOT EXISTS spans_trace ON spans(trace_id);
CREATE INDEX IF NOT EXISTS spans_server_tool ON spans(server, tool);
CREATE INDEX IF NOT EXISTS spans_method ON spans(method, server);
CREATE INDEX IF NOT EXISTS spans_kind_start ON spans(kind, start_ns);
CREATE INDEX IF NOT EXISTS spans_span_id ON spans(span_id);

-- Captured content (M5): only written with capture.tools or capture.prompts on, already redacted.
CREATE TABLE IF NOT EXISTS span_content (
	span_id   TEXT    PRIMARY KEY,
	tenant_id TEXT    NOT NULL DEFAULT 'default',
	start_ns  INTEGER NOT NULL,
	input     TEXT    NOT NULL DEFAULT '',
	output    TEXT    NOT NULL DEFAULT '',
	-- number of [REDACTED:kind] marks in input and output
	redactions INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS span_content_start ON span_content(start_ns);

-- Small key/value state shared by processes (export cursor, serve heartbeat).
CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

-- Calls waiting for the developer's decision (policy action "ask", M5).
CREATE TABLE IF NOT EXISTS approvals (
	id           TEXT    PRIMARY KEY,
	tenant_id    TEXT    NOT NULL DEFAULT 'default',
	created_ns   INTEGER NOT NULL,
	expires_ns   INTEGER NOT NULL,
	state        TEXT    NOT NULL DEFAULT 'pending',
	decided_ns   INTEGER NOT NULL DEFAULT 0,
	kind         TEXT    NOT NULL DEFAULT '',
	server       TEXT    NOT NULL DEFAULT '',
	tool         TEXT    NOT NULL DEFAULT '',
	resource     TEXT    NOT NULL DEFAULT '',
	provider     TEXT    NOT NULL DEFAULT '',
	model        TEXT    NOT NULL DEFAULT '',
	rule         TEXT    NOT NULL DEFAULT '',
	client_name  TEXT    NOT NULL DEFAULT '',
	session_id   TEXT    NOT NULL DEFAULT '',
	span_id      TEXT    NOT NULL DEFAULT '',
	args_preview TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS approvals_state ON approvals(state, created_ns);

-- Remembered approvals: a call under an ask rule that matches an active
-- grant goes through without asking (see grants.go).
CREATE TABLE IF NOT EXISTS grants (
	id           TEXT    PRIMARY KEY,
	tenant_id    TEXT    NOT NULL DEFAULT 'default',
	created_ns   INTEGER NOT NULL,
	expires_ns   INTEGER NOT NULL,
	revoked_ns   INTEGER NOT NULL DEFAULT 0,
	kind         TEXT    NOT NULL DEFAULT '',
	server       TEXT    NOT NULL DEFAULT '',
	tool         TEXT    NOT NULL DEFAULT '',
	resource     TEXT    NOT NULL DEFAULT '',
	provider     TEXT    NOT NULL DEFAULT '',
	model        TEXT    NOT NULL DEFAULT '',
	rule         TEXT    NOT NULL DEFAULT '',
	session_id   TEXT    NOT NULL DEFAULT '',
	path         TEXT    NOT NULL DEFAULT '',
	created_by   TEXT    NOT NULL DEFAULT '',
	source       TEXT    NOT NULL DEFAULT '',
	uses         INTEGER NOT NULL DEFAULT 0,
	last_used_ns INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS grants_active ON grants(rule, expires_ns);
`

// addedColumns were added after the first schema (M4). Older databases get
// them with ALTER TABLE; the defaults match the CREATE TABLE above.
var addedColumns = []struct{ table, name, def string }{
	{"spans", "provider", "TEXT NOT NULL DEFAULT ''"},
	{"spans", "model", "TEXT NOT NULL DEFAULT ''"},
	{"spans", "input_tokens", "INTEGER NOT NULL DEFAULT 0"},
	{"spans", "output_tokens", "INTEGER NOT NULL DEFAULT 0"},
	{"spans", "cache_read_tokens", "INTEGER NOT NULL DEFAULT 0"},
	{"spans", "cache_write_tokens", "INTEGER NOT NULL DEFAULT 0"},
	{"approvals", "decided_by", "TEXT NOT NULL DEFAULT ''"}, // M6
	{"approvals", "detail", "TEXT NOT NULL DEFAULT ''"},
	{"span_content", "redactions", "INTEGER NOT NULL DEFAULT 0"},
	{"spans", "rev", "INTEGER NOT NULL DEFAULT 0"},
}

// revNext is the value an UPDATE gives spans.rev: one more than any row
// has. SQLite runs one write at a time, across processes too, so later
// changes always get a higher rev; the live stream sends the rows whose
// rev passed the last one it saw (UpdatedAfter). Inserts keep 0: new rows
// are followed by id.
const revNext = `(SELECT COALESCE(MAX(rev), 0) + 1 FROM spans)`

func migrate(db *sql.DB) error {
	have := map[string]bool{}
	for _, table := range []string{"spans", "approvals", "span_content"} {
		rows, err := db.Query(`SELECT name FROM pragma_table_info('` + table + `')`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				rows.Close()
				return err
			}
			have[table+"."+n] = true
		}
		rows.Close()
	}
	for _, c := range addedColumns {
		if have[c.table+"."+c.name] {
			continue
		}
		// Another process may add it at the same moment; that is fine.
		if _, err := db.Exec(`ALTER TABLE ` + c.table + ` ADD COLUMN ` + c.name + ` ` + c.def); err != nil &&
			!strings.Contains(err.Error(), "duplicate column") {
			return err
		}
	}
	// Indexes on added columns, once they exist.
	_, err := db.Exec(`CREATE INDEX IF NOT EXISTS spans_rev ON spans(rev)`)
	return err
}

// Store is a SQLite-backed span store.
type Store struct{ db *sql.DB }

// Open opens (and creates if needed) the database at path.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	dsn := path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("create schema in %s: %w", path, err)
	}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("upgrade schema in %s: %w", path, err)
	}
	return &Store{db: db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

const cols = `tenant_id, trace_id, span_id, parent_id, link_kind, kind, method, start_ns, duration_ns,
	status, server, tool, resource, client_name, session_id, args_hash,
	policy_rule, policy_action, policy_enforced, error, attrs,
	provider, model, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens`

// Insert writes spans in one transaction.
func (s *Store) Insert(ctx context.Context, spans []*event.Span) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO spans (`+cols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	var cstmt *sql.Stmt
	for _, sp := range spans {
		attrs := "{}"
		if len(sp.Attrs) > 0 {
			b, _ := json.Marshal(sp.Attrs)
			attrs = string(b)
		}
		if _, err := stmt.ExecContext(ctx,
			sp.TenantID, sp.TraceID, sp.SpanID, sp.ParentID, sp.LinkKind, sp.Kind, sp.Method,
			sp.Start.UnixNano(), int64(sp.Duration), sp.Status, sp.Server, sp.Tool, sp.Resource,
			sp.ClientName, sp.SessionID, sp.ArgsHash, sp.PolicyRule, sp.PolicyAction,
			boolInt(sp.PolicyEnforced), sp.Error, attrs,
			sp.Provider, sp.Model, sp.InputTokens, sp.OutputTokens, sp.CacheReadTokens, sp.CacheWriteTokens,
		); err != nil {
			return err
		}
		if c := sp.Content; c != nil && (c.Input != "" || c.Output != "") {
			if cstmt == nil {
				if cstmt, err = tx.PrepareContext(ctx, `INSERT OR REPLACE INTO span_content (tenant_id, span_id, start_ns, input, output, redactions) VALUES (?,?,?,?,?,?)`); err != nil {
					return err
				}
				defer cstmt.Close()
			}
			if _, err := cstmt.ExecContext(ctx, sp.TenantID, sp.SpanID, sp.Start.UnixNano(), c.Input, c.Output, Marks(c.Input)+Marks(c.Output)); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// Filter selects spans for Query.
type Filter struct {
	// Follow returns rows with id > AfterID, in the order they were
	// recorded. Otherwise Query returns the Limit rows that started last.
	// A row is recorded when its call ends, so the two orders can differ.
	Follow     bool
	AfterID    int64
	Server     string // exact server name
	PolicyHits bool   // only blocked and would-block rows
	Status     string // ok | blocked | would-block | error | redacted (content had values redacted) | injection (result looked like a prompt injection)
	Search     string // substring of server, method, tool, resource or model
	Kind       string // "llm" or "mcp": only spans of that layer
	// Since and Until bound the start time (Until exclusive); zero: open.
	Since, Until time.Time
	BeforeID     int64 // only rows that started before this row: the next page back
	Limit        int
}

// Row is a stored span with its row id.
type Row struct {
	ID         int64
	HasContent bool // captured content exists (see Content)
	// Redactions counts the [REDACTED:kind] marks in the captured content.
	Redactions int
	event.Span
}

// selectCols is cols plus the number of redaction marks in the captured
// content, or -1 when there is none.
const selectCols = cols + `, COALESCE((SELECT c.redactions FROM span_content c WHERE c.span_id = spans.span_id), -1)`

// Marks counts the redaction marks ("[REDACTED:kind]") in captured text.
func Marks(s string) int { return strings.Count(s, "[REDACTED:") }

// Query returns matching spans, oldest first.
func (s *Store) Query(ctx context.Context, f Filter) ([]Row, error) {
	if f.Limit <= 0 {
		f.Limit = 50
	}
	where, args := "tenant_id = ?", []any{event.DefaultTenant}
	if f.Follow {
		where += " AND id > ?"
		args = append(args, f.AfterID)
	}
	if f.BeforeID > 0 {
		where += " AND (start_ns, id) < (SELECT start_ns, id FROM spans WHERE id = ?)"
		args = append(args, f.BeforeID)
	}
	if !f.Since.IsZero() {
		where += " AND start_ns >= ?"
		args = append(args, f.Since.UnixNano())
	}
	if !f.Until.IsZero() {
		where += " AND start_ns < ?"
		args = append(args, f.Until.UnixNano())
	}
	if f.Server != "" {
		where += " AND server = ?"
		args = append(args, f.Server)
	}
	if f.PolicyHits {
		where += " AND policy_action = 'deny'"
	}
	switch f.Status {
	case "blocked":
		where += " AND status = 'blocked'"
	case "would-block":
		where += " AND " + wouldBlockSQL
	case "error":
		where += " AND status = 'error'"
	case "ok":
		where += " AND status = 'ok' AND NOT (" + wouldBlockSQL + ")"
	case "redacted":
		where += " AND EXISTS(SELECT 1 FROM span_content c WHERE c.span_id = spans.span_id AND c.redactions > 0)"
	case "injection":
		where += " AND " + injectionSQL
	}
	if f.Search != "" {
		like := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(f.Search) + "%"
		where += ` AND (server LIKE ? ESCAPE '\' OR method LIKE ? ESCAPE '\' OR tool LIKE ? ESCAPE '\' OR resource LIKE ? ESCAPE '\' OR model LIKE ? ESCAPE '\')`
		args = append(args, like, like, like, like, like)
	}
	switch f.Kind {
	case "llm":
		where += " AND kind LIKE 'llm.%'"
	case "mcp":
		where += " AND kind LIKE 'mcp.%'"
	}
	order := "start_ns DESC, id DESC" // newest N, reversed below
	if f.Follow {
		order = "id ASC"
	}
	args = append(args, f.Limit)

	out, err := s.scan(ctx,
		`SELECT id, `+selectCols+` FROM spans WHERE `+where+` ORDER BY `+order+` LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	if !f.Follow {
		for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
			out[i], out[j] = out[j], out[i]
		}
	}
	return out, nil
}

func (s *Store) scan(ctx context.Context, query string, args ...any) ([]Row, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Row
	for rows.Next() {
		r, err := scanRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// scanRow scans "id, selectCols" and then extra columns into extra.
func scanRow(rows *sql.Rows, extra ...any) (Row, error) {
	var r Row
	var startNS, durNS, enforced, hasContent int64
	var attrs string
	dest := []any{&r.ID, &r.TenantID, &r.TraceID, &r.SpanID, &r.ParentID, &r.LinkKind,
		&r.Kind, &r.Method, &startNS, &durNS, &r.Status, &r.Server, &r.Tool, &r.Resource,
		&r.ClientName, &r.SessionID, &r.ArgsHash, &r.PolicyRule, &r.PolicyAction, &enforced,
		&r.Error, &attrs, &r.Provider, &r.Model, &r.InputTokens, &r.OutputTokens,
		&r.CacheReadTokens, &r.CacheWriteTokens, &hasContent}
	if err := rows.Scan(append(dest, extra...)...); err != nil {
		return r, err
	}
	r.Start = time.Unix(0, startNS)
	r.Duration = time.Duration(durNS)
	r.PolicyEnforced = enforced != 0
	r.HasContent = hasContent >= 0
	r.Redactions = max(int(hasContent), 0)
	if attrs != "{}" {
		_ = json.Unmarshal([]byte(attrs), &r.Attrs)
	}
	return r, nil
}

// CallRow is a recorded call with its captured input (redacted arguments,
// "" when content capture was off), for a policy simulation.
type CallRow struct {
	Row
	Input string
}

// CallsSince returns the tool calls, resource reads and LLM calls that
// started at or after since, oldest first, at most limit of them. more
// reports that there were more.
func (s *Store) CallsSince(ctx context.Context, since time.Time, limit int) (calls []CallRow, more bool, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, `+selectCols+`,
		COALESCE((SELECT c.input FROM span_content c WHERE c.span_id = spans.span_id), '')
		FROM spans WHERE tenant_id = ? AND start_ns >= ?
		AND kind IN ('mcp.tool_call', 'tool.call', 'mcp.resource', 'llm.chat', 'llm.request')
		ORDER BY start_ns, id LIMIT ?`, event.DefaultTenant, since.UnixNano(), limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var c CallRow
		if c.Row, err = scanRow(rows, &c.Input); err != nil {
			return nil, false, err
		}
		calls = append(calls, c)
	}
	if len(calls) > limit {
		calls, more = calls[:limit], true
	}
	return calls, more, rows.Err()
}

// injectionSQL matches spans whose result looked like a prompt injection.
const injectionSQL = "json_extract(attrs, '$.injection') IS NOT NULL"

// wouldBlockSQL matches spans a dry-run policy would have blocked.
const wouldBlockSQL = "(policy_action = 'deny' AND policy_enforced = 0 AND status != 'blocked')"

// MaxID returns the newest row id (0 when empty).
// MaxRev is the highest rev of a changed row (revNext).
func (s *Store) MaxRev(ctx context.Context) (int64, error) {
	var rev sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT MAX(rev) FROM spans`).Scan(&rev)
	return rev.Int64, err
}

// UpdatedAfter returns the rows changed after they were recorded (a tool
// call completed, a destination resolved, a call linked) whose rev is
// above rev, in the order they changed, at most limit of them, and the
// rev of the last one.
func (s *Store) UpdatedAfter(ctx context.Context, rev int64, limit int) ([]Row, int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, rev FROM spans WHERE tenant_id = ? AND rev > ? ORDER BY rev LIMIT ?`,
		event.DefaultTenant, rev, limit)
	if err != nil {
		return nil, rev, err
	}
	var ids []any
	last := rev
	for rows.Next() {
		var id, r int64
		if err := rows.Scan(&id, &r); err != nil {
			rows.Close()
			return nil, rev, err
		}
		ids, last = append(ids, id), r
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(ids) == 0 {
		return nil, rev, err
	}
	out, err := s.scan(ctx, `SELECT id, `+selectCols+` FROM spans WHERE id IN (?`+strings.Repeat(",?", len(ids)-1)+`) ORDER BY rev`, ids...)
	return out, last, err
}

func (s *Store) MaxID(ctx context.Context) (int64, error) {
	var id sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT MAX(id) FROM spans`).Scan(&id)
	return id.Int64, err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
