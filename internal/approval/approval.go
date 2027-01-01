// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package approval implements the policy action "ask": a call is held until
// the developer approves or denies it in the web UI, unless a remembered
// approval (a grant, see grant.go) already covers it.
//
// The process that holds the call (a `monitor wrap`, or `monitor serve` for
// LLM and remote MCP calls) writes a pending request to the shared SQLite
// file and polls it; `monitor serve` shows pending requests in the UI and
// records the decision. No decision before the timeout, no `monitor serve`
// running, or no database means the call is denied: ask fails closed.
package approval

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strconv"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/content"
	"github.com/Andrej997/local-ai-monitor/internal/redact"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

// Outcome is how an approval request ended.
type Outcome string

const (
	Approved    Outcome = "approved"
	Denied      Outcome = "denied"
	Expired     Outcome = "expired"     // no decision in time
	Unavailable Outcome = "unavailable" // nobody can be asked (monitor serve is not running)
	Canceled    Outcome = "canceled"    // the client gave up while waiting
)

// Request describes the call awaiting a decision.
type Request struct {
	Kind      string // tool | resource | llm
	Server    string
	Tool      string
	Resource  string
	Provider  string
	Model     string
	Rule      string
	Detail    string // what the rule found (policy.Decision.Detail), shown next to its name
	Client    string
	SessionID string
	SpanID    string
	Args      any // shown to the developer while pending (redacted, never kept after the decision)
}

// Approver decides held calls.
type Approver interface {
	Ask(ctx context.Context, r Request) Outcome
	Timeout() time.Duration
}

// Message explains a non-approved outcome to the agent (and in the span).
func Message(o Outcome, rule string, timeout time.Duration) string {
	what := "the call needs the developer's approval"
	if rule != "" {
		what = fmt.Sprintf("rule %q requires the developer's approval", rule)
	}
	switch o {
	case Denied:
		return what + ", and the developer denied it"
	case Expired:
		return what + ", and it was not approved within " + timeout.String()
	case Unavailable:
		return what + ", but nobody can approve it: start `monitor serve` and approve it in the web UI"
	case Canceled:
		return what + "; the client canceled the request while it was waiting"
	}
	return what
}

// HeartbeatKey is the meta key `monitor serve` refreshes while it runs.
const HeartbeatKey = "serve_heartbeat"

const (
	heartbeatEvery = 2 * time.Second
	heartbeatStale = 10 * time.Second
	pollEvery      = 150 * time.Millisecond
	previewBytes   = 4 << 10
)

// Store is an Approver backed by the shared SQLite file.
type Store struct {
	St   *sqlite.Store
	Wait time.Duration
	// Local is set in `monitor serve`: the UI runs in this process, so the
	// heartbeat check is skipped.
	Local bool
	Logf  func(string, ...any)
	Now   func() time.Time
}

// Timeout implements Approver.
func (s *Store) Timeout() time.Duration { return s.Wait }

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Store) logf(f string, a ...any) {
	if s.Logf != nil {
		s.Logf(f, a...)
	}
}

// Ask implements Approver.
func (s *Store) Ask(ctx context.Context, r Request) Outcome {
	if s == nil || s.St == nil {
		return Unavailable
	}
	// A remembered approval needs nobody to answer, so it is checked
	// before asking whether monitor serve runs.
	if s.Grant(ctx, r) != "" {
		return Granted
	}
	if !s.Local && !ServeRunning(ctx, s.St, s.now()) {
		return Unavailable
	}
	now := s.now()
	a := &sqlite.Approval{
		ID: newID(), Created: now, Expires: now.Add(s.Wait),
		Kind: r.Kind, Server: r.Server, Tool: r.Tool, Resource: r.Resource,
		Provider: r.Provider, Model: r.Model, Rule: r.Rule, ClientName: r.Client,
		SessionID: r.SessionID, SpanID: r.SpanID, Detail: redact.String(r.Detail),
		ArgsPreview: (&content.Capturer{MaxBytes: previewBytes}).Value(r.Args),
	}
	if err := s.St.CreateApproval(ctx, a); err != nil {
		s.logf("cannot record approval request: %v", err)
		return Unavailable
	}

	deadline := time.NewTimer(s.Wait)
	defer deadline.Stop()
	tick := time.NewTicker(pollEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			s.settle(a.ID, sqlite.ApprovalCanceled)
			return Canceled
		case <-deadline.C:
			if st := s.settle(a.ID, sqlite.ApprovalExpired); st != "" {
				return outcomeOf(st) // decided at the last moment
			}
			return Expired
		case <-tick.C:
			st, err := s.St.ApprovalState(ctx, a.ID)
			if err != nil {
				continue // busy database: try again on the next tick
			}
			switch st {
			case sqlite.ApprovalApproved, sqlite.ApprovalDenied, sqlite.ApprovalExpired, sqlite.ApprovalCanceled:
				return outcomeOf(st)
			}
		}
	}
}

// settle moves the request to state; when it was already settled it
// returns that earlier state instead.
func (s *Store) settle(id, state string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ok, err := s.St.SettleApproval(ctx, id, state, s.now())
	if err != nil {
		s.logf("cannot settle approval request: %v", err)
		return ""
	}
	if ok {
		return ""
	}
	st, _ := s.St.ApprovalState(ctx, id)
	return st
}

func outcomeOf(state string) Outcome {
	switch state {
	case sqlite.ApprovalApproved:
		return Approved
	case sqlite.ApprovalDenied:
		return Denied
	case sqlite.ApprovalCanceled:
		return Canceled
	}
	return Expired
}

// ServeRunning reports whether `monitor serve` refreshed its heartbeat recently.
func ServeRunning(ctx context.Context, st *sqlite.Store, now time.Time) bool {
	v, err := st.GetMeta(ctx, HeartbeatKey)
	if err != nil || v == "" {
		return false
	}
	ns, err := strconv.ParseInt(v, 10, 64)
	return err == nil && now.Sub(time.Unix(0, ns)) < heartbeatStale
}

func newID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
