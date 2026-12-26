// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package ext is the public extension API of monitor.
//
// The monitor command (cmd/monitor) runs with the defaults defined here:
// local access without login, everything authorized, the YAML policy as the
// only policy, in-memory state and no extra audit sink. Another Go module can
// build its own binary with app.Main and an ext.Set that replaces some of
// them, without changing this module.
//
// # Compatibility
//
// APIVersion is bumped on any incompatible change to this package. Within a
// version, types only gain fields and constants, interfaces do not change,
// and the zero value of every new field keeps the old behavior. Optional
// capabilities are added as separate interfaces that an implementation may
// also satisfy (as io.Closer is used below), never as new methods.
//
// # Rules for implementations
//
//   - Blocking stays in this module. An extension may tighten or
//     relax a decision, but the core policy runs with or without it.
//   - Hot-path methods (PolicyEngine.Decide, StateStore) are called on every
//     request: keep them fast and never block on the network for long.
//   - A panicking PolicyEngine is treated as a deny (fail closed). Errors
//     from other extensions are logged and the request continues.
//   - Values passed in (arguments, spans) are shared: do not modify them.
package ext

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// APIVersion is the version of this extension API.
const APIVersion = 1

// Set is the extensions a binary runs with. Nil fields use the defaults
// (see Defaults).
type Set struct {
	Auth   AuthProvider
	Authz  Authorizer
	Policy PolicyEngine
	State  StateStore
	Audit  []AuditSink
	// Commands are extra subcommands ("monitor <name> ...").
	Commands []Command
	// Name is shown in `monitor version` and the UI, e.g. "my-monitor".
	Name string
	// About is an optional line shown after the version, e.g. build details.
	About string
}

// Defaults returns s with every nil extension replaced by its default.
func (s Set) Defaults() Set {
	if s.Auth == nil {
		s.Auth = LocalAuth{}
	}
	if s.Authz == nil {
		s.Authz = AllowAll{}
	}
	if s.Policy == nil {
		s.Policy = LocalPolicy{}
	}
	if s.State == nil {
		s.State = NewMemoryState(100_000)
	}
	if s.Name == "" {
		s.Name = "local-ai-monitor"
	}
	return s
}

// ---- authentication ----

// Principal is who made a request to the web UI or API.
type Principal struct {
	ID    string   // stable identifier, e.g. "local" or an OIDC subject
	Name  string   // for display and audit records
	Roles []string // interpreted by the Authorizer
}

// LocalPrincipal is the developer at the machine (the default).
var LocalPrincipal = Principal{ID: "local", Name: "local developer"}

// ErrUnauthenticated means the request carries no valid identity (HTTP 401).
var ErrUnauthenticated = errors.New("not authenticated")

// AuthProvider identifies the caller of a web UI or API request. The proxy
// routes (MCP, LLM) are not authenticated by it: they only accept local
// callers in every build.
type AuthProvider interface {
	Authenticate(r *http.Request) (Principal, error)
}

// AuthRoutes is an optional capability of an AuthProvider: handlers for its
// own endpoints (login, callback, logout), mounted under /auth/.
type AuthRoutes interface {
	AuthHandler() http.Handler
}

// LocalAuth accepts every request as LocalPrincipal. It is only safe because
// the server listens on loopback and checks Host and Origin.
type LocalAuth struct{}

// Authenticate implements AuthProvider.
func (LocalAuth) Authenticate(*http.Request) (Principal, error) { return LocalPrincipal, nil }

// ---- authorization ----

// Action is what a principal wants to do in the web UI or API.
type Action string

// Actions checked by the API.
const (
	ActionReadEvents     Action = "events.read"    // requests, request paths, statistics, tools
	ActionReadContent    Action = "content.read"   // captured prompts, arguments and results
	ActionReadPolicy     Action = "policy.read"    // the active rules
	ActionReadApprovals  Action = "approvals.read" // calls waiting for approval
	ActionDecideApproval Action = "approvals.decide"
)

// ErrForbidden means the principal may not perform the action (HTTP 403).
var ErrForbidden = errors.New("forbidden")

// Authorizer decides whether a principal may perform an action. resource
// names the object when there is one (a span id, an approval id), else "".
type Authorizer interface {
	Authorize(ctx context.Context, p Principal, a Action, resource string) error
}

// AllowAll authorizes everything (the default: one local developer).
type AllowAll struct{}

// Authorize implements Authorizer.
func (AllowAll) Authorize(context.Context, Principal, Action, string) error { return nil }

// ---- policy ----

// Request kinds.
const (
	KindTool     = "tool"     // MCP tools/call
	KindResource = "resource" // MCP resources/read
	KindLLM      = "llm"      // LLM API call
)

// PolicyRequest describes a call about to happen.
type PolicyRequest struct {
	Kind     string // KindTool | KindResource | KindLLM
	Server   string // MCP server name
	Tool     string
	Resource string
	Provider string // LLM provider
	Model    string
	Args     map[string]any // tool arguments; read only
	Client   string         // client name, when known (e.g. "claude-code")
	Session  string         // MCP session or trace id
}

// Decision actions.
const (
	Allow = "allow"
	Deny  = "deny"
	Ask   = "ask"
)

// Decision is the outcome for a request.
type Decision struct {
	Action   string // Allow | Deny | Ask
	Rule     string // rule name, "" for a default
	Enforced bool   // false: only recorded (dry-run)
	Reason   string // shown to the agent when the call is denied
}

// PolicyEngine makes the final decision. local is the decision of the YAML
// policy; returning it unchanged keeps the default behavior. An engine for a
// team may, for example, deny what an organization forbids even when the
// local file allows it. Decisions are enforced at call time; hiding tools
// from tools/list follows the local policy only.
type PolicyEngine interface {
	Decide(ctx context.Context, req PolicyRequest, local Decision) Decision
}

// LocalPolicy returns the local decision (the default).
type LocalPolicy struct{}

// Decide implements PolicyEngine.
func (LocalPolicy) Decide(_ context.Context, _ PolicyRequest, local Decision) Decision { return local }

// ---- state ----

// StateStore keeps short-lived shared state, such as which trace issued a
// tool call. The default keeps it in memory; a store shared by
// several monitor instances lets them continue each other's traces.
// Errors are treated as a miss.
type StateStore interface {
	Get(ctx context.Context, key string) (value string, ok bool, err error)
	Set(ctx context.Context, key, value string, ttl time.Duration) error
}

// ---- audit ----

// Audit event kinds.
const (
	AuditSpan     = "span"             // a recorded request (Span is set)
	AuditApproval = "approval.decided" // a developer decided a held call (Data: id, decision, rule, target)
)

// AuditEvent is something worth a durable record.
type AuditEvent struct {
	Time      time.Time
	Kind      string
	Principal string // who acted, for events caused by a person
	Span      *Span
	Data      map[string]string
}

// AuditSink receives events in batches, after they are stored locally.
// Record runs off the hot path, but slow sinks delay the next batch. An
// implementation that holds resources may also implement io.Closer.
type AuditSink interface {
	Record(ctx context.Context, events []AuditEvent) error
}

// Span is the public, stable form of a recorded request. Captured content is
// deliberately absent: it is subject to retention, an audit trail is not.
// The JSON names are part of the API.
type Span struct {
	TraceID  string        `json:"trace_id"`
	SpanID   string        `json:"span_id"`
	ParentID string        `json:"parent_id,omitempty"`
	LinkKind string        `json:"link_kind,omitempty"` // how ParentID was found: explicit, tool_call_id, args, ...
	Kind     string        `json:"kind"`                // mcp.tool_call, mcp.resource_read, llm.chat, ...
	Method   string        `json:"method,omitempty"`
	Start    time.Time     `json:"start"`
	Duration time.Duration `json:"duration_ns"`
	Status   string        `json:"status"` // ok | error | blocked

	Server    string `json:"server,omitempty"`
	Tool      string `json:"tool,omitempty"`
	Resource  string `json:"resource,omitempty"`
	Client    string `json:"client,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	ArgsHash  string `json:"args_hash,omitempty"`

	PolicyRule     string `json:"policy_rule,omitempty"`
	PolicyAction   string `json:"policy_action,omitempty"`
	PolicyEnforced bool   `json:"policy_enforced,omitempty"`

	Provider         string `json:"provider,omitempty"`
	Model            string `json:"model,omitempty"`
	InputTokens      int64  `json:"input_tokens,omitempty"`
	OutputTokens     int64  `json:"output_tokens,omitempty"`
	CacheReadTokens  int64  `json:"cache_read_tokens,omitempty"`
	CacheWriteTokens int64  `json:"cache_write_tokens,omitempty"`

	Error string            `json:"error,omitempty"`
	Attrs map[string]string `json:"attrs,omitempty"` // approval, approval_wait_ms, ...
}

// ---- commands ----

// Command is an extra subcommand.
type Command struct {
	Name    string
	Usage   string // e.g. "audit verify | tail [-n N]"
	Summary string
	Run     func(args []string) int
}
