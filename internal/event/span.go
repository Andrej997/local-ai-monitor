// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package event defines the normalized record of one step in a request path.
package event

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

// DefaultTenant is the only tenant in a self-hosted install. The field exists
// from day one so a future multi-tenant store needs no migration.
const DefaultTenant = "default"

// Status values.
const (
	StatusOK      = "ok"
	StatusError   = "error"
	StatusBlocked = "blocked"
)

// Link kinds: how a span was attached to its trace (see README: Design decisions).
const (
	LinkExplicit  = "explicit"  // traceparent / X-Monitor-Trace / _meta.traceparent
	LinkSession   = "session"   // same MCP session; not tied to an LLM call (yet)
	LinkHeuristic = "heuristic" // tool_use ↔ tools/call by name and argument hash, or tool_result ↔ tool_use id
	LinkToolUse   = "tool_use"  // the client reported the tool_use id of the call (Claude Code hook)
)

// Span is one observed step: an MCP request or an LLM call.
type Span struct {
	TenantID string
	TraceID  string
	SpanID   string
	ParentID string
	LinkKind string // explicit | session | heuristic

	Kind     string // mcp.initialize | mcp.list | mcp.tool_call | mcp.resource | mcp.request | llm.chat | llm.request | tool.call (an agent's built-in tool)
	Method   string // JSON-RPC method, or the API path of an LLM call
	Start    time.Time
	Duration time.Duration
	Status   string

	Server     string
	Tool       string
	Resource   string
	ClientName string
	SessionID  string
	ArgsHash   string // hash of tool arguments; content itself is not stored by default

	PolicyRule     string
	PolicyAction   string // allow | deny | ask | "" when no policy applies
	PolicyEnforced bool   // false for a dry-run deny ("would block") or ask

	// LLM calls only.
	Provider         string // anthropic | openai
	Model            string
	InputTokens      int64
	OutputTokens     int64
	CacheReadTokens  int64
	CacheWriteTokens int64

	Error string
	Attrs map[string]string

	// Content is set only when content capture is on, already redacted.
	Content *Content
}

// Content is the captured payload of a span (JSON or text).
type Content struct {
	Input  string // tool arguments, resource URI, the new turn of a prompt
	Output string // tool result, resource contents, model output
}

// ToolCall is a tool use the model asked for in an LLM response.
type ToolCall struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	ArgsHash string `json:"args_hash,omitempty"`
}

// HashArgs returns a short, stable hash of tool arguments. It is the key that
// ties a model's tool_use to the MCP tools/call that executes it, so both
// sides must hash the same way: encoding/json sorts map keys, and numbers
// decoded as float64 re-encode identically.
func HashArgs(args map[string]any) string {
	if len(args) == 0 {
		return ""
	}
	b, err := json.Marshal(args)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// HashArgsJSON hashes arguments given as a JSON object text ("" when the
// text is empty, not an object, or an empty object).
func HashArgsJSON(raw []byte) string {
	var m map[string]any
	if len(raw) == 0 || json.Unmarshal(raw, &m) != nil {
		return ""
	}
	return HashArgs(m)
}

// Sink receives spans. Emit must not block the caller for long: critical spans
// (blocks and would-blocks) may wait briefly for room, others may be dropped.
type Sink interface {
	Emit(s *Span, critical bool)
}

// Discard is a Sink that drops everything.
var Discard Sink = discard{}

type discard struct{}

func (discard) Emit(*Span, bool) {}

// ParseTraceParent parses a W3C traceparent header
// ("00-<32 hex trace id>-<16 hex parent id>-<2 hex flags>").
func ParseTraceParent(v string) (traceID, parentID string, ok bool) {
	parts := strings.Split(strings.TrimSpace(v), "-")
	if len(parts) < 4 || len(parts[0]) != 2 || len(parts[1]) != 32 || len(parts[2]) != 16 {
		return "", "", false
	}
	if !isHex(parts[1]) || !isHex(parts[2]) || strings.Trim(parts[1], "0") == "" || strings.Trim(parts[2], "0") == "" {
		return "", "", false
	}
	return strings.ToLower(parts[1]), strings.ToLower(parts[2]), true
}

func isHex(s string) bool {
	for _, c := range s {
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F') {
			return false
		}
	}
	return true
}
