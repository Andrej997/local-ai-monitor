// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package correlate ties MCP tool calls to the LLM calls that asked for them,
// so one agent task becomes one request path (README: Design decisions, Recording).
//
// The LLM proxy assigns trace ids to LLM calls itself (explicit headers, or
// a tool_result that answers an earlier tool_use). MCP calls are recorded by
// other processes (`monitor wrap`), so this package links them afterwards:
// a tools/call whose tool name and argument hash match a tool_use from a
// response that finished before the call started is moved into that trace.
package correlate

import (
	"context"
	"strings"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

const (
	// window is how long an MCP call stays eligible for linking.
	window = 15 * time.Minute
	// clockSlack allows for timestamps taken in different processes.
	clockSlack = 2 * time.Second
)

// Store is what the linker needs from the event store.
type Store interface {
	UnlinkedToolCalls(ctx context.Context, since time.Time) ([]sqlite.PendingToolCall, error)
	IssuedToolCalls(ctx context.Context, since time.Time) ([]sqlite.IssuedToolCall, error)
	LinkToolCallAs(ctx context.Context, rowID int64, traceID, parentSpanID, toolUseID, kind string) (bool, error)
}

// Linker links MCP tool calls to LLM traces.
type Linker struct {
	Store Store
	Logf  func(string, ...any)
	Now   func() time.Time // for tests; nil means time.Now
}

// Run links every interval until ctx ends.
func (l *Linker) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if _, err := l.Once(ctx); err != nil {
			if !failing && ctx.Err() == nil && l.Logf != nil {
				l.Logf("correlation: %v", err)
			}
			failing = true
		} else {
			failing = false
		}
	}
}

// Once makes one linking pass and returns how many calls it linked.
func (l *Linker) Once(ctx context.Context) (int, error) {
	now := time.Now()
	if l.Now != nil {
		now = l.Now()
	}
	pending, err := l.Store.UnlinkedToolCalls(ctx, now.Add(-window))
	if err != nil || len(pending) == 0 {
		return 0, err
	}
	issued, err := l.Store.IssuedToolCalls(ctx, pending[0].Start.Add(-window))
	if err != nil {
		return 0, err
	}
	byID := make(map[string]int, len(issued))
	for i, c := range issued {
		byID[c.ID] = i
	}
	linked := 0
	for _, p := range pending {
		// A Claude Code hook reports the tool_use id: an exact match.
		if p.ToolUseID != "" {
			i, ok := byID[p.ToolUseID]
			if !ok {
				continue // the LLM call is not recorded (yet), or went elsewhere
			}
			c := &issued[i]
			ok, err := l.Store.LinkToolCallAs(ctx, p.ID, c.TraceID, c.SpanID, c.ID, event.LinkToolUse)
			if err != nil {
				return linked, err
			}
			c.Used = true
			if ok {
				linked++
			}
			continue
		}
		best := -1
		for i, c := range issued {
			if c.Used || c.ArgsHash != p.ArgsHash || !NameMatches(c.Name, p.Server, p.Tool) {
				continue
			}
			if c.Issued.After(p.Start.Add(clockSlack)) || c.Issued.Before(p.Start.Add(-window)) {
				continue
			}
			// The most recent matching request is the one being executed.
			if best == -1 || c.Issued.After(issued[best].Issued) {
				best = i
			}
		}
		if best == -1 {
			continue
		}
		c := &issued[best]
		ok, err := l.Store.LinkToolCallAs(ctx, p.ID, c.TraceID, c.SpanID, c.ID, event.LinkHeuristic)
		if err != nil {
			return linked, err
		}
		c.Used = true
		if ok {
			linked++
		}
	}
	return linked, nil
}

// NameMatches reports whether the tool name a model used refers to the MCP
// tool `tool` of server `server`. Clients prefix MCP tools to keep them
// apart: Claude Code uses mcp__<server>__<tool>, others <server>_<tool> or
// similar, with the server name sanitized. The argument hash must match as
// well, so a loose suffix check is enough.
func NameMatches(modelName, server, tool string) bool {
	if modelName == tool {
		return true
	}
	if !strings.HasSuffix(modelName, tool) {
		return false
	}
	prefix := strings.TrimSuffix(modelName, tool)
	if !strings.HasSuffix(prefix, "_") && !strings.HasSuffix(prefix, "-") && !strings.HasSuffix(prefix, ".") {
		return false
	}
	return prefix == "mcp__"+sanitize(server)+"__" || strings.Contains(sanitize(prefix), sanitize(server)) || strings.HasPrefix(prefix, "mcp")
}

// sanitize maps a server name to the characters tool names allow.
func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			return r
		}
		return '_'
	}, s)
}
