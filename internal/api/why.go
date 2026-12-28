// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/changes"
	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

// ---- why a call happened ----

// Why explains a tool call: which model response asked for it, what the
// model had seen just before, and the signals in that history (a result
// that looked like a prompt injection, secrets read earlier).
type Why struct {
	SpanID string `json:"span_id"`
	// AskedBy is the LLM call whose response requested this call; nil when
	// the agent's LLM calls do not go through the monitor.
	AskedBy *AskedBy `json:"asked_by,omitempty"`
	// Seen: the tool results the model had in the request that led to
	// this call (the results it was answering).
	Seen []Span `json:"seen"`
	// Before: without AskedBy, the calls of the same session that finished
	// just before this one, newest first.
	Before  []Span   `json:"before"`
	Signals []Signal `json:"signals"`
}

// AskedBy is the LLM call that requested a tool call.
type AskedBy struct {
	Span Span `json:"span"`
	// Link: how the call was tied to it: tool_use (exact id), heuristic
	// (same tool and arguments), explicit (trace context).
	Link      string `json:"link"`
	ToolUseID string `json:"tool_use_id,omitempty"`
	// Calls is how many tool calls that response asked for.
	Calls int `json:"calls"`
}

// Signal is something in the history that bears on the call.
type Signal struct {
	Kind   string    `json:"kind"` // injection | taint
	SpanID string    `json:"span_id"`
	Label  string    `json:"label"` // the call it was found in
	Time   time.Time `json:"time"`
	Detail string    `json:"detail"`
	// Immediate: it was in what the model saw right before asking for
	// this call, not only earlier in the session.
	Immediate bool `json:"immediate"`
	Span      Span `json:"span"`
}

func (s *Server) why(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	row, err := s.Store.Span(ctx, r.PathValue("span_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if row == nil {
		writeError(w, http.StatusNotFound, "no such request (it may be older than the retention period)")
		return
	}
	if strings.HasPrefix(row.Kind, "llm.") {
		writeError(w, http.StatusBadRequest, "only tool calls are explained; an LLM call is the start of its own step")
		return
	}
	var parent *sqlite.Row
	var trace []sqlite.Row
	if row.ParentID != "" {
		if parent, err = s.Store.Span(ctx, row.ParentID); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if parent != nil && !strings.HasPrefix(parent.Kind, "llm.") {
			parent = nil
		}
		if parent != nil {
			if trace, err = s.Store.Trace(ctx, row.TraceID); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
	}
	earlier, err := s.Store.SessionCallsBefore(ctx, row.SessionID, row.Start, 200)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, explain(*row, parent, trace, earlier))
}

// explain builds a Why from the call, the LLM call that asked for it (nil
// if none), that call's trace, and the session's earlier calls (newest
// first).
func explain(row sqlite.Row, parent *sqlite.Row, trace, earlier []sqlite.Row) Why {
	out := Why{SpanID: row.SpanID, Seen: []Span{}, Before: []Span{}, Signals: []Signal{}}
	immediate := map[string]bool{}

	if parent != nil {
		var calls []event.ToolCall
		_ = json.Unmarshal([]byte(parent.Attrs["tool_calls"]), &calls)
		out.AskedBy = &AskedBy{Span: ToSpan(*parent), Link: row.LinkKind, ToolUseID: row.Attrs["tool_use_id"], Calls: len(calls)}
		var ids []string
		_ = json.Unmarshal([]byte(parent.Attrs["tool_results"]), &ids)
		want := map[string]bool{}
		for _, id := range ids {
			want[id] = true
		}
		for _, t := range trace {
			if id := t.Attrs["tool_use_id"]; id != "" && want[id] && !strings.HasPrefix(t.Kind, "llm.") {
				out.Seen = append(out.Seen, ToSpan(t))
				immediate[t.SpanID] = true
			}
		}
		// The request itself carried a flagged result (the LLM proxy scans
		// what it forwards), even when that tool ran outside the monitor.
		if inj := parent.Attrs["injection"]; inj != "" {
			out.Signals = append(out.Signals, Signal{Kind: "injection", SpanID: parent.SpanID, Label: label(*parent),
				Time: parent.Start, Detail: inj, Immediate: true, Span: ToSpan(*parent)})
		}
	} else {
		// What the agent had just done: calls that had finished when this
		// one started (results it could have read).
		for _, e := range earlier {
			if e.SpanID == row.SpanID || e.Start.Add(e.Duration).After(row.Start) {
				continue
			}
			out.Before = append(out.Before, ToSpan(e))
			immediate[e.SpanID] = len(out.Before) == 1
			if len(out.Before) == 3 {
				break
			}
		}
	}

	// The latest flagged result and the latest secret read in the session.
	haveInjection := len(out.Signals) > 0
	haveTaint := false
	for _, e := range earlier {
		if e.SpanID == row.SpanID {
			continue
		}
		age := row.Start.Sub(e.Start)
		if inj := e.Attrs["injection"]; inj != "" && !haveInjection && age <= policy.InjectionWindow {
			haveInjection = true
			out.Signals = append(out.Signals, Signal{Kind: "injection", SpanID: e.SpanID, Label: label(e), Time: e.Start,
				Detail: inj, Immediate: immediate[e.SpanID], Span: ToSpan(e)})
		}
		if e.Attrs["taint"] != "" && !haveTaint && age <= policy.TaintWindow {
			haveTaint = true
			out.Signals = append(out.Signals, Signal{Kind: "taint", SpanID: e.SpanID, Label: label(e), Time: e.Start,
				Detail: e.Attrs["taint_source"], Immediate: immediate[e.SpanID], Span: ToSpan(e)})
		}
	}
	// Results in Seen may be in another session (an MCP server's own).
	for _, sp := range out.Seen {
		if sp.Attrs["injection"] != "" && !haveInjection {
			haveInjection = true
			out.Signals = append(out.Signals, Signal{Kind: "injection", SpanID: sp.SpanID, Label: sp.Server + " · " + sp.Tool,
				Time: sp.Time, Detail: sp.Attrs["injection"], Immediate: true, Span: sp})
		}
	}
	sort.SliceStable(out.Signals, func(i, j int) bool { return out.Signals[i].Immediate && !out.Signals[j].Immediate })
	return out
}

func label(r sqlite.Row) string {
	switch {
	case strings.HasPrefix(r.Kind, "llm."):
		return r.Provider + " · " + r.Model
	case r.Resource != "":
		return r.Server + " · " + r.Resource
	}
	return r.Server + " · " + r.Tool
}

// ---- changes made by a task ----

// FileChanges is the diff of one file over a task.
type FileChanges struct {
	File    string       `json:"file"`
	Added   int          `json:"added"`
	Removed int          `json:"removed"`
	Changes []CallChange `json:"changes"`
}

// CallChange is one call's change to a file.
type CallChange struct {
	changes.Change
	SpanID string    `json:"span_id"`
	Time   time.Time `json:"time"`
	Tool   string    `json:"tool"`
	Server string    `json:"server"`
	Status string    `json:"status"`
	// Applied is false for a call that was blocked, failed or was never run:
	// its diff is what the agent tried to do.
	Applied bool `json:"applied"`
}

// Changes is what the file-editing calls of a task changed.
type Changes struct {
	Files []FileChanges `json:"files"`
	// Calls is how many calls could edit files; Unreadable how many of
	// them had no readable captured content (capture off, or cut short).
	Calls      int `json:"calls"`
	Unreadable int `json:"unreadable"`
}

func (s *Server) traceChanges(w http.ResponseWriter, r *http.Request) {
	if s.notModified(w, r, "c", r.PathValue("id")) {
		return
	}
	rows, err := s.Store.Trace(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(rows) == 0 {
		writeError(w, http.StatusNotFound, "no such request path (it may be older than the retention period)")
		return
	}
	s.writeChanges(w, r, rows)
}

func (s *Server) spanChanges(w http.ResponseWriter, r *http.Request) {
	row, err := s.Store.Span(r.Context(), r.PathValue("span_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if row == nil {
		writeError(w, http.StatusNotFound, "no such request")
		return
	}
	s.writeChanges(w, r, []sqlite.Row{*row})
}

func (s *Server) writeChanges(w http.ResponseWriter, r *http.Request, rows []sqlite.Row) {
	out := Changes{Files: []FileChanges{}}
	byFile := map[string]int{}
	for _, row := range rows {
		if strings.HasPrefix(row.Kind, "llm.") || !changes.Edits(row.Server, row.Tool) {
			continue
		}
		out.Calls++
		var cs []changes.Change
		if row.HasContent {
			c, err := s.Store.Content(r.Context(), row.SpanID)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			if c != nil {
				cs = changes.FromCall(row.Server, row.Tool, c.Input, c.Output)
			}
		}
		if len(cs) == 0 {
			out.Unreadable++
			continue
		}
		status := StatusOf(row)
		applied := status == "ok" || status == "would-block"
		if row.Attrs["approval"] == "asked_in_claude" {
			applied = false // asked in Claude Code and no result came: not run
		}
		for _, c := range cs {
			i, ok := byFile[c.File]
			if !ok {
				i = len(out.Files)
				byFile[c.File] = i
				out.Files = append(out.Files, FileChanges{File: c.File})
			}
			f := &out.Files[i]
			f.Changes = append(f.Changes, CallChange{Change: c, SpanID: row.SpanID, Time: row.Start, Tool: row.Tool,
				Server: row.Server, Status: status, Applied: applied})
			if applied {
				f.Added += c.Added
				f.Removed += c.Removed
			}
		}
	}
	writeJSON(w, out)
}
