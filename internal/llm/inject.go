// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package llm

import (
	"encoding/json"
	"strings"
	"sync"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/inject"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
)

// An agent built on an SDK runs its tools itself and sends their results
// back to the model in the next request. The proxy scans the tool results of
// the newest turn only (a conversation is resent on every call, so older
// results were scanned when they were new), never the user's prompt or the
// system prompt.

// toolResults returns the raw JSON of each tool result in the newest turn.
func toolResults(prov, path string, body []byte) []json.RawMessage {
	var out []json.RawMessage
	switch {
	case prov == "openai" && strings.HasSuffix(path, "/responses"):
		var r struct {
			Input json.RawMessage `json:"input"`
		}
		var items []struct {
			Type   string          `json:"type"`
			Output json.RawMessage `json:"output"`
		}
		if json.Unmarshal(body, &r) != nil || json.Unmarshal(r.Input, &items) != nil {
			return nil
		}
		for i := len(items) - 1; i >= 0 && items[i].Type == "function_call_output"; i-- {
			out = append(out, items[i].Output)
		}
	case prov == "openai":
		var r struct {
			Messages []struct {
				Role    string          `json:"role"`
				Content json.RawMessage `json:"content"`
			} `json:"messages"`
		}
		if json.Unmarshal(body, &r) != nil {
			return nil
		}
		for i := len(r.Messages) - 1; i >= 0 && r.Messages[i].Role == "tool"; i-- {
			out = append(out, r.Messages[i].Content)
		}
	default: // Anthropic
		var r struct {
			Messages []struct {
				Role    string          `json:"role"`
				Content json.RawMessage `json:"content"`
			} `json:"messages"`
		}
		if json.Unmarshal(body, &r) != nil {
			return nil
		}
		n := len(r.Messages)
		if n == 0 || r.Messages[n-1].Role != "user" {
			return nil
		}
		var blocks []struct {
			Type    string          `json:"type"`
			Content json.RawMessage `json:"content"`
		}
		if json.Unmarshal(r.Messages[n-1].Content, &blocks) != nil {
			return nil
		}
		for _, b := range blocks {
			if b.Type == "tool_result" && len(b.Content) > 0 {
				out = append(out, b.Content)
			}
		}
	}
	return out
}

// scanToolResults scans the tool results of the newest turn.
func scanToolResults(prov, path string, body []byte) inject.Result {
	var all inject.Result
	for _, raw := range toolResults(prov, path, body) {
		all.Findings = append(all.Findings, inject.JSON(raw).Findings...)
	}
	return all
}

// warnToolResults adds a warning for the model after the tool results of
// the newest turn, so the model reads it with them. Only the top-level keys
// of the request are re-encoded; every other value keeps its bytes. ok is
// false when the request has a shape this does not know: it is then sent
// unchanged.
func warnToolResults(prov, path string, body []byte, text string) ([]byte, bool) {
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil {
		return nil, false
	}
	switch {
	case prov == "openai" && strings.HasSuffix(path, "/responses"):
		var items []map[string]json.RawMessage
		if json.Unmarshal(top["input"], &items) != nil || len(items) == 0 {
			return nil, false
		}
		last := items[len(items)-1]
		if string(last["type"]) != `"function_call_output"` {
			return nil, false
		}
		out, ok := appendText(last["output"], text, "input_text")
		if !ok {
			return nil, false
		}
		last["output"] = out
		top["input"] = mustJSON(items)
	case prov == "openai":
		var msgs []map[string]json.RawMessage
		if json.Unmarshal(top["messages"], &msgs) != nil || len(msgs) == 0 {
			return nil, false
		}
		last := msgs[len(msgs)-1]
		if string(last["role"]) != `"tool"` {
			return nil, false
		}
		out, ok := appendText(last["content"], text, "text")
		if !ok {
			return nil, false
		}
		last["content"] = out
		top["messages"] = mustJSON(msgs)
	default: // Anthropic: a text block may follow the tool_result blocks
		var msgs []map[string]json.RawMessage
		if json.Unmarshal(top["messages"], &msgs) != nil || len(msgs) == 0 {
			return nil, false
		}
		last := msgs[len(msgs)-1]
		var blocks []json.RawMessage
		if string(last["role"]) != `"user"` || json.Unmarshal(last["content"], &blocks) != nil {
			return nil, false
		}
		blocks = append(blocks, mustJSON(map[string]string{"type": "text", "text": text}))
		last["content"] = mustJSON(blocks)
		top["messages"] = mustJSON(msgs)
	}
	return mustJSON(top), true
}

// appendText appends text to a string, or a text part to a list of parts.
func appendText(raw json.RawMessage, text, partType string) (json.RawMessage, bool) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return mustJSON(s + "\n\n" + text), true
	}
	var parts []json.RawMessage
	if json.Unmarshal(raw, &parts) == nil {
		return mustJSON(append(parts, mustJSON(map[string]string{"type": partType, "text": text}))), true
	}
	return nil, false
}

// injections remembers, per trace, when a request last carried a tool
// result that looked like a prompt injection, for after_injection rules.
type injections struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (s *injections) mark(trace string, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		s.last = map[string]time.Time{}
	}
	if len(s.last) > 10000 { // forget what is past the window
		for k, t := range s.last {
			if at.Sub(t) > policy.InjectionWindow {
				delete(s.last, k)
			}
		}
	}
	s.last[trace] = at
}

func (s *injections) since(trace string, at time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.last[trace]
	return ok && at.Sub(t) <= policy.InjectionWindow
}
