// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package llm

import (
	"encoding/json"
	"strings"

	"github.com/Andrej997/local-ai-monitor/internal/event"
)

// reqInfo is what the proxy needs from an LLM request body.
type reqInfo struct {
	Model  string
	Stream bool
	// ToolResults are the tool_use ids the request answers in its newest
	// turn: the request continues the agent task that issued them.
	ToolResults    []string
	PrevResponseID string // OpenAI Responses API
	ToolsOffered   int
}

// respInfo is what the proxy records from an LLM response.
type respInfo struct {
	ID         string
	Model      string
	StopReason string
	Error      string

	Input, Output, CacheRead, CacheWrite int64
	ToolCalls                            []event.ToolCall
	// Only when content capture is on: the model's text, and the arguments
	// of each tool call (same order as ToolCalls).
	Text     string
	CallArgs []string
}

// parser reads one response, either whole (body) or as SSE events.
type parser interface {
	body(b []byte)
	event(name string, data []byte)
	result() respInfo
	// finished reports that a stream has delivered its final tool calls,
	// so the proxy can remember them before the client sees the end.
	finished() bool
}

// endpoint classifies an API path.
type endpoint int

const (
	epOther       endpoint = iota // passed through; policy applies if the body names a model
	epChat                        // recorded as llm.chat, response parsed
	epCountTokens                 // policy only, not recorded
)

// provider adapts one LLM API.
type provider struct {
	name      string
	classify  func(path string) endpoint
	parseReq  func(path string, body []byte) reqInfo
	newParser func(path string, keepText bool) parser
	blocked   func(msg string) []byte // provider-format error body for HTTP 403
}

var providers = map[string]*provider{
	"anthropic": {
		name: "anthropic",
		classify: func(path string) endpoint {
			switch {
			case strings.HasSuffix(path, "/messages/count_tokens"):
				return epCountTokens
			case strings.HasSuffix(path, "/messages"):
				return epChat
			}
			return epOther
		},
		parseReq:  func(_ string, b []byte) reqInfo { return parseAnthropicRequest(b) },
		newParser: func(_ string, keep bool) parser { return &anthropicParser{blocks: map[int]*toolAcc{}, keep: keep} },
		blocked: func(msg string) []byte {
			b, _ := json.Marshal(map[string]any{
				"type":  "error",
				"error": map[string]string{"type": "permission_error", "message": msg},
			})
			return b
		},
	},
	"openai": {
		name: "openai",
		classify: func(path string) endpoint {
			switch {
			case strings.HasSuffix(path, "/chat/completions"), strings.HasSuffix(path, "/responses"):
				return epChat
			}
			return epOther
		},
		parseReq: parseOpenAIRequest,
		newParser: func(path string, keep bool) parser {
			if strings.HasSuffix(path, "/responses") {
				return &responsesParser{keep: keep}
			}
			return &chatParser{calls: map[[2]int]*toolAcc{}, keep: keep}
		},
		blocked: func(msg string) []byte {
			b, _ := json.Marshal(map[string]any{
				"error": map[string]any{"message": msg, "type": "permission_error", "param": nil, "code": "blocked_by_policy"},
			})
			return b
		},
	},
}

// toolAcc accumulates one tool call whose arguments arrive in pieces.
type toolAcc struct {
	id, name string
	args     strings.Builder
	initial  json.RawMessage // input given whole at block start (Anthropic)
}

func (t *toolAcc) call() event.ToolCall {
	return event.ToolCall{ID: t.id, Name: t.name, ArgsHash: event.HashArgsJSON([]byte(t.argsJSON()))}
}

func (t *toolAcc) argsJSON() string {
	if t.args.Len() == 0 {
		return string(t.initial)
	}
	return t.args.String()
}

// errorMessage extracts the message from an Anthropic or OpenAI error body.
func errorMessage(b []byte) string {
	var e struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(b, &e) != nil || len(e.Error) == 0 {
		return ""
	}
	var obj struct {
		Message string `json:"message"`
		Type    string `json:"type"`
	}
	if json.Unmarshal(e.Error, &obj) == nil {
		if obj.Message != "" {
			return obj.Message
		}
		return obj.Type
	}
	var s string
	_ = json.Unmarshal(e.Error, &s)
	return s
}

// ---- Anthropic Messages API ----

func parseAnthropicRequest(b []byte) reqInfo {
	var r struct {
		Model    string `json:"model"`
		Stream   bool   `json:"stream"`
		Messages []struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
		Tools []json.RawMessage `json:"tools"`
	}
	if json.Unmarshal(b, &r) != nil {
		return reqInfo{}
	}
	info := reqInfo{Model: r.Model, Stream: r.Stream, ToolsOffered: len(r.Tools)}
	if n := len(r.Messages); n > 0 && r.Messages[n-1].Role == "user" {
		var blocks []struct {
			Type      string `json:"type"`
			ToolUseID string `json:"tool_use_id"`
		}
		if json.Unmarshal(r.Messages[n-1].Content, &blocks) == nil {
			for _, bl := range blocks {
				if bl.Type == "tool_result" && bl.ToolUseID != "" {
					info.ToolResults = append(info.ToolResults, bl.ToolUseID)
				}
			}
		}
	}
	return info
}

type anthropicUsage struct {
	InputTokens              *int64 `json:"input_tokens"`
	OutputTokens             *int64 `json:"output_tokens"`
	CacheCreationInputTokens *int64 `json:"cache_creation_input_tokens"`
	CacheReadInputTokens     *int64 `json:"cache_read_input_tokens"`
}

type anthropicParser struct {
	r      respInfo
	blocks map[int]*toolAcc
	order  []int
	done   bool
	keep   bool // collect text (content capture)
	text   strings.Builder
}

func (p *anthropicParser) finished() bool { return p.done }

// usage applies the counts present; later events carry cumulative values.
func (p *anthropicParser) usage(u anthropicUsage) {
	set := func(dst *int64, v *int64) {
		if v != nil {
			*dst = *v
		}
	}
	set(&p.r.Input, u.InputTokens)
	set(&p.r.Output, u.OutputTokens)
	set(&p.r.CacheWrite, u.CacheCreationInputTokens)
	set(&p.r.CacheRead, u.CacheReadInputTokens)
}

func (p *anthropicParser) body(b []byte) {
	var m struct {
		ID         string         `json:"id"`
		Model      string         `json:"model"`
		StopReason string         `json:"stop_reason"`
		Usage      anthropicUsage `json:"usage"`
		Content    []struct {
			Type  string          `json:"type"`
			ID    string          `json:"id"`
			Name  string          `json:"name"`
			Input json.RawMessage `json:"input"`
			Text  string          `json:"text"`
		} `json:"content"`
	}
	if json.Unmarshal(b, &m) != nil {
		return
	}
	p.r.ID, p.r.Model, p.r.StopReason = m.ID, m.Model, m.StopReason
	p.usage(m.Usage)
	for _, c := range m.Content {
		switch c.Type {
		case "tool_use":
			p.r.ToolCalls = append(p.r.ToolCalls, event.ToolCall{ID: c.ID, Name: c.Name, ArgsHash: event.HashArgsJSON(c.Input)})
			if p.keep {
				p.r.CallArgs = append(p.r.CallArgs, string(c.Input))
			}
		case "text":
			if p.keep {
				p.text.WriteString(c.Text)
			}
		}
	}
}

func (p *anthropicParser) event(name string, data []byte) {
	var ev struct {
		Type    string `json:"type"`
		Index   int    `json:"index"`
		Message struct {
			ID    string         `json:"id"`
			Model string         `json:"model"`
			Usage anthropicUsage `json:"usage"`
		} `json:"message"`
		ContentBlock struct {
			Type  string          `json:"type"`
			ID    string          `json:"id"`
			Name  string          `json:"name"`
			Input json.RawMessage `json:"input"`
		} `json:"content_block"`
		Delta struct {
			Type        string `json:"type"`
			PartialJSON string `json:"partial_json"`
			Text        string `json:"text"`
			StopReason  string `json:"stop_reason"`
		} `json:"delta"`
		Usage anthropicUsage `json:"usage"`
		Error struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &ev) != nil {
		return
	}
	if ev.Type == "" {
		ev.Type = name
	}
	switch ev.Type {
	case "message_start":
		p.r.ID, p.r.Model = ev.Message.ID, ev.Message.Model
		p.usage(ev.Message.Usage)
	case "content_block_start":
		if ev.ContentBlock.Type == "tool_use" {
			p.blocks[ev.Index] = &toolAcc{id: ev.ContentBlock.ID, name: ev.ContentBlock.Name, initial: ev.ContentBlock.Input}
			p.order = append(p.order, ev.Index)
		}
	case "content_block_delta":
		if t := p.blocks[ev.Index]; t != nil && ev.Delta.Type == "input_json_delta" {
			t.args.WriteString(ev.Delta.PartialJSON)
		} else if p.keep && ev.Delta.Type == "text_delta" {
			p.text.WriteString(ev.Delta.Text)
		}
	case "message_delta":
		if ev.Delta.StopReason != "" {
			p.r.StopReason = ev.Delta.StopReason
			p.done = true
		}
		p.usage(ev.Usage)
	case "message_stop":
		p.done = true
	case "error":
		p.r.Error = ev.Error.Message
		if p.r.Error == "" {
			p.r.Error = ev.Error.Type
		}
	}
}

func (p *anthropicParser) result() respInfo {
	r := p.r
	for _, i := range p.order {
		r.ToolCalls = append(r.ToolCalls, p.blocks[i].call())
		if p.keep {
			r.CallArgs = append(r.CallArgs, p.blocks[i].argsJSON())
		}
	}
	if p.keep {
		r.Text = p.text.String()
	}
	return r
}

// ---- OpenAI ----

func parseOpenAIRequest(path string, b []byte) reqInfo {
	if strings.HasSuffix(path, "/responses") {
		var r struct {
			Model          string            `json:"model"`
			Stream         bool              `json:"stream"`
			Input          json.RawMessage   `json:"input"`
			PrevResponseID string            `json:"previous_response_id"`
			Tools          []json.RawMessage `json:"tools"`
		}
		if json.Unmarshal(b, &r) != nil {
			return reqInfo{}
		}
		info := reqInfo{Model: r.Model, Stream: r.Stream, PrevResponseID: r.PrevResponseID, ToolsOffered: len(r.Tools)}
		var items []struct {
			Type   string `json:"type"`
			CallID string `json:"call_id"`
		}
		if json.Unmarshal(r.Input, &items) == nil {
			for i := len(items) - 1; i >= 0 && items[i].Type == "function_call_output"; i-- {
				info.ToolResults = append(info.ToolResults, items[i].CallID)
			}
		}
		return info
	}
	var r struct {
		Model    string `json:"model"`
		Stream   bool   `json:"stream"`
		Messages []struct {
			Role       string `json:"role"`
			ToolCallID string `json:"tool_call_id"`
		} `json:"messages"`
		Tools []json.RawMessage `json:"tools"`
	}
	if json.Unmarshal(b, &r) != nil {
		return reqInfo{}
	}
	info := reqInfo{Model: r.Model, Stream: r.Stream, ToolsOffered: len(r.Tools)}
	for i := len(r.Messages) - 1; i >= 0 && r.Messages[i].Role == "tool"; i-- {
		if id := r.Messages[i].ToolCallID; id != "" {
			info.ToolResults = append(info.ToolResults, id)
		}
	}
	return info
}

type openAIUsage struct {
	PromptTokens        int64 `json:"prompt_tokens"`
	CompletionTokens    int64 `json:"completion_tokens"`
	InputTokens         int64 `json:"input_tokens"`
	OutputTokens        int64 `json:"output_tokens"`
	PromptTokensDetails struct {
		CachedTokens int64 `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
	InputTokensDetails struct {
		CachedTokens int64 `json:"cached_tokens"`
	} `json:"input_tokens_details"`
}

// apply stores OpenAI usage. OpenAI counts cached tokens inside the prompt
// total; they are split out to match Anthropic's accounting.
func (u *openAIUsage) apply(r *respInfo) {
	in, cached := u.PromptTokens+u.InputTokens, u.PromptTokensDetails.CachedTokens+u.InputTokensDetails.CachedTokens
	if in == 0 && u.CompletionTokens+u.OutputTokens == 0 {
		return
	}
	r.Input, r.CacheRead, r.Output = in-cached, cached, u.CompletionTokens+u.OutputTokens
}

// chatParser reads Chat Completions responses.
type chatParser struct {
	r     respInfo
	calls map[[2]int]*toolAcc // (choice, tool call index)
	order [][2]int
	done  bool
	keep  bool // collect text (content capture)
	text  strings.Builder
}

func (p *chatParser) finished() bool { return p.done }

type chatToolCall struct {
	Index    int    `json:"index"`
	ID       string `json:"id"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type chatChunk struct {
	ID      string `json:"id"`
	Model   string `json:"model"`
	Choices []struct {
		Index        int    `json:"index"`
		FinishReason string `json:"finish_reason"`
		Message      struct {
			Content   json.RawMessage `json:"content"`
			ToolCalls []chatToolCall  `json:"tool_calls"`
		} `json:"message"`
		Delta struct {
			Content   string         `json:"content"`
			ToolCalls []chatToolCall `json:"tool_calls"`
		} `json:"delta"`
	} `json:"choices"`
	Usage *openAIUsage `json:"usage"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

func (p *chatParser) chunk(c chatChunk, whole bool) {
	if c.ID != "" {
		p.r.ID = c.ID
	}
	if c.Model != "" {
		p.r.Model = c.Model
	}
	if c.Usage != nil {
		c.Usage.apply(&p.r)
	}
	if c.Error != nil {
		p.r.Error = c.Error.Message
	}
	for _, ch := range c.Choices {
		if ch.FinishReason != "" {
			p.r.StopReason = ch.FinishReason
			p.done = true
		}
		tcs := ch.Delta.ToolCalls
		if whole {
			tcs = ch.Message.ToolCalls
		}
		if p.keep && ch.Index == 0 {
			if whole {
				var text string
				if json.Unmarshal(ch.Message.Content, &text) == nil {
					p.text.WriteString(text)
				} else if len(ch.Message.Content) > 0 && string(ch.Message.Content) != "null" {
					p.text.Write(ch.Message.Content)
				}
			} else {
				p.text.WriteString(ch.Delta.Content)
			}
		}
		for i, tc := range tcs {
			idx := tc.Index
			if whole {
				idx = i
			}
			k := [2]int{ch.Index, idx}
			t := p.calls[k]
			if t == nil {
				t = &toolAcc{}
				p.calls[k] = t
				p.order = append(p.order, k)
			}
			if tc.ID != "" {
				t.id = tc.ID
			}
			if tc.Function.Name != "" {
				t.name = tc.Function.Name
			}
			t.args.WriteString(tc.Function.Arguments)
		}
	}
}

func (p *chatParser) body(b []byte) {
	var c chatChunk
	if json.Unmarshal(b, &c) == nil {
		p.chunk(c, true)
	}
}

func (p *chatParser) event(_ string, data []byte) {
	var c chatChunk
	if string(data) == "[DONE]" {
		p.done = true
		return
	}
	if json.Unmarshal(data, &c) != nil {
		return
	}
	p.chunk(c, false)
}

func (p *chatParser) result() respInfo {
	r := p.r
	for _, k := range p.order {
		r.ToolCalls = append(r.ToolCalls, p.calls[k].call())
		if p.keep {
			r.CallArgs = append(r.CallArgs, p.calls[k].argsJSON())
		}
	}
	if p.keep {
		r.Text = p.text.String()
	}
	return r
}

// responsesParser reads Responses API results; when streamed, only the
// final response.completed (or failed/incomplete) event matters.
type responsesParser struct {
	r    respInfo
	done bool
	keep bool // collect text (content capture)
}

func (p *responsesParser) finished() bool { return p.done }

type responseObj struct {
	ID     string `json:"id"`
	Model  string `json:"model"`
	Status string `json:"status"`
	Output []struct {
		Type      string `json:"type"`
		CallID    string `json:"call_id"`
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
		Content   []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	} `json:"output"`
	Usage *openAIUsage `json:"usage"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
	IncompleteDetails *struct {
		Reason string `json:"reason"`
	} `json:"incomplete_details"`
}

func (p *responsesParser) apply(o responseObj) {
	p.r.ID, p.r.Model, p.r.StopReason = o.ID, o.Model, o.Status
	if o.IncompleteDetails != nil && o.IncompleteDetails.Reason != "" {
		p.r.StopReason = o.Status + ": " + o.IncompleteDetails.Reason
	}
	if o.Usage != nil {
		o.Usage.apply(&p.r)
	}
	if o.Error != nil && o.Error.Message != "" {
		p.r.Error = o.Error.Message
	}
	p.r.ToolCalls, p.r.CallArgs = nil, nil
	var text strings.Builder
	for _, it := range o.Output {
		switch it.Type {
		case "function_call":
			p.r.ToolCalls = append(p.r.ToolCalls, event.ToolCall{ID: it.CallID, Name: it.Name, ArgsHash: event.HashArgsJSON([]byte(it.Arguments))})
			if p.keep {
				p.r.CallArgs = append(p.r.CallArgs, it.Arguments)
			}
		case "message":
			for _, c := range it.Content {
				if p.keep && c.Type == "output_text" {
					text.WriteString(c.Text)
				}
			}
		}
	}
	if p.keep {
		p.r.Text = text.String()
	}
}

func (p *responsesParser) body(b []byte) {
	var o responseObj
	if json.Unmarshal(b, &o) == nil {
		p.apply(o)
	}
}

func (p *responsesParser) event(name string, data []byte) {
	var ev struct {
		Type     string      `json:"type"`
		Response responseObj `json:"response"`
		Message  string      `json:"message"`
	}
	if json.Unmarshal(data, &ev) != nil {
		return
	}
	if ev.Type == "" {
		ev.Type = name
	}
	switch ev.Type {
	case "response.created":
		p.r.ID, p.r.Model = ev.Response.ID, ev.Response.Model
	case "response.completed", "response.failed", "response.incomplete":
		p.apply(ev.Response)
		p.done = true
	case "error":
		p.r.Error = ev.Message
	}
}

func (p *responsesParser) result() respInfo { return p.r }

// ---- content capture ----

// newTurn picks what is new in a request: the messages after the model's
// last turn (a whole conversation is resent on every call), plus the
// system prompt or instructions on the first turn.
func newTurn(prov, path string, body []byte) any {
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return nil
	}
	out := map[string]any{}
	switch {
	case prov == "openai" && strings.HasSuffix(path, "/responses"):
		first := m["previous_response_id"] == nil
		switch in := m["input"].(type) {
		case string:
			out["input"] = in
		case []any:
			tail, noAssistant := trailing(in)
			out["input"] = tail
			first = first && noAssistant
		}
		if first && m["instructions"] != nil {
			out["instructions"] = m["instructions"]
		}
	default: // Anthropic messages, OpenAI chat completions
		msgs, _ := m["messages"].([]any)
		tail, noAssistant := trailing(msgs)
		out["messages"] = tail
		if noAssistant && m["system"] != nil {
			out["system"] = m["system"]
		}
	}
	return out
}

// trailing returns the items after the last assistant item, and whether
// there was none (the first turn of a conversation).
func trailing(items []any) ([]any, bool) {
	for i := len(items) - 1; i >= 0; i-- {
		it, _ := items[i].(map[string]any)
		role, _ := it["role"].(string)
		typ, _ := it["type"].(string)
		if role == "assistant" || typ == "function_call" || typ == "reasoning" {
			return items[i+1:], false
		}
	}
	return items, true
}

// output is the captured form of a response.
func output(r respInfo) any {
	out := map[string]any{}
	if r.Text != "" {
		out["text"] = r.Text
	}
	if len(r.ToolCalls) > 0 {
		calls := make([]any, 0, len(r.ToolCalls))
		for i, tc := range r.ToolCalls {
			c := map[string]any{"id": tc.ID, "name": tc.Name}
			if i < len(r.CallArgs) {
				var args any
				if json.Unmarshal([]byte(r.CallArgs[i]), &args) == nil {
					c["arguments"] = args
				} else if r.CallArgs[i] != "" {
					c["arguments"] = r.CallArgs[i]
				}
			}
			calls = append(calls, c)
		}
		out["tool_calls"] = calls
	}
	if r.Error != "" {
		out["error"] = r.Error
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
