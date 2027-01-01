// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package mcp sits between an MCP client and an MCP server, records every
// request and enforces the policy before a call reaches the server.
//
// Session holds the transport-independent logic; stdio.go and http.go move
// bytes for the two MCP transports.
package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/approval"
	"github.com/Andrej997/local-ai-monitor/internal/content"
	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/inject"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
	"github.com/Andrej997/local-ai-monitor/internal/redact"
)

// Config configures a Session (and the stdio Proxy built on it).
type Config struct {
	ServerName string
	SessionID  string
	Policy     func() *policy.Policy
	Sink       event.Sink
	Logf       func(format string, args ...any)
	// Capture stores redacted arguments and results; nil means off.
	Capture *content.Capturer
	// Approver decides calls under an "ask" rule; nil denies them.
	Approver approval.Approver
	// Hook is an extension's final say on each decision; nil: local policy only.
	Hook policy.Hook
	// InjectionScan looks for prompt injection in tool results and resource
	// contents; InjectionWarn also adds a warning for the model to the
	// result of a tools/call.
	InjectionScan bool
	InjectionWarn bool
	// Usage sums the tokens each model used since a time, for
	// tokens_today_over; nil: such rules see no usage.
	Usage func(ctx context.Context, since time.Time) ([]policy.ModelTokens, error)
	// OnClientClosed (stdio only) runs after the client closes its side and
	// the server's stdin has been closed. Used to give the server time to exit.
	OnClientClosed func()
}

// maxPending bounds the requests awaiting a response, in case a server never answers.
const maxPending = 10000

// Session is the policy and recording state of one client↔server session.
// It is safe for concurrent use.
type Session struct {
	cfg Config

	ctx    context.Context // canceled by Close: ends waits for approval
	cancel context.CancelFunc

	mu         sync.Mutex
	pending    map[string]*pending
	awaiting   map[string]context.CancelFunc // requests waiting for approval, by id
	clientName string
	injection  time.Time     // when a result last looked like a prompt injection
	taint      time.Time     // when secrets were last read in this session
	taintSrc   string        // and from where
	history    []policy.Call // calls that ran, oldest first, for sequence, loop and rate rules
}

type pending struct {
	spanID   string
	method   string
	kind     string
	start    time.Time
	tool     string
	resource string
	argsHash string
	decision policy.Decision
	traceID  string // set by an explicit _meta.traceparent; else the session id
	parentID string

	dest     string   // where a tools/call sends data (policy.Egress.Attr)
	taintSrc string   // the credential source a call reads (policy.SensitiveSource)
	steps    []string // sequence steps the call matched (policy.StepsOf)

	args     map[string]any // tools/call arguments, kept only until an approval request is made
	input    string         // captured content (redacted), "" when capture is off
	approval approval.Outcome
	waited   time.Duration
}

// verdict says what to do with a client message after inspection.
type verdict struct {
	block bool   // do not forward to the server
	resp  []byte // answer to send the client instead; nil for notifications
	ask   bool   // hold until the developer approves (policy action "ask")
}

// NewSession returns a Session. Policy and Sink are required.
func NewSession(cfg Config) *Session {
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.SessionID == "" {
		cfg.SessionID = NewID()
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Session{cfg: cfg, ctx: ctx, cancel: cancel, pending: map[string]*pending{}, awaiting: map[string]context.CancelFunc{}}
}

func (s *Session) client() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.clientName
}

// Close ends every wait for approval; the held calls are not forwarded.
func (s *Session) Close() { s.cancel() }

// ---- client → server ----

// HandleClient inspects one client message or batch. It returns what to
// forward to the server and what to answer the client directly; either may
// be nil. A blocked message is never forwarded. A call under an "ask" rule
// blocks until it is decided: use HandleClientAsync where that matters.
func (s *Session) HandleClient(line []byte) (forward, reply []byte) {
	return s.HandleClientCtx(context.Background(), line)
}

// HandleClientCtx is HandleClient; a wait for approval also ends with ctx.
func (s *Session) HandleClientCtx(ctx context.Context, line []byte) (forward, reply []byte) {
	ch := make(chan [2][]byte, 1)
	s.HandleClientAsync(ctx, line, func(f, r []byte) { ch <- [2][]byte{f, r} })
	res := <-ch
	return res[0], res[1]
}

// HandleClientAsync is HandleClient for transports that must keep reading
// while a call waits for approval. out is called exactly once: right away,
// or from another goroutine when the decision is made.
func (s *Session) HandleClientAsync(ctx context.Context, line []byte, out func(forward, reply []byte)) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		out(line, nil)
		return
	}
	if line[0] == '[' {
		s.handleBatch(ctx, line, out)
		return
	}
	var m message
	if err := json.Unmarshal(line, &m); err != nil {
		s.cfg.Logf("client sent a message that is not JSON-RPC (%d bytes); forwarding it unchanged", len(line))
		out(line, nil)
		return
	}
	if m.Method == "" {
		out(line, nil) // response to a server request (sampling, roots…)
		return
	}
	// Notifications are inspected too: a server must not run a tools/call
	// without an id, but if it did, it would bypass the policy.
	pend, v := s.inspect(&m)
	switch {
	case v.block:
		out(nil, v.resp)
	case v.ask:
		go func() {
			if ok, resp := s.await(ctx, &m, pend); !ok {
				out(nil, resp)
				return
			}
			if m.isRequest() {
				s.track(m.ID, pend)
			}
			out(line, nil)
		}()
	default:
		if m.isRequest() {
			s.track(m.ID, pend)
		}
		out(line, nil)
	}
}

func (s *Session) handleBatch(ctx context.Context, line []byte, out func(forward, reply []byte)) {
	var items []json.RawMessage
	if err := json.Unmarshal(line, &items); err != nil {
		s.cfg.Logf("client sent an invalid batch; forwarding it unchanged")
		out(line, nil)
		return
	}
	entries := make([]batchEntry, len(items))
	anyBlocked, anyAsk := false, false
	for i, it := range items {
		_ = json.Unmarshal(it, &entries[i].m)
		if entries[i].m.Method != "" {
			entries[i].pend, entries[i].v = s.inspect(&entries[i].m)
			anyBlocked = anyBlocked || entries[i].v.block
			anyAsk = anyAsk || entries[i].v.ask
		}
	}
	if anyBlocked {
		// One blocked call rejects the whole batch: nothing in it reaches the server.
		out(nil, s.rejectBatch(entries, "batch contained a call blocked by policy"))
		return
	}
	finish := func() {
		for _, e := range entries {
			if e.m.isRequest() {
				s.track(e.m.ID, e.pend)
			}
		}
		out(line, nil)
	}
	if !anyAsk {
		finish()
		return
	}
	go func() {
		// Calls are asked one at a time; the first one not approved rejects
		// the batch, and the calls after it are not asked.
		for i := range entries {
			e := &entries[i]
			if !e.v.ask {
				continue
			}
			ok, resp := s.await(ctx, &e.m, e.pend)
			if ok {
				e.v.ask = false
				continue
			}
			e.v = verdict{block: true, resp: resp}
			for j := i + 1; j < len(entries); j++ {
				entries[j].v.ask = false
			}
			out(nil, s.rejectBatch(entries, "batch contained a call that was not approved"))
			return
		}
		finish()
	}()
}

type batchEntry struct {
	m    message
	pend *pending
	v    verdict
}

// rejectBatch answers every request of a rejected batch; entries already
// blocked keep their own answer.
func (s *Session) rejectBatch(entries []batchEntry, why string) []byte {
	var resps []json.RawMessage
	for _, e := range entries {
		if e.v.block {
			if e.v.resp != nil {
				resps = append(resps, e.v.resp)
			}
			continue
		}
		if !e.m.isRequest() {
			continue
		}
		if e.pend.kind != "" {
			s.emit(e.pend, event.StatusBlocked, why, nil, true)
		}
		resps = append(resps, errorResponse(e.m.ID, codeBlocked, "Rejected by MCP monitor: the "+why))
	}
	if len(resps) == 0 {
		return nil
	}
	return mustMarshal(resps)
}

// await holds a call until the developer decides. It reports whether the
// call may proceed; if not, it records the block and returns the answer for
// the client (nil when the client canceled, as the MCP spec asks).
func (s *Session) await(ctx context.Context, m *message, pend *pending) (bool, []byte) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	key := ""
	if m.hasID() {
		key = idKey(m.ID)
		s.mu.Lock()
		s.awaiting[key] = cancel
		s.mu.Unlock()
		defer func() {
			s.mu.Lock()
			delete(s.awaiting, key)
			s.mu.Unlock()
		}()
	}

	s.mu.Lock()
	client := s.clientName
	s.mu.Unlock()
	req := approval.Request{
		Kind: "tool", Server: s.cfg.ServerName, Tool: pend.tool, Resource: pend.resource,
		Rule: pend.decision.Rule, Detail: pend.decision.Detail, Client: client, SessionID: s.cfg.SessionID, SpanID: pend.spanID, Args: pend.args,
	}
	if pend.resource != "" {
		req.Kind, req.Args = "resource", map[string]any{"uri": pend.resource}
	}
	pend.args = nil

	outcome, timeout := approval.Unavailable, time.Duration(0)
	if s.cfg.Approver != nil {
		timeout = s.cfg.Approver.Timeout()
		outcome = s.cfg.Approver.Ask(ctx, req)
	}
	pend.approval, pend.waited = outcome, time.Since(pend.start)
	if approval.Allowed(outcome) {
		return true, nil
	}
	why := approval.Message(outcome, pend.decision.Rule, timeout)
	s.emit(pend, event.StatusBlocked, why, nil, true)
	if outcome == approval.Canceled || !m.hasID() {
		return false, nil
	}
	text := "Blocked by MCP monitor: " + why + ". The call was not executed."
	if m.Method == "tools/call" {
		return false, toolErrorResponse(m.ID, text)
	}
	return false, errorResponse(m.ID, codeBlocked, text)
}

// cancelAwaiting ends the wait of a request the client canceled.
func (s *Session) cancelAwaiting(params json.RawMessage) {
	var p struct {
		RequestID json.RawMessage `json:"requestId"`
	}
	if json.Unmarshal(params, &p) != nil || len(p.RequestID) == 0 {
		return
	}
	s.mu.Lock()
	cancel := s.awaiting[idKey(p.RequestID)]
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// inspect classifies a request and applies the policy to calls.
func (s *Session) inspect(m *message) (*pending, verdict) {
	pend := &pending{spanID: NewID(), method: m.Method, start: time.Now()}
	pol := s.cfg.Policy()

	switch m.Method {
	case "initialize":
		pend.kind = "mcp.initialize"
		var params struct {
			ClientInfo struct {
				Name string `json:"name"`
			} `json:"clientInfo"`
		}
		if json.Unmarshal(m.Params, &params) == nil && params.ClientInfo.Name != "" {
			s.mu.Lock()
			s.clientName = params.ClientInfo.Name
			s.mu.Unlock()
		}

	case "tools/list":
		pend.kind = "mcp.list"

	case "tools/call":
		pend.kind = "mcp.tool_call"
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
			Meta      struct {
				TraceParent string `json:"traceparent"`
			} `json:"_meta"`
		}
		if err := json.Unmarshal(m.Params, &params); err != nil || params.Name == "" {
			return pend, s.reject(m, pend, malformed("tools/call"))
		}
		pend.traceID, pend.parentID, _ = event.ParseTraceParent(params.Meta.TraceParent)
		pend.tool = params.Name
		pend.argsHash = event.HashArgs(params.Arguments)
		req := policy.Request{
			Kind: policy.KindTool, Server: s.cfg.ServerName, Tool: params.Name, Args: params.Arguments,
			Client: s.client(), Session: s.cfg.SessionID, ArgsHash: pend.argsHash, Time: pend.start,
		}
		if pol.UsesTokens() && s.cfg.Usage != nil {
			usage, err := s.cfg.Usage(s.ctx, policy.DayStart(pend.start))
			if err != nil {
				s.cfg.Logf("look up today's tokens: %v", err)
			}
			req.TokensToday = usage
		}
		pend.dest = policy.EgressOf(s.cfg.ServerName, params.Name, params.Arguments).Attr()
		pend.taintSrc = policy.SensitiveSource(s.cfg.ServerName, params.Name, params.Arguments)
		s.mu.Lock()
		if pol.UsesInjection() {
			req.InjectionSeen = !s.injection.IsZero() && time.Since(s.injection) <= policy.InjectionWindow
		}
		if pol.UsesTaint() && !s.taint.IsZero() && time.Since(s.taint) <= policy.TaintWindow {
			req.TaintSeen, req.TaintSource = true, s.taintSrc
		}
		if pol.UsesHistory() {
			req.History = append([]policy.Call(nil), s.history...)
		}
		s.mu.Unlock()
		if pol.UsesSteps() {
			pend.steps = pol.StepsOf(req)
		}
		pend.decision = policy.Decide(pol, s.cfg.Hook, req)
		// Redaction rewrites the map, so it runs after the policy has seen it.
		pend.input = s.cfg.Capture.Value(params.Arguments)
		if pend.decision.Blocked() {
			return pend, s.reject(m, pend, pend.decision)
		}
		if pend.decision.NeedsApproval() {
			pend.args = params.Arguments
			return pend, verdict{ask: true}
		}

	case "resources/read":
		pend.kind = "mcp.resource"
		var params struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal(m.Params, &params); err != nil || params.URI == "" {
			return pend, s.reject(m, pend, malformed("resources/read"))
		}
		pend.resource = params.URI
		pend.taintSrc = policy.SensitiveSource(s.cfg.ServerName, "", map[string]any{"uri": params.URI})
		pend.input = s.cfg.Capture.Text(params.URI)
		pend.decision = policy.Decide(pol, s.cfg.Hook, policy.Request{
			Kind: policy.KindResource, Server: s.cfg.ServerName, Resource: params.URI,
			Client: s.client(), Session: s.cfg.SessionID,
		})
		if pend.decision.Blocked() {
			return pend, s.reject(m, pend, pend.decision)
		}
		if pend.decision.NeedsApproval() {
			return pend, verdict{ask: true}
		}

	case "ping":
		// not recorded

	case "notifications/cancelled":
		s.cancelAwaiting(m.Params) // and forward it: the server may know the id too

	default:
		if m.isRequest() {
			pend.kind = "mcp.request"
		}
	}
	return pend, verdict{}
}

func malformed(method string) policy.Decision {
	return policy.Decision{
		Action: policy.ActionDeny, Rule: "malformed-request", Enforced: true,
		Reason: "malformed " + method + " parameters",
	}
}

// reject records a blocked request and builds the answer to the client.
func (s *Session) reject(m *message, pend *pending, d policy.Decision) verdict {
	pend.decision = d
	s.emit(pend, event.StatusBlocked, d.Reason, nil, true)
	if !m.hasID() {
		return verdict{block: true}
	}
	text := fmt.Sprintf("Blocked by MCP monitor policy: %s. The call was not executed.", d.Reason)
	if m.Method == "tools/call" && d.Rule != "malformed-request" {
		return verdict{block: true, resp: toolErrorResponse(m.ID, text)}
	}
	return verdict{block: true, resp: errorResponse(m.ID, codeBlocked, text)}
}

func (s *Session) track(id json.RawMessage, pend *pending) {
	if pend.kind == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.pending) >= maxPending {
		s.cfg.Logf("%d requests without a response; forgetting them", len(s.pending))
		s.pending = map[string]*pending{}
	}
	s.pending[idKey(id)] = pend
}

func (s *Session) take(id json.RawMessage) *pending {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := idKey(id)
	pend := s.pending[k]
	delete(s.pending, k)
	return pend
}

// ---- server → client ----

// HandleServer completes the spans for responses in one server message or
// batch and may rewrite it (tools/list filtering). Anything else is returned
// unchanged.
func (s *Session) HandleServer(line []byte) []byte {
	line = bytes.TrimSpace(line)
	if len(line) == 0 || line[0] != '[' {
		return s.processServerMsg(line)
	}
	var items []json.RawMessage
	if err := json.Unmarshal(line, &items); err != nil {
		return line
	}
	changed := false
	for i, it := range items {
		out := s.processServerMsg(it)
		if !bytes.Equal(out, it) {
			items[i], changed = out, true
		}
	}
	if !changed {
		return line
	}
	return mustMarshal(items)
}

func (s *Session) processServerMsg(raw []byte) []byte {
	var m message
	if json.Unmarshal(raw, &m) != nil || !m.isResponse() {
		return raw
	}
	pend := s.take(m.ID)
	if pend == nil {
		return raw
	}

	status, errMsg := event.StatusOK, ""
	if m.Error != nil {
		status, errMsg = event.StatusError, m.Error.Message
	}
	attrs := map[string]string{}
	out := raw
	var output string
	if s.cfg.Capture.Enabled() && (pend.method == "tools/call" || pend.method == "resources/read") {
		if m.Error != nil {
			output = s.cfg.Capture.Value(m.Error)
		} else {
			output = s.cfg.Capture.JSON(m.Result)
		}
	}

	if s.cfg.InjectionScan && m.Result != nil && (pend.method == "tools/call" || pend.method == "resources/read") {
		if res := inject.JSON(m.Result); res.Found() {
			for k, v := range inject.Attrs(res, s.cfg.Capture.Enabled()) {
				attrs[k] = v
			}
			s.mu.Lock()
			s.injection = time.Now()
			s.mu.Unlock()
			if s.cfg.InjectionWarn && pend.method == "tools/call" {
				if warned, ok := appendWarning(raw, inject.Warning(res)); ok {
					out = warned
				}
			}
		}
	}

	if m.Error == nil && (pend.method == "tools/call" || pend.method == "resources/read") {
		src := pend.taintSrc
		if src == "" && m.Result != nil {
			var v any
			if json.Unmarshal(m.Result, &v) == nil {
				if kinds := redact.SecretsIn(v); len(kinds) > 0 {
					src = policy.SecretInResult(kinds)
				}
			}
		}
		if src != "" {
			attrs["taint"], attrs["taint_source"] = policy.TaintSecrets, src
			s.mu.Lock()
			s.taint, s.taintSrc = time.Now(), src
			s.mu.Unlock()
		}
	}

	switch pend.method {
	case "tools/call":
		var r struct {
			IsError bool `json:"isError"`
		}
		if m.Result != nil && json.Unmarshal(m.Result, &r) == nil && r.IsError {
			status, errMsg = event.StatusError, "tool returned isError"
		}
		if len(pend.steps) > 0 {
			attrs["steps"] = policy.StepsAttr(pend.steps)
		}
		s.remember(policy.Call{Server: s.cfg.ServerName, Tool: pend.tool, ArgsHash: pend.argsHash,
			Failed: status == event.StatusError, Time: pend.start, Steps: pend.steps})
	case "tools/list":
		if m.Result != nil {
			if names := toolNames(m.Result); names != nil {
				attrs["tools"] = string(mustMarshal(names)) // everything the server offers, hidden ones included
			}
			if filtered, hidden := s.filterTools(raw, m.Result); hidden > 0 {
				out = filtered
				attrs["hidden_tools"] = strconv.Itoa(hidden)
			}
		}
	case "initialize":
		var r struct {
			ProtocolVersion string `json:"protocolVersion"`
			ServerInfo      struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"serverInfo"`
		}
		if m.Result != nil && json.Unmarshal(m.Result, &r) == nil {
			attrs["protocol_version"] = r.ProtocolVersion
			attrs["server_info"] = r.ServerInfo.Name + "@" + r.ServerInfo.Version
		}
	}

	policyHit := pend.decision.Action == policy.ActionDeny || pend.decision.Action == policy.ActionAsk
	s.emitWith(pend, status, errMsg, attrs, output, policyHit)
	return out
}

// remember adds a call that ran to the session's history, in start order,
// keeping at most policy.HistoryLimit calls of the last policy.HistoryWindow.
func (s *Session) remember(c policy.Call) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := len(s.history)
	for i > 0 && s.history[i-1].Time.After(c.Time) {
		i--
	}
	s.history = append(s.history, policy.Call{})
	copy(s.history[i+1:], s.history[i:])
	s.history[i] = c
	cut := 0
	for cut < len(s.history) && (len(s.history)-cut > policy.HistoryLimit || c.Time.Sub(s.history[cut].Time) > policy.HistoryWindow) {
		cut++
	}
	s.history = s.history[cut:]
}

// appendWarning adds a text item to the content of a tools/call result, so
// the model reads the warning next to the result. Results without a
// content list are left alone.
func appendWarning(raw []byte, text string) ([]byte, bool) {
	var top, res map[string]json.RawMessage
	var items []json.RawMessage
	if json.Unmarshal(raw, &top) != nil || json.Unmarshal(top["result"], &res) != nil ||
		json.Unmarshal(res["content"], &items) != nil || items == nil {
		return nil, false
	}
	items = append(items, mustMarshal(map[string]string{"type": "text", "text": text}))
	res["content"] = mustMarshal(items)
	top["result"] = mustMarshal(res)
	return mustMarshal(top), true
}

// filterTools removes tools the policy hides. It returns the rewritten
// message and how many tools were removed (0 means: use the original).
func (s *Session) filterTools(raw, result json.RawMessage) ([]byte, int) {
	var top, res map[string]json.RawMessage
	var tools []json.RawMessage
	if json.Unmarshal(raw, &top) != nil || json.Unmarshal(result, &res) != nil ||
		json.Unmarshal(res["tools"], &tools) != nil {
		return nil, 0
	}
	pol := s.cfg.Policy()
	kept := make([]json.RawMessage, 0, len(tools))
	for _, t := range tools {
		var tt struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(t, &tt) == nil && pol.HideTool(s.cfg.ServerName, tt.Name) {
			continue
		}
		kept = append(kept, t)
	}
	hidden := len(tools) - len(kept)
	if hidden == 0 {
		return nil, 0
	}
	res["tools"] = mustMarshal(kept)
	top["result"] = mustMarshal(res)
	return mustMarshal(top), hidden
}

func toolNames(result json.RawMessage) []string {
	var r struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if json.Unmarshal(result, &r) != nil || r.Tools == nil {
		return nil
	}
	names := make([]string, 0, len(r.Tools))
	for _, t := range r.Tools {
		names = append(names, t.Name)
	}
	return names
}

// ---- events ----

func (s *Session) emit(pend *pending, status, errMsg string, attrs map[string]string, critical bool) {
	s.emitWith(pend, status, errMsg, attrs, "", critical)
}

func (s *Session) emitWith(pend *pending, status, errMsg string, attrs map[string]string, output string, critical bool) {
	s.mu.Lock()
	client := s.clientName
	s.mu.Unlock()
	if pend.dest != "" {
		if attrs == nil {
			attrs = map[string]string{}
		}
		attrs["dest"] = pend.dest
	}
	if pend.approval != "" {
		if attrs == nil {
			attrs = map[string]string{}
		}
		attrs["approval"] = string(pend.approval)
		attrs["approval_wait_ms"] = strconv.FormatInt(pend.waited.Milliseconds(), 10)
	}
	if len(attrs) == 0 {
		attrs = nil
	}
	var c *event.Content
	if pend.input != "" || output != "" {
		c = &event.Content{Input: pend.input, Output: output}
	}
	trace, parent, link := s.cfg.SessionID, "", event.LinkSession
	if pend.traceID != "" {
		trace, parent, link = pend.traceID, pend.parentID, event.LinkExplicit
	}
	s.cfg.Sink.Emit(&event.Span{
		TenantID:       event.DefaultTenant,
		TraceID:        trace,
		ParentID:       parent,
		SpanID:         pend.spanID,
		LinkKind:       link,
		Kind:           pend.kind,
		Method:         pend.method,
		Start:          pend.start,
		Duration:       time.Since(pend.start),
		Status:         status,
		Server:         s.cfg.ServerName,
		Tool:           pend.tool,
		Resource:       pend.resource,
		ClientName:     client,
		SessionID:      s.cfg.SessionID,
		ArgsHash:       pend.argsHash,
		PolicyRule:     pend.decision.Rule,
		PolicyAction:   string(pend.decision.Action),
		PolicyEnforced: pend.decision.Enforced,
		Error:          errMsg,
		Attrs:          attrs,
		Content:        c,
	}, critical)
}
