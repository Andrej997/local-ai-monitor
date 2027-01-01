// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package hook enforces the policy from inside Claude Code: `monitor hook`
// runs as a PreToolUse / PostToolUse / PostToolUseFailure command hook, so
// it sees every tool call (built-in tools, claude.ai connectors, plugin and
// local MCP servers), whatever the config file that defined the server.
//
// Contract with Claude Code (code.claude.com/docs/en/hooks):
//   - PreToolUse prints a permissionDecision only to deny or ask. It never
//     prints "allow", because that would skip Claude Code's own permission
//     prompts; silence keeps the normal flow.
//   - Any failure of the hook other than a printed deny lets the call
//     proceed, so errors that must block (an invalid policy) are answered
//     with an explicit deny.
//   - Each event runs in a new process: PreToolUse stores the span, the
//     later event completes it, matched by tool_use_id.
package hook

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Andrej997/local-ai-monitor/internal/approval"
	"github.com/Andrej997/local-ai-monitor/internal/config"
	"github.com/Andrej997/local-ai-monitor/internal/content"
	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/inject"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
	"github.com/Andrej997/local-ai-monitor/internal/redact"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

// Client is the client name recorded for calls seen through the hook.
const Client = "claude-code"

// BuiltinServer is the server name of Claude Code's own tools (Bash, Read,
// Write, Edit, WebFetch, ...) in policy rules and the UI.
const BuiltinServer = "claude-code"

// Input is what Claude Code sends on stdin. Unknown fields are ignored.
type Input struct {
	SessionID      string          `json:"session_id"`
	Cwd            string          `json:"cwd"`
	HookEventName  string          `json:"hook_event_name"`
	PermissionMode string          `json:"permission_mode"`
	AgentType      string          `json:"agent_type"`
	ToolName       string          `json:"tool_name"`
	ToolInput      json.RawMessage `json:"tool_input"`
	ToolUseID      string          `json:"tool_use_id"`
	ToolResponse   json.RawMessage `json:"tool_response"`
	Error          string          `json:"error"`
	IsInterrupt    bool            `json:"is_interrupt"`
	DurationMS     *int64          `json:"duration_ms"`
}

// Output is printed on stdout for PreToolUse; nil prints nothing.
type Output struct {
	HookSpecificOutput struct {
		HookEventName            string `json:"hookEventName"`
		PermissionDecision       string `json:"permissionDecision"`
		PermissionDecisionReason string `json:"permissionDecisionReason"`
	} `json:"hookSpecificOutput"`
}

// PostOutput is printed on stdout for PostToolUse; nil prints nothing.
// additionalContext is shown to the model next to the tool result.
type PostOutput struct {
	HookSpecificOutput struct {
		HookEventName     string `json:"hookEventName"`
		AdditionalContext string `json:"additionalContext"`
	} `json:"hookSpecificOutput"`
}

func decision(d, reason string) *Output {
	o := &Output{}
	o.HookSpecificOutput.HookEventName = "PreToolUse"
	o.HookSpecificOutput.PermissionDecision = d
	o.HookSpecificOutput.PermissionDecisionReason = reason
	return o
}

// SplitToolName maps a Claude Code tool name to a server and tool:
// mcp__<server>__<tool> for MCP tools (connectors: claude_ai_<Name>,
// plugins: plugin_<plugin>_<server>), the built-in server otherwise.
func SplitToolName(name string) (server, tool string, isMCP bool) {
	if rest, ok := strings.CutPrefix(name, "mcp__"); ok {
		if s, t, ok := strings.Cut(rest, "__"); ok && s != "" && t != "" {
			return s, t, true
		}
	}
	return BuiltinServer, name, false
}

// Handler answers hook events.
type Handler struct {
	Policy   func() (*policy.Policy, error)
	Hook     policy.Hook       // extension decision; nil: local policy only
	Store    *sqlite.Store     // nil: decide without recording
	Capture  *content.Capturer // nil: no content
	AskIn    string            // config.AskInClaude (default) or config.AskInWeb
	Approver approval.Approver // used when AskIn is web
	// InjectionScan looks for prompt injection in tool results;
	// InjectionWarn also tells the model (PostToolUse additionalContext).
	InjectionScan bool
	InjectionWarn bool
	Now           func() time.Time
	Logf          func(string, ...any)
}

func (h *Handler) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

func (h *Handler) logf(f string, a ...any) {
	if h.Logf != nil {
		h.Logf(f, a...)
	}
}

// Approval attribute values specific to the hook.
const (
	// AskedInClaude: the call was handed to Claude Code's own prompt. It
	// becomes "approved" when the tool runs; a rejected call keeps it.
	AskedInClaude = "asked_in_claude"
)

// Pre handles PreToolUse.
func (h *Handler) Pre(ctx context.Context, in Input) *Output {
	server, tool, isMCP := SplitToolName(in.ToolName)
	var args map[string]any
	_ = json.Unmarshal(in.ToolInput, &args)

	sp := h.span(in, server, tool, isMCP, args)
	pol, err := h.Policy()
	if err != nil {
		// Fail closed, like the proxies: an invalid policy blocks.
		reason := "the policy file is invalid, so every call is blocked until it is fixed: " + err.Error()
		sp.Status, sp.Error, sp.PolicyAction, sp.PolicyEnforced = event.StatusBlocked, reason, string(policy.ActionDeny), true
		h.insert(ctx, sp)
		return decision("deny", "Blocked by monitor: "+reason)
	}
	req := policy.Request{Kind: policy.KindTool, Server: server, Tool: tool, Args: args,
		Client: Client, Session: in.SessionID, ArgsHash: sp.ArgsHash, Time: sp.Start}
	if pol.UsesInjection() && h.Store != nil {
		seen, err := h.Store.InjectionSince(ctx, in.SessionID, h.now().Add(-policy.InjectionWindow))
		if err != nil {
			h.logf("look up earlier results: %v", err)
		}
		req.InjectionSeen = seen
	}
	if pol.UsesTaint() && h.Store != nil {
		seen, source, err := h.Store.TaintSince(ctx, in.SessionID, h.now().Add(-policy.TaintWindow))
		if err != nil {
			h.logf("look up secrets read earlier: %v", err)
		}
		req.TaintSeen, req.TaintSource = seen, source
	}
	if pol.UsesHistory() && h.Store != nil {
		hist, err := h.Store.SessionHistory(ctx, in.SessionID, sp.Start.Add(-policy.HistoryWindow), policy.HistoryLimit)
		if err != nil {
			h.logf("look up earlier calls: %v", err)
		}
		req.History = hist
	}
	if pol.UsesTokens() && h.Store != nil {
		usage, err := h.Store.TokensSince(ctx, policy.DayStart(sp.Start))
		if err != nil {
			h.logf("look up today's tokens: %v", err)
		}
		req.TokensToday = usage
	}
	if pol.UsesSteps() {
		if steps := pol.StepsOf(req); len(steps) > 0 {
			sp.Attrs["steps"] = policy.StepsAttr(steps)
		}
	}
	d := policy.Decide(pol, h.Hook, req)
	sp.PolicyRule, sp.PolicyAction, sp.PolicyEnforced = d.Rule, string(d.Action), d.Enforced

	switch {
	case d.Blocked():
		sp.Status, sp.Error = event.StatusBlocked, d.Reason
		h.insert(ctx, sp)
		return decision("deny", fmt.Sprintf("Blocked by monitor policy: %s. The call was not executed.", d.Reason))

	case d.NeedsApproval() && h.granted(ctx, approval.Request{Kind: "tool", Server: server, Tool: tool, Rule: d.Rule, Detail: d.Detail,
		Client: Client, SessionID: in.SessionID, SpanID: sp.SpanID, Args: args}, sp):
		h.insert(ctx, sp)
		return nil // remembered approval; Claude Code's own permission flow still applies

	case d.NeedsApproval() && h.AskIn == config.AskInWeb:
		start := h.now()
		out := approval.Unavailable
		if h.Approver != nil {
			out = h.Approver.Ask(ctx, approval.Request{Kind: "tool", Server: server, Tool: tool, Rule: d.Rule, Detail: d.Detail,
				Client: Client, SessionID: in.SessionID, SpanID: sp.SpanID, Args: args})
		}
		sp.Attrs["approval"] = string(out)
		sp.Attrs["approval_wait_ms"] = fmt.Sprint(h.now().Sub(start).Milliseconds())
		if !approval.Allowed(out) {
			timeout := time.Duration(0)
			if h.Approver != nil {
				timeout = h.Approver.Timeout()
			}
			msg := approval.Message(out, d.Rule, timeout)
			sp.Status, sp.Error = event.StatusBlocked, msg
			h.insert(ctx, sp)
			return decision("deny", "Blocked by monitor: "+msg+". The call was not executed.")
		}
		h.insert(ctx, sp)
		return nil // approved; Claude Code's own permission flow still applies

	case d.NeedsApproval():
		sp.Attrs["approval"] = AskedInClaude
		h.insert(ctx, sp)
		what := "this call"
		if d.Rule != "" {
			what = fmt.Sprintf("rule %q", d.Rule)
		}
		msg := fmt.Sprintf("monitor policy: %s asks you to confirm %s", what, describe(server, tool, isMCP))
		if d.Detail != "" {
			msg += " (" + d.Detail + ")"
		}
		return decision("ask", msg)
	}
	h.insert(ctx, sp)
	return nil
}

// granted checks for a remembered approval and notes it on the span.
func (h *Handler) granted(ctx context.Context, r approval.Request, sp *event.Span) bool {
	g, ok := h.Approver.(approval.Granter)
	if !ok || g == nil {
		return false
	}
	id := g.Grant(ctx, r)
	if id == "" {
		return false
	}
	sp.Attrs["approval"] = string(approval.Granted)
	sp.Attrs["grant"] = id
	return true
}

func describe(server, tool string, isMCP bool) string {
	if isMCP {
		return server + " › " + tool
	}
	return tool
}

// ownWords are built-in tools whose result only echoes what the agent
// itself wrote (the new file, the edit, the todo list): nothing in it came
// from outside, so it is not scanned for prompt injection.
var ownWords = map[string]bool{"Write": true, "Edit": true, "MultiEdit": true, "NotebookEdit": true, "TodoWrite": true}

// ownFields are parts of a result that only echo the agent's own writing:
// Claude Code adds to a Bash result the diff of the files the command
// changed.
var ownFields = []string{"bashEditDiff"}

func withoutOwnWords(resp json.RawMessage) json.RawMessage {
	var obj map[string]json.RawMessage
	if json.Unmarshal(resp, &obj) != nil {
		return resp
	}
	cut := false
	for _, f := range ownFields {
		if _, ok := obj[f]; ok {
			delete(obj, f)
			cut = true
		}
	}
	if !cut {
		return resp
	}
	b, err := json.Marshal(obj)
	if err != nil {
		return resp
	}
	return b
}

// Post handles PostToolUse (failed=false) and PostToolUseFailure. It
// returns the warning for the model when the result looks like a prompt
// injection and InjectionWarn is on.
func (h *Handler) Post(ctx context.Context, in Input, failed bool) *PostOutput {
	var attrs map[string]string
	var out *PostOutput
	if h.InjectionScan && !failed && len(in.ToolResponse) > 0 && !ownWords[in.ToolName] {
		if res := inject.JSON(withoutOwnWords(in.ToolResponse)); res.Found() {
			attrs = inject.Attrs(res, h.Capture.Enabled())
			if h.InjectionWarn {
				out = &PostOutput{}
				out.HookSpecificOutput.HookEventName = "PostToolUse"
				out.HookSpecificOutput.AdditionalContext = inject.Warning(res)
			}
		}
	}
	if h.Store == nil || in.ToolUseID == "" {
		return out
	}
	if attrs == nil {
		attrs = map[string]string{}
	}
	// The call ran: from now on its destination may be resolved (destip).
	attrs["ran"] = "true"
	if !failed {
		if src := taintSource(in); src != "" {
			attrs["taint"], attrs["taint_source"] = policy.TaintSecrets, src
		}
	}
	dur := time.Duration(-1)
	if in.DurationMS != nil && *in.DurationMS >= 0 {
		dur = time.Duration(*in.DurationMS) * time.Millisecond
	}
	status, errMsg, output := event.StatusOK, "", ""
	if failed {
		status = event.StatusError
		errMsg = short(redact.String(in.Error), 500)
		if in.IsInterrupt {
			errMsg = "interrupted"
		}
		output = h.Capture.Text(in.Error)
	} else if len(in.ToolResponse) > 0 {
		output = h.Capture.JSON(in.ToolResponse)
	}
	ok, err := h.Store.CompleteToolCall(ctx, SpanID(in.ToolUseID), h.now(), dur, status, errMsg, output, attrs)
	if err != nil {
		h.logf("record result: %v", err)
	} else if !ok {
		h.logf("no recorded start for %s (hook installed mid-session?)", in.ToolUseID)
	}
	return out
}

// taintSource tells whether a call that ran brought secrets into the
// session: it read a credential file or printed secrets, or its result
// holds a credential. Results that echo the agent's own writing do not
// count.
func taintSource(in Input) string {
	server, tool, _ := SplitToolName(in.ToolName)
	var args map[string]any
	_ = json.Unmarshal(in.ToolInput, &args)
	if src := policy.SensitiveSource(server, tool, args); src != "" {
		return src
	}
	if ownWords[in.ToolName] || len(in.ToolResponse) == 0 {
		return ""
	}
	var res any
	if json.Unmarshal(withoutOwnWords(in.ToolResponse), &res) != nil {
		return ""
	}
	if kinds := redact.SecretsIn(res); len(kinds) > 0 {
		return policy.SecretInResult(kinds)
	}
	return ""
}

func (h *Handler) span(in Input, server, tool string, isMCP bool, args map[string]any) *event.Span {
	kind := "tool.call"
	if isMCP {
		kind = "mcp.tool_call"
	}
	sp := &event.Span{
		TenantID: event.DefaultTenant, TraceID: TraceID(in.SessionID), SpanID: SpanID(in.ToolUseID),
		LinkKind: event.LinkSession, Kind: kind, Method: "tools/call", Start: h.now(), Status: event.StatusOK,
		Server: server, Tool: tool, ClientName: Client, SessionID: in.SessionID, ArgsHash: event.HashArgs(args),
		Attrs: map[string]string{"source": "hook"},
	}
	if in.ToolUseID != "" {
		sp.Attrs["tool_use_id"] = in.ToolUseID
	}
	for k, v := range map[string]string{"cwd": in.Cwd, "permission_mode": in.PermissionMode, "agent_type": in.AgentType} {
		if v != "" {
			sp.Attrs[k] = v
		}
	}
	if d := policy.EgressOf(server, tool, args).Attr(); d != "" {
		sp.Attrs["dest"] = d
	}
	if h.Capture.Enabled() && args != nil {
		// Decoded again: redaction rewrites the values in place, and the
		// policy must see args as the agent sent them.
		sp.Content = &event.Content{Input: h.Capture.JSON(in.ToolInput)}
	}
	return sp
}

func (h *Handler) insert(ctx context.Context, sp *event.Span) {
	if h.Store == nil {
		return
	}
	if err := h.Store.Insert(ctx, []*event.Span{sp}); err != nil {
		h.logf("record call: %v", err)
	}
}

// TraceID turns a Claude Code session id (a UUID) into a trace id, so the
// calls of one session form one request path until they are linked to the
// LLM calls that asked for them.
func TraceID(session string) string {
	if session == "" {
		return randomHex(16)
	}
	t := strings.ToLower(strings.ReplaceAll(session, "-", ""))
	if len(t) == 32 && isHex(t) {
		return t
	}
	sum := sha256.Sum256([]byte(session))
	return hex.EncodeToString(sum[:16])
}

// SpanID is derived from the tool_use id, so the later hook event finds
// the span without shared state.
func SpanID(toolUseID string) string {
	if toolUseID == "" {
		return randomHex(8)
	}
	sum := sha256.Sum256([]byte("tool_use:" + toolUseID))
	return hex.EncodeToString(sum[:8])
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func isHex(s string) bool {
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

func short(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}
