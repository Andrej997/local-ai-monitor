// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package api is the JSON API behind the web UI.
//
// Every endpoint but two is GET and changes nothing. The policy simulation
// is a POST only because it carries a draft policy; it changes nothing
// either. The other exception is the
// decision on a call that awaits approval (policy action "ask"): it is a
// POST that needs the per-process token from /api/v1/status, a JSON body
// and a loopback Origin. A page on another site can neither read the token
// (no CORS) nor send the custom header without a preflight that fails, and
// the server's middleware already restricts Host and Origin to localhost.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/approval"
	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
	"github.com/Andrej997/local-ai-monitor/internal/simulate"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
	"github.com/Andrej997/local-ai-monitor/internal/suggest"
	"github.com/Andrej997/local-ai-monitor/pkg/ext"
)

// Info is static information about this install.
type Info struct {
	Version     string `json:"version"`
	PolicyPath  string `json:"policy_path"`
	DBPath      string `json:"db_path"`
	ServersPath string `json:"servers_path"`
	ProxyAddr   string `json:"proxy_addr"`
	ConfigPath  string `json:"config_path"`

	CaptureContent  bool `json:"capture_content"` // tools or prompts
	CaptureTools    bool `json:"capture_tools"`
	CapturePrompts  bool `json:"capture_prompts"`
	MaxContentBytes int  `json:"max_content_bytes"`
	// RedactCategories: special categories (religion, health, ...) are
	// redacted too, with the language packs in RedactLanguages.
	RedactCategories bool     `json:"redact_categories"`
	RedactLanguages  []string `json:"redact_languages"`
	Retention        string   `json:"retention"`
	OTLPEndpoint     string   `json:"otlp_endpoint,omitempty"`
	AskTimeoutS      int      `json:"ask_timeout_s"`
	HookAsk          string   `json:"hook_ask"` // claude | web: where Claude Code calls under an ask rule are answered
	InjectionScan    bool     `json:"injection_scan"`
	InjectionWarn    bool     `json:"injection_warn"`
	SelfProtection   bool     `json:"self_protection"`
	MaskSecrets      bool     `json:"mask_secrets"`
	ResolveDestIP    bool     `json:"resolve_dest_ip"`
}

// Server serves the API.
type Server struct {
	Store  *sqlite.Store // nil when the event store could not be opened
	Policy func() *policy.Policy
	// PolicyError says why the last change to the policy file is not in
	// effect, or "" (policy.Watcher.LoadError); may be nil.
	PolicyError func() string
	Info        Info
	Remotes     func() []string // remote servers configured in servers.yaml
	Token       string          // required to decide approvals; handed to the UI by /status
	// Telegram returns the paired bot's username, or "" (see internal/telegram).
	Telegram func() string
	// AskIn reads where Claude Code calls under an ask rule are answered
	// (config.AskInClaude or AskInWeb) and how long they wait, from
	// config.yaml now: the hook reads it on every call, so it can change
	// while serve runs. SetAskIn changes it and returns a note for the UI.
	AskIn    func() (mode string, timeoutS int)
	SetAskIn func(mode string) (note string, err error)
	Logf     func(string, ...any)
	Now      func() time.Time

	// Extensions (pkg/ext); nil fields use the defaults.
	Auth  ext.AuthProvider
	Authz ext.Authorizer
	Audit func(ext.AuditEvent) // records approval decisions; may be nil
	Build Build
}

// Build names the binary, for the UI.
type Build struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	About   string `json:"about,omitempty"`
}

type principalKey struct{}

// PrincipalFrom returns the authenticated caller of an API request.
func PrincipalFrom(ctx context.Context) ext.Principal {
	p, _ := ctx.Value(principalKey{}).(ext.Principal)
	return p
}

// guard authenticates the request and, when action is not "", authorizes it.
func (s *Server) guard(action ext.Action, h http.HandlerFunc) http.HandlerFunc {
	auth, authz := s.Auth, s.Authz
	if auth == nil {
		auth = ext.LocalAuth{}
	}
	if authz == nil {
		authz = ext.AllowAll{}
	}
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := auth.Authenticate(r)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "not authenticated")
			return
		}
		if action != "" {
			if err := authz.Authorize(r.Context(), p, action, r.PathValue("id")+r.PathValue("span_id")); err != nil {
				msg := "forbidden"
				if !errors.Is(err, ext.ErrForbidden) {
					msg = "forbidden: " + err.Error()
				}
				writeError(w, http.StatusForbidden, msg)
				return
			}
		}
		h(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
	}
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Handler returns the routes under /api/v1/.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	read := ext.ActionReadEvents
	mux.HandleFunc("GET /api/v1/status", s.guard("", s.status))
	mux.HandleFunc("GET /api/v1/spans", s.guard(read, s.needStore(s.spans)))
	mux.HandleFunc("GET /api/v1/stream", s.guard(read, s.needStore(s.stream)))
	mux.HandleFunc("GET /api/v1/stats", s.guard(read, s.needStore(s.stats)))
	mux.HandleFunc("GET /api/v1/tools", s.guard(read, s.needStore(s.tools)))
	mux.HandleFunc("GET /api/v1/traces", s.guard(read, s.needStore(s.traces)))
	mux.HandleFunc("GET /api/v1/traces/{id}", s.guard(read, s.needStore(s.trace)))
	mux.HandleFunc("GET /api/v1/policy", s.guard(ext.ActionReadPolicy, s.policy))
	mux.HandleFunc("POST /api/v1/policy/simulate", s.guard(ext.ActionReadEvents, s.needStore(s.simulate)))
	mux.HandleFunc("GET /api/v1/policy/suggest", s.guard(ext.ActionReadContent, s.needStore(s.suggest)))
	mux.HandleFunc("GET /api/v1/spans/{span_id}/content", s.guard(ext.ActionReadContent, s.needStore(s.content)))
	mux.HandleFunc("GET /api/v1/spans/{span_id}/why", s.guard(read, s.needStore(s.why)))
	mux.HandleFunc("GET /api/v1/spans/{span_id}/changes", s.guard(ext.ActionReadContent, s.needStore(s.spanChanges)))
	mux.HandleFunc("GET /api/v1/traces/{id}/changes", s.guard(ext.ActionReadContent, s.needStore(s.traceChanges)))
	mux.HandleFunc("GET /api/v1/approvals", s.guard(ext.ActionReadApprovals, s.needStore(s.approvals)))
	mux.HandleFunc("POST /api/v1/approvals/{id}", s.guard(ext.ActionDecideApproval, s.needStore(s.decide)))
	mux.HandleFunc("POST /api/v1/settings/approvals", s.guard(ext.ActionDecideApproval, s.setAskIn))
	mux.HandleFunc("GET /api/v1/grants", s.guard(ext.ActionReadApprovals, s.needStore(s.grants)))
	mux.HandleFunc("POST /api/v1/grants", s.guard(ext.ActionDecideApproval, s.needStore(s.grantFromSpan)))
	mux.HandleFunc("POST /api/v1/grants/{id}/revoke", s.guard(ext.ActionDecideApproval, s.needStore(s.revokeGrant)))
	return mux
}

func (s *Server) needStore(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.Store == nil {
			writeError(w, http.StatusServiceUnavailable, "the event store is not available; see the `monitor serve` log")
			return
		}
		h(w, r)
	}
}

// ---- spans ----

// Span is the JSON form of a recorded request.
type Span struct {
	ID             int64             `json:"id"`
	Time           time.Time         `json:"time"`
	Status         string            `json:"status"` // ok | blocked | would-block | error
	Kind           string            `json:"kind"`
	Server         string            `json:"server"`
	Method         string            `json:"method"`
	Tool           string            `json:"tool,omitempty"`
	Resource       string            `json:"resource,omitempty"`
	DurationMS     float64           `json:"duration_ms"`
	PolicyRule     string            `json:"policy_rule,omitempty"`
	PolicyAction   string            `json:"policy_action,omitempty"`
	PolicyEnforced bool              `json:"policy_enforced"`
	Error          string            `json:"error,omitempty"`
	Client         string            `json:"client,omitempty"`
	Session        string            `json:"session"`
	ArgsHash       string            `json:"args_hash,omitempty"`
	TraceID        string            `json:"trace_id"`
	SpanID         string            `json:"span_id"`
	ParentID       string            `json:"parent_id,omitempty"`
	LinkKind       string            `json:"link_kind,omitempty"`
	Provider       string            `json:"provider,omitempty"`
	Model          string            `json:"model,omitempty"`
	Usage          *Usage            `json:"usage,omitempty"`
	Attrs          map[string]string `json:"attrs,omitempty"`
	HasContent     bool              `json:"has_content,omitempty"`
	// Redactions counts the values redacted in the captured content.
	Redactions int `json:"redactions,omitempty"`
}

// Usage is the token count of an LLM call. Input excludes cached tokens.
type Usage struct {
	Input      int64 `json:"input"`
	Output     int64 `json:"output"`
	CacheRead  int64 `json:"cache_read"`
	CacheWrite int64 `json:"cache_write"`
}

// StatusOf derives the display status of a row.
func StatusOf(r sqlite.Row) string {
	switch {
	case r.Status == event.StatusBlocked:
		return "blocked"
	case r.PolicyAction == string(policy.ActionDeny) && !r.PolicyEnforced:
		return "would-block"
	case r.Status == event.StatusError:
		return "error"
	}
	return "ok"
}

// ToSpan converts a stored row to its JSON form.
func ToSpan(r sqlite.Row) Span {
	attrs := r.Attrs
	if attrs != nil {
		// The advertised tool list is long and has its own endpoint.
		attrs = make(map[string]string, len(r.Attrs))
		for k, v := range r.Attrs {
			if k != "tools" {
				attrs[k] = v
			}
		}
	}
	sp := Span{
		ID: r.ID, Time: r.Start, Status: StatusOf(r), Kind: r.Kind, Server: r.Server, Method: r.Method,
		Tool: r.Tool, Resource: r.Resource, DurationMS: float64(r.Duration.Microseconds()) / 1000,
		PolicyRule: r.PolicyRule, PolicyAction: r.PolicyAction, PolicyEnforced: r.PolicyEnforced,
		Error: r.Error, Client: r.ClientName, Session: r.SessionID, ArgsHash: r.ArgsHash,
		TraceID: r.TraceID, SpanID: r.SpanID, ParentID: r.ParentID, LinkKind: r.LinkKind,
		Provider: r.Provider, Model: r.Model, Attrs: attrs, HasContent: r.HasContent,
		Redactions: r.Redactions,
	}
	if r.Provider != "" {
		sp.Usage = &Usage{Input: r.InputTokens, Output: r.OutputTokens, CacheRead: r.CacheReadTokens, CacheWrite: r.CacheWriteTokens}
	}
	return sp
}

func (s *Server) filter(r *http.Request) sqlite.Filter {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	before, _ := strconv.ParseInt(q.Get("before_id"), 10, 64)
	since, until := timeRange(q)
	return sqlite.Filter{Server: q.Get("server"), Status: q.Get("status"), Search: q.Get("q"), Kind: q.Get("kind"),
		Since: since, Until: until, BeforeID: before, Limit: limit}
}

// timeRange reads since and until: RFC 3339 or Unix milliseconds. A value
// that does not parse leaves that end open.
func timeRange(q url.Values) (since, until time.Time) {
	return parseTime(q.Get("since")), parseTime(q.Get("until"))
}

func parseTime(v string) time.Time {
	if v == "" {
		return time.Time{}
	}
	if ms, err := strconv.ParseInt(v, 10, 64); err == nil {
		return time.UnixMilli(ms)
	}
	// An unescaped "+" of a time zone arrives as a space.
	if t, err := time.Parse(time.RFC3339, strings.ReplaceAll(v, " ", "+")); err == nil {
		return t
	}
	return time.Time{}
}

// spans returns the newest matching requests, newest first.
func (s *Server) spans(w http.ResponseWriter, r *http.Request) {
	rows, err := s.Store.Query(r.Context(), s.filter(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]Span, 0, len(rows))
	for i := len(rows) - 1; i >= 0; i-- {
		out = append(out, ToSpan(rows[i]))
	}
	writeJSON(w, out)
}

// stream pushes new requests as server-sent events. The wrappers that record
// them are other processes, so it polls the database.
func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	ctx := r.Context()
	after, _ := strconv.ParseInt(r.Header.Get("Last-Event-ID"), 10, 64)
	if after == 0 {
		after, _ = strconv.ParseInt(r.URL.Query().Get("after_id"), 10, 64)
	}
	if after <= 0 {
		var err error
		if after, err = s.Store.MaxID(ctx); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	f := s.filter(r)
	f.Follow, f.Limit = true, 200
	// Rows also change after they are sent (a Claude Code call completes,
	// its destination is resolved): those go out as "update" events, for
	// rows the client already shows. It ignores the others.
	rev, err := s.Store.MaxRev(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	fmt.Fprint(w, "retry: 2000\n: connected\n\n")
	fl.Flush()

	poll := time.NewTicker(500 * time.Millisecond)
	defer poll.Stop()
	lastWrite := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-poll.C:
		}
		// Rows that do not match the filter still advance the cursor.
		maxID, err := s.Store.MaxID(ctx)
		if err != nil {
			return
		}
		if maxRev, err := s.Store.MaxRev(ctx); err == nil && maxRev > rev {
			rows, last, err := s.Store.UpdatedAfter(ctx, rev, 200)
			if err != nil {
				return
			}
			for _, row := range rows {
				if row.ID > after {
					continue // not sent yet: it goes out as a new row
				}
				b, _ := json.Marshal(ToSpan(row))
				fmt.Fprintf(w, "event: update\ndata: %s\n\n", b)
			}
			rev = last
			fl.Flush()
			lastWrite = time.Now()
		}
		if maxID > after {
			f.AfterID = after
			rows, err := s.Store.Query(ctx, f)
			if err != nil {
				return
			}
			for _, row := range rows {
				b, _ := json.Marshal(ToSpan(row))
				fmt.Fprintf(w, "id: %d\nevent: span\ndata: %s\n\n", row.ID, b)
			}
			if len(rows) == f.Limit {
				after = rows[len(rows)-1].ID // more to send on the next tick
			} else {
				// Skip past rows the filter excluded; rows written after
				// MaxID may already be in this batch.
				after = maxID
				if n := len(rows); n > 0 && rows[n-1].ID > after {
					after = rows[n-1].ID
				}
				fmt.Fprintf(w, "id: %d\n: cursor\n\n", after) // updates Last-Event-ID for reconnects
			}
			fl.Flush()
			lastWrite = time.Now()
		} else if time.Since(lastWrite) > 15*time.Second {
			fmt.Fprint(w, ": keepalive\n\n")
			fl.Flush()
			lastWrite = time.Now()
		}
	}
}

// ---- request paths ----

// TraceSummary is one request path in the list.
type TraceSummary struct {
	TraceID    string    `json:"trace_id"`
	Kind       string    `json:"kind"` // agent (has LLM calls) | mcp-session
	Start      time.Time `json:"start"`
	DurationMS float64   `json:"duration_ms"`
	Spans      int64     `json:"spans"`
	LLMCalls   int64     `json:"llm_calls"`
	ToolCalls  int64     `json:"tool_calls"`
	Blocked    int64     `json:"blocked"`
	WouldBlock int64     `json:"would_block"`
	Errors     int64     `json:"errors"`
	Tokens     Usage     `json:"tokens"` // Input here includes cached input
	Models     []string  `json:"models"`
	Servers    []string  `json:"servers"`
	Clients    []string  `json:"clients"`
	Cwd        string    `json:"cwd,omitempty"` // where a Claude Code session started
}

func (s *Server) traces(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	list, err := s.Store.Traces(r.Context(), time.Now().Add(-7*24*time.Hour), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]TraceSummary, 0, len(list))
	for _, t := range list {
		kind := "agent"
		if t.LLMCalls == 0 {
			kind = "mcp-session"
		}
		out = append(out, TraceSummary{
			TraceID: t.TraceID, Kind: kind, Start: t.Start,
			DurationMS: float64(t.End.Sub(t.Start).Microseconds()) / 1000,
			Spans:      t.Spans, LLMCalls: t.LLMCalls, ToolCalls: t.ToolCalls,
			Blocked: t.Blocked, WouldBlock: t.WouldBlock, Errors: t.Errors,
			Tokens: Usage{Input: t.InputTokens, Output: t.OutputTokens},
			Models: t.Models, Servers: t.Servers, Clients: t.Clients, Cwd: t.Cwd,
		})
	}
	writeJSON(w, out)
}

func (s *Server) trace(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if s.notModified(w, r, "t", id) {
		return
	}
	rows, err := s.Store.Trace(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(rows) == 0 {
		writeError(w, http.StatusNotFound, "no such request path (it may be older than the retention period)")
		return
	}
	spans := make([]Span, 0, len(rows))
	for _, row := range rows {
		spans = append(spans, ToSpan(row))
	}
	writeJSON(w, map[string]any{"trace_id": id, "spans": spans})
}

// notModified answers 304 when the client already has the current version
// of a trace, so the Paths screen, which asks again every few seconds, costs
// one small query while nothing changes. kind keeps the tags of different
// responses about the same trace apart.
func (s *Server) notModified(w http.ResponseWriter, r *http.Request, kind, traceID string) bool {
	v, err := s.Store.TraceVersion(r.Context(), traceID)
	if err != nil || v == "0-0-0" {
		return false
	}
	tag := `"` + kind + "-" + v + `"`
	w.Header().Set("ETag", tag)
	w.Header().Set("Cache-Control", "no-cache")
	if r.Header.Get("If-None-Match") == tag {
		w.WriteHeader(http.StatusNotModified)
		return true
	}
	return false
}

// ---- stats ----

// stats counts the last 24 hours, and with since or until also that range.
func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	c, err := s.Store.CountsSince(r.Context(), time.Now().Add(-24*time.Hour))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := map[string]any{"last_24h": c}
	if since, until := timeRange(r.URL.Query()); !since.IsZero() || !until.IsZero() {
		rc, err := s.Store.CountsBetween(r.Context(), since, until)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		out["range"] = rc
	}
	writeJSON(w, out)
}

// ---- tools inventory ----

// Tool is one tool of one server in the inventory.
type Tool struct {
	Name       string     `json:"name"`
	Advertised bool       `json:"advertised"` // in the server's latest tools/list
	State      string     `json:"state"`      // allowed | conditional | denied | would-deny
	Rules      []string   `json:"rules"`
	Calls      int64      `json:"calls"`
	Blocked    int64      `json:"blocked"`
	WouldBlock int64      `json:"would_block"`
	Errors     int64      `json:"errors"`
	LastUsed   *time.Time `json:"last_used,omitempty"`
	AvgMS      float64    `json:"avg_ms"`
}

// ServerTools is one server and its tools.
type ServerTools struct {
	Name       string    `json:"name"`
	ServerInfo string    `json:"server_info,omitempty"`
	Clients    []string  `json:"clients"`
	Requests   int64     `json:"requests"`
	LastSeen   time.Time `json:"last_seen"`
	Listed     bool      `json:"listed"` // a tools/list was seen, so Advertised is meaningful
	Remote     bool      `json:"remote"`
	Tools      []Tool    `json:"tools"`
}

func (s *Server) tools(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	servers, err := s.Store.Servers(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	stats, err := s.Store.ToolStats(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, s.inventory(servers, stats))
}

func (s *Server) inventory(servers []sqlite.ServerSummary, stats []sqlite.ToolStat) []ServerTools {
	pol := s.Policy()
	remote := map[string]bool{}
	if s.Remotes != nil {
		for _, n := range s.Remotes() {
			remote[n] = true
		}
	}
	byServer := map[string]map[string]*Tool{}
	out := make([]ServerTools, 0, len(servers))
	for _, sm := range servers {
		st := ServerTools{
			Name: sm.Name, ServerInfo: sm.ServerInfo, Clients: sm.Clients, Requests: sm.Requests,
			LastSeen: sm.LastSeen, Listed: sm.Advertised != nil, Remote: remote[sm.Name],
		}
		if st.Clients == nil {
			st.Clients = []string{}
		}
		tools := map[string]*Tool{}
		for _, name := range sm.Advertised {
			tools[name] = &Tool{Name: name, Advertised: true}
		}
		byServer[sm.Name] = tools
		out = append(out, st)
	}
	for _, t := range stats {
		tools, ok := byServer[t.Server]
		if !ok {
			continue
		}
		tool, ok := tools[t.Tool]
		if !ok {
			tool = &Tool{Name: t.Tool}
			tools[t.Tool] = tool
		}
		last := t.LastUsed
		tool.Calls, tool.Blocked, tool.WouldBlock, tool.Errors = t.Calls, t.Blocked, t.WouldBlock, t.Errors
		tool.LastUsed, tool.AvgMS = &last, float64(t.AvgDur.Microseconds())/1000
	}
	for i := range out {
		tools := byServer[out[i].Name]
		list := make([]Tool, 0, len(tools))
		for _, t := range tools {
			t.State, t.Rules = pol.ToolStatus(out[i].Name, t.Name)
			if t.Rules == nil {
				t.Rules = []string{}
			}
			list = append(list, *t)
		}
		sort.Slice(list, func(a, b int) bool { return list[a].Name < list[b].Name })
		out[i].Tools = list
	}
	return out
}

// ---- policy ----

// Rule is the JSON form of a policy rule with its hit counts.
type Rule struct {
	Name   string            `json:"name"`
	Action string            `json:"action"`
	Match  map[string]string `json:"match"`
	When   []Condition       `json:"when"`
	// After and Within: a sequence rule's earlier steps and their window
	// ("5 calls", "30m").
	After  []Step `json:"after,omitempty"`
	Within string `json:"within,omitempty"`
	Hits   Hits   `json:"hits"`
}

// Step is the JSON form of one earlier call of a sequence rule.
type Step struct {
	Match map[string]string `json:"match"`
	When  []Condition       `json:"when"`
}

// Condition is the JSON form of a rule condition.
type Condition struct {
	Arg   string `json:"arg"`
	Op    string `json:"op"`
	Value string `json:"value"`
}

// Hits counts what a rule decided.
type Hits struct {
	Blocked    int64      `json:"blocked"`
	WouldBlock int64      `json:"would_block"`
	Asked      int64      `json:"asked"`
	Approved   int64      `json:"approved"`
	Allowed    int64      `json:"allowed"`
	WouldAsk   int64      `json:"would_ask"` // ask rules in dry-run
	Last       *time.Time `json:"last,omitempty"`
}

func (s *Server) policy(w http.ResponseWriter, r *http.Request) {
	p := s.Policy()
	hits := map[string]sqlite.RuleHit{}
	if s.Store != nil {
		var err error
		if hits, err = s.Store.RuleHits(r.Context()); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	toHits := func(name string) Hits {
		h, ok := hits[name]
		if !ok {
			return Hits{}
		}
		last := h.Last
		return Hits{Blocked: h.Blocked, WouldBlock: h.WouldBlock, Asked: h.Asked, Approved: h.Approved, Allowed: h.Allowed, WouldAsk: h.WouldAsk, Last: &last}
	}
	matchOf := func(mt policy.Match) map[string]string {
		m := map[string]string{}
		for k, v := range map[string]string{"server": mt.Server, "tool": mt.Tool,
			"resource": mt.Resource, "provider": mt.Provider, "model": mt.Model} {
			if v != "" {
				m[k] = v
			}
		}
		return m
	}
	condsOf := func(cs []policy.Condition) []Condition {
		conds := make([]Condition, 0, len(cs))
		for _, c := range cs {
			conds = append(conds, Condition{Arg: c.Arg, Op: c.Op, Value: c.Value})
		}
		return conds
	}
	rules := make([]Rule, 0, len(p.Rules))
	for _, rl := range p.Rules {
		out := Rule{Name: rl.Name, Action: string(rl.Action), Match: matchOf(rl.Match), When: condsOf(rl.When), Hits: toHits(rl.Name)}
		for _, st := range rl.After {
			out.After = append(out.After, Step{Match: matchOf(st.Match), When: condsOf(st.When)})
		}
		if len(rl.After) > 0 {
			out.Within = rl.Within.String()
		}
		rules = append(rules, out)
	}
	text, statErr := readPolicyText(s.Info.PolicyPath)
	writeJSON(w, map[string]any{
		"path":            s.Info.PolicyPath,
		"exists":          statErr == nil,
		"text":            text,
		"protection":      policy.ProtectionOn(),
		"protection_hits": toHits(policy.ProtectRule),
		"mode":            p.Mode,
		"default":         p.Default,
		"invalid":         p.Invalid,
		"load_error":      s.policyError(p),
		"rules":           rules,
		"default_hits":    toHits(""),
	})
}

// policyError is why an edit of the policy file is not in effect while the
// previous policy still is. An invalid policy reports itself (p.Invalid).
func (s *Server) policyError(p *policy.Policy) string {
	if s.PolicyError == nil || p.Invalid != "" {
		return ""
	}
	return s.PolicyError()
}

// maxPolicyText bounds the policy text the API reads and accepts.
const maxPolicyText = 256 << 10

func readPolicyText(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxPolicyText))
	return string(b), err
}

// SimulateRequest asks what a policy would have done with recorded calls.
type SimulateRequest struct {
	// Policy is a draft policy file; "" uses the policy file on disk.
	Policy string `json:"policy"`
	// AddRule is one rule (YAML) put first in the policy, so its hits are
	// the calls it would catch; the examples are those calls.
	AddRule string `json:"add_rule"`
	Days    int    `json:"days"` // default 7, at most 90
}

// SimulateExample is one replayed call.
type SimulateExample struct {
	Span   Span             `json:"span"`
	Was    simulate.Outcome `json:"was"`
	Now    simulate.Outcome `json:"now"`
	Change string           `json:"change"`
}

// simulate replays recorded calls through a draft policy or a new rule. It
// reads, never writes: rules are changed in the policy file.
func (s *Server) simulate(w http.ResponseWriter, r *http.Request) {
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "expected application/json")
		return
	}
	var req SimulateRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*maxPolicyText)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	text := req.Policy
	if text == "" {
		var err error
		if text, err = readPolicyText(s.Info.PolicyPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	p, err := policy.Parse([]byte(text))
	if err != nil {
		writeError(w, http.StatusBadRequest, "policy: "+err.Error())
		return
	}
	focus := ""
	if req.AddRule != "" {
		rule, err := policy.ParseRule([]byte(req.AddRule))
		if err != nil {
			writeError(w, http.StatusBadRequest, "rule: "+err.Error())
			return
		}
		for taken := true; taken; {
			taken = false
			for _, x := range p.Rules {
				if x.Name == rule.Name {
					rule.Name += "-new"
					taken = true
				}
			}
		}
		p.Rules = append([]policy.Rule{rule}, p.Rules...)
		focus = rule.Name
	}
	days := req.Days
	if days <= 0 {
		days = 7
	}
	days = min(days, 90)
	rep, err := simulate.Run(r.Context(), s.Store, p, simulate.Options{
		Since: s.now().Add(-time.Duration(days) * 24 * time.Hour), Focus: focus,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	examples := make([]SimulateExample, 0, len(rep.Examples))
	for _, e := range rep.Examples {
		examples = append(examples, SimulateExample{Span: ToSpan(e.Call), Was: e.Was, Now: e.Now, Change: e.Change})
	}
	writeJSON(w, map[string]any{"report": rep, "examples": examples, "days": days, "rule": focus})
}

// suggest proposes rules learned from the recorded calls (learning mode)
// and replays the calls with them after the policy's rules. It reads,
// never writes: "monitor policy suggest --write" adds them to the file.
// Query: days (default 7, at most 90), only (comma-separated groups).
func (s *Server) suggest(w http.ResponseWriter, r *http.Request) {
	days := 7
	if v := r.URL.Query().Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			writeError(w, http.StatusBadRequest, "days: a positive number")
			return
		}
		days = min(n, 90)
	}
	only := map[string]bool{}
	for _, g := range strings.Split(r.URL.Query().Get("only"), ",") {
		if g = strings.TrimSpace(g); g == "" {
			continue
		}
		if !slices.Contains(suggest.Groups, g) {
			writeError(w, http.StatusBadRequest, "only: unknown group "+strconv.Quote(g))
			return
		}
		only[g] = true
	}
	p := s.Policy()
	since := s.now().Add(-time.Duration(days) * 24 * time.Hour)
	rep, err := suggest.Build(r.Context(), s.Store, suggest.Options{Since: since, Only: only, Policy: p})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := map[string]any{"report": rep, "days": days, "yaml": rep.YAML(), "examples": []SimulateExample{}}
	if len(rep.Suggestions) == 0 {
		writeJSON(w, out)
		return
	}
	sim, err := suggest.Check(r.Context(), s.Store, p, rep, since, 20)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	examples := make([]SimulateExample, 0, len(sim.Examples))
	for _, e := range sim.Examples {
		examples = append(examples, SimulateExample{Span: ToSpan(e.Call), Was: e.Was, Now: e.Now, Change: e.Change})
	}
	out["examples"] = examples
	out["simulation"] = map[string]int{"calls": sim.Calls, "asks": rep.Asks}
	// The policy file as it would be with the rules, for "try changes".
	text, err := readPolicyText(s.Info.PolicyPath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if after, err := suggest.Append(text, rep.YAML()); err != nil {
		out["policy_after_error"] = err.Error()
	} else {
		out["policy_after"] = after
	}
	writeJSON(w, out)
}

// ---- status ----

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	p := s.Policy()
	telegramBot := ""
	if s.Telegram != nil {
		telegramBot = s.Telegram()
	}
	info := s.Info
	if s.AskIn != nil {
		info.HookAsk, info.AskTimeoutS = s.AskIn()
	}
	var remotes []string
	if s.Remotes != nil {
		remotes = s.Remotes()
	}
	if remotes == nil {
		remotes = []string{}
	}
	writeJSON(w, map[string]any{
		"info":            info,
		"store_ok":        s.Store != nil,
		"policy_mode":     p.Mode,
		"policy_invalid":  p.Invalid != "",
		"policy_exists":   p.Source != "",
		"policy_error":    s.policyError(p),
		"capture_content": s.Info.CaptureContent,
		"remote_servers":  remotes,
		"now":             time.Now(),
		"token":           s.Token,
		"build":           s.Build,
		"principal":       PrincipalFrom(r.Context()).Name,
		"telegram":        telegramBot,
	})
}

// ---- captured content ----

func (s *Server) content(w http.ResponseWriter, r *http.Request) {
	c, err := s.Store.Content(r.Context(), r.PathValue("span_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if c == nil {
		writeError(w, http.StatusNotFound, "no content was captured for this request (capture is off by default: capture.tools / capture.prompts in config.yaml)")
		return
	}
	writeJSON(w, map[string]string{"input": c.Input, "output": c.Output})
}

// ---- approvals ----

// Approval is a call that awaits (or recently got) the developer's decision.
type Approval struct {
	ID         string     `json:"id"`
	State      string     `json:"state"` // pending | approved | denied | expired | canceled
	Created    time.Time  `json:"created"`
	Expires    time.Time  `json:"expires"`
	Decided    *time.Time `json:"decided,omitempty"`
	Kind       string     `json:"kind"` // tool | resource | llm
	Server     string     `json:"server,omitempty"`
	Tool       string     `json:"tool,omitempty"`
	Resource   string     `json:"resource,omitempty"`
	Provider   string     `json:"provider,omitempty"`
	Model      string     `json:"model,omitempty"`
	Rule       string     `json:"rule"`
	Client     string     `json:"client,omitempty"`
	Session    string     `json:"session,omitempty"`
	SpanID     string     `json:"span_id,omitempty"`
	Args       string     `json:"args,omitempty"` // redacted preview, pending only
	RemainingS float64    `json:"remaining_s"`
	DecidedBy  string     `json:"decided_by,omitempty"`
	Detail     string     `json:"detail,omitempty"` // what the rule found (redacted), while pending
}

func (s *Server) approvals(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.Approvals(r.Context(), 10)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	now := s.now()
	out := make([]Approval, 0, len(list))
	for _, a := range list {
		ap := Approval{
			ID: a.ID, State: a.State, Created: a.Created, Expires: a.Expires, Kind: a.Kind,
			Server: a.Server, Tool: a.Tool, Resource: a.Resource, Provider: a.Provider, Model: a.Model,
			Rule: a.Rule, Client: a.ClientName, Session: a.SessionID, SpanID: a.SpanID, Args: a.ArgsPreview,
			DecidedBy: a.DecidedBy, Detail: a.Detail,
		}
		if !a.Decided.IsZero() {
			d := a.Decided
			ap.Decided = &d
		}
		if a.State == sqlite.ApprovalPending {
			if rem := a.Expires.Sub(now).Seconds(); rem > 0 {
				ap.RemainingS = rem
			}
		}
		out = append(out, ap)
	}
	writeJSON(w, out)
}

// decide records the developer's decision on a pending call.
func (s *Server) decide(w http.ResponseWriter, r *http.Request) {
	if !s.changeAllowed(w, r) {
		return
	}
	var body struct {
		Decision string    `json:"decision"`
		Remember *remember `json:"remember"` // with "approve": also remember it
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	state := map[string]string{"approve": sqlite.ApprovalApproved, "deny": sqlite.ApprovalDenied}[body.Decision]
	if state == "" {
		writeError(w, http.StatusBadRequest, `decision must be "approve" or "deny"`)
		return
	}
	id := r.PathValue("id")
	who := PrincipalFrom(r.Context())

	// A grant is checked in full before the decision, so that a bad scope
	// does not leave an approval behind without the grant that was asked for.
	var grant *sqlite.Grant
	if body.Remember != nil {
		if state != sqlite.ApprovalApproved {
			writeError(w, http.StatusBadRequest, "only an approval can be remembered")
			return
		}
		sc, err := body.Remember.scope()
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		a, err := s.Store.Approval(r.Context(), id)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if a == nil {
			writeError(w, http.StatusNotFound, "no such approval request")
			return
		}
		grant, err = approval.NewGrant(approval.GrantFor{Kind: a.Kind, Server: a.Server, Tool: a.Tool, Resource: a.Resource,
			Provider: a.Provider, Model: a.Model, Rule: a.Rule, SessionID: a.SessionID}, sc, who.Name, "web", s.now())
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	ok, err := s.Store.SettleApprovalBy(r.Context(), id, state, who.Name, s.now())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		cur, _ := s.Store.ApprovalState(r.Context(), id)
		if cur == "" {
			writeError(w, http.StatusNotFound, "no such approval request")
			return
		}
		writeError(w, http.StatusConflict, "this request is no longer pending (state: "+cur+")")
		return
	}
	if s.Logf != nil {
		s.Logf("approval %s: %s in the web UI by %s", id, state, who.Name)
	}
	if grant != nil {
		if err := s.Store.CreateGrant(r.Context(), grant); err != nil {
			writeError(w, http.StatusInternalServerError, "the call was approved, but remembering it failed: "+err.Error())
			return
		}
		s.auditGrant(r, grant, "created")
	}
	if s.Audit != nil {
		data := map[string]string{"id": id, "decision": state, "principal_name": who.Name}
		if a, _ := s.Store.Approval(r.Context(), id); a != nil {
			for k, v := range map[string]string{"kind": a.Kind, "server": a.Server, "tool": a.Tool, "resource": a.Resource,
				"provider": a.Provider, "model": a.Model, "rule": a.Rule, "client": a.ClientName, "span_id": a.SpanID} {
				if v != "" {
					data[k] = v
				}
			}
		}
		s.Audit(ext.AuditEvent{Time: s.now(), Kind: ext.AuditApproval, Principal: who.ID, Data: data})
	}
	writeJSON(w, map[string]string{"id": id, "state": state})
}

// setAskIn switches where Claude Code calls under an ask rule are answered:
// in Claude Code's own prompt ("claude") or here, on the desktop and on a
// paired phone ("web"). It writes hook.ask (and, for web, a longer
// ask.timeout) to config.yaml.
func (s *Server) setAskIn(w http.ResponseWriter, r *http.Request) {
	if !s.changeAllowed(w, r) {
		return
	}
	if s.SetAskIn == nil {
		writeError(w, http.StatusNotImplemented, "this server cannot change where calls are approved")
		return
	}
	var body struct {
		Ask string `json:"ask"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	if body.Ask != "claude" && body.Ask != "web" {
		writeError(w, http.StatusBadRequest, `ask must be "claude" or "web"`)
		return
	}
	note, err := s.SetAskIn(body.Ask)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	who := PrincipalFrom(r.Context())
	if s.Logf != nil {
		s.Logf("approvals for Claude Code calls: %s (changed in the web UI by %s)", body.Ask, who.Name)
	}
	out := map[string]any{"ask": body.Ask, "note": note}
	if s.AskIn != nil {
		out["ask"], out["timeout_s"] = s.AskIn()
	}
	writeJSON(w, out)
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
