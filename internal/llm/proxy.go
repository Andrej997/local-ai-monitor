// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package llm is a reverse proxy for LLM provider APIs (Anthropic, OpenAI).
//
// An agent points its SDK at the monitor (ANTHROPIC_BASE_URL /
// OPENAI_BASE_URL); every call is checked against the policy (provider,
// model), forwarded unchanged, and recorded: model, tokens, the tool calls
// the model asked for and a trace id that ties the calls of one agent task
// together. Streamed responses are forwarded chunk by chunk as they arrive;
// a copy of each chunk goes to a parser (tee), never the other way round.
//
// API keys pass through. Only a short hash of the key is recorded.
//
// The one change a request may get: when a tool result in its newest turn
// looks like a prompt injection and InjectionWarn is on, a warning for the
// model is added after the tool results (inject.go).
package llm

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/approval"
	"github.com/Andrej997/local-ai-monitor/internal/content"
	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/inject"
	"github.com/Andrej997/local-ai-monitor/internal/mcp"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
	"github.com/Andrej997/local-ai-monitor/internal/redact"
	"github.com/Andrej997/local-ai-monitor/pkg/ext"
)

// DefaultUpstreams are the official API endpoints.
var DefaultUpstreams = map[string]string{
	"anthropic": "https://api.anthropic.com",
	"openai":    "https://api.openai.com",
}

const (
	defaultMaxBody = 64 << 20 // request bodies (images, long histories)
	maxCapture     = 8 << 20  // response bytes kept for parsing when not streamed
	traceHeader    = "X-Monitor-Trace"
)

// Config configures a Proxy.
type Config struct {
	// Upstreams maps a provider name (the first path segment) to its base URL.
	Upstreams map[string]*url.URL
	Policy    func() *policy.Policy
	Sink      event.Sink
	Logf      func(string, ...any)
	Transport http.RoundTripper // nil: a clone of http.DefaultTransport
	MaxBody   int64             // 0: 64 MiB
	Capture   *content.Capturer // nil: prompts and output are not stored
	Approver  approval.Approver // nil: calls under an "ask" rule are denied
	Hook      policy.Hook       // extension decision; nil: local policy only
	State     ext.StateStore    // tool call → trace; nil: in memory
	// InjectionScan looks for prompt injection in the tool results a
	// request sends back to the model; InjectionWarn also adds a warning
	// for the model next to them.
	InjectionScan bool
	InjectionWarn bool
	// MaskSecrets replaces the credentials in a request with redaction
	// marks before it goes upstream (secrets.go).
	MaskSecrets bool
	// Usage sums the tokens each model used since a time, for
	// tokens_today_over; nil: such rules see no usage.
	Usage func(ctx context.Context, since time.Time) ([]policy.ModelTokens, error)
}

// Proxy serves /<provider>/... and forwards to the provider's upstream.
type Proxy struct {
	cfg    Config
	client *http.Client
	traces *tracker
	inj    injections
	taint  taints
}

// New returns a Proxy.
func New(cfg Config) *Proxy {
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.MaxBody == 0 {
		cfg.MaxBody = defaultMaxBody
	}
	if cfg.Transport == nil {
		cfg.Transport = http.DefaultTransport.(*http.Transport).Clone()
	}
	return &Proxy{
		cfg: cfg,
		client: &http.Client{
			Transport:     cfg.Transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		traces: newTracker(cfg.State, cfg.Logf),
	}
}

// Prefixes returns the route prefixes to mount, e.g. "/anthropic/".
func (p *Proxy) Prefixes() []string {
	var out []string
	for name := range p.cfg.Upstreams {
		out = append(out, "/"+name+"/")
	}
	return out
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !mcp.IsLocalRequest(r) {
		http.Error(w, "forbidden: the monitor proxy only accepts local requests", http.StatusForbidden)
		return
	}
	name, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	up, ok := p.cfg.Upstreams[name]
	prov := providers[name]
	if !ok || prov == nil {
		http.Error(w, "unknown LLM provider", http.StatusNotFound)
		return
	}
	path := "/" + rest
	target := *up
	target.Path = strings.TrimSuffix(up.Path, "/") + path
	target.RawPath = ""
	target.RawQuery = r.URL.RawQuery

	if r.Method != http.MethodPost {
		p.pass(w, r, &target, nil)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, p.cfg.MaxBody+1))
	if err != nil {
		http.Error(w, "cannot read request body", http.StatusBadRequest)
		return
	}
	if int64(len(body)) > p.cfg.MaxBody {
		http.Error(w, "request body too large for the monitor proxy", http.StatusRequestEntityTooLarge)
		return
	}
	p.call(w, r, prov, path, &target, body)
}

// pass forwards a request that is neither checked nor recorded (model
// lists, file downloads and other non-generation endpoints).
func (p *Proxy) pass(w http.ResponseWriter, r *http.Request, target *url.URL, body []byte) {
	resp, err := p.roundTrip(r, target, body, nil)
	if err != nil {
		http.Error(w, "upstream: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = relay(w, resp.Body, nil)
}

// call handles a POST: policy, forwarding, recording.
func (p *Proxy) call(w http.ResponseWriter, r *http.Request, prov *provider, path string, target *url.URL, body []byte) {
	start := time.Now()
	ep := prov.classify(path)
	info := prov.parseReq(path, body)
	if ep == epOther && info.Model == "" {
		p.pass(w, r, target, body) // nothing to check: uploads, batches and the like
		return
	}

	sp := &event.Span{
		TenantID: event.DefaultTenant,
		SpanID:   mcp.NewID(),
		Kind:     "llm.request",
		Method:   path,
		Start:    start,
		Provider: prov.name,
		Model:    info.Model,
		Attrs:    map[string]string{},
	}
	if ep == epChat {
		sp.Kind = "llm.chat"
	}
	sp.ClientName, sp.Attrs["user_agent"] = clientName(r.UserAgent())
	if k := apiKeyHash(r.Header); k != "" {
		sp.Attrs["api_key"] = k
	}
	if info.Stream {
		sp.Attrs["stream"] = "true"
	}
	if info.ToolsOffered > 0 {
		sp.Attrs["tools_offered"] = strconv.Itoa(info.ToolsOffered)
	}
	if len(info.ToolResults) > 0 {
		sp.Attrs["tool_results"] = string(mustJSON(info.ToolResults))
	}
	sp.TraceID, sp.ParentID, sp.LinkKind = p.resolveTrace(r, info)
	sp.SessionID = sp.TraceID

	var input string
	if p.cfg.Capture.Enabled() && ep != epCountTokens {
		input = p.cfg.Capture.Value(newTurn(prov.name, path, body))
		sp.Content = &event.Content{Input: input}
	}

	var injected string // the warning for the model, when a tool result looked like an injection
	if p.cfg.InjectionScan && ep == epChat && len(info.ToolResults) > 0 {
		if res := scanToolResults(prov.name, path, body); res.Found() {
			for k, v := range inject.Attrs(res, p.cfg.Capture.Enabled()) {
				sp.Attrs[k] = v
			}
			p.inj.mark(sp.TraceID, start)
			injected = inject.Warning(res)
		}
	}

	// Secrets in what the request adds to the conversation. With masking
	// on, the whole request is masked (the client resends the unmasked
	// history every time) and the policy sees what is actually sent.
	var turn any
	if ep == epChat {
		if p.cfg.MaskSecrets {
			if masked, kinds, ok := maskBody(body); ok {
				body = masked
				sp.Attrs["secrets_masked"] = strings.Join(kinds, ",")
			}
		}
		turn = newTurn(prov.name, path, body)
		if kinds := redact.SecretsIn(turn); len(kinds) > 0 {
			sp.Attrs["secrets"] = strings.Join(kinds, ",")
			sp.Attrs["taint"], sp.Attrs["taint_source"] = policy.TaintSecrets, "a secret in the request ("+strings.Join(kinds, ", ")+")"
			p.taint.mark(sp.TraceID, start, sp.Attrs["taint_source"])
		}
	}

	pol := p.cfg.Policy()
	req := policy.Request{Kind: policy.KindLLM, Provider: prov.name, Model: info.Model,
		Client: sp.ClientName, Session: sp.TraceID}
	if m, ok := turn.(map[string]any); ok {
		req.Args = m // for contains_secret without arg
	}
	if pol.UsesInjection() {
		req.InjectionSeen = p.inj.since(sp.TraceID, start)
	}
	if pol.UsesTaint() {
		req.TaintSeen, req.TaintSource = p.taint.since(sp.TraceID, start)
	}
	if pol.UsesTokens() && p.cfg.Usage != nil {
		usage, err := p.cfg.Usage(r.Context(), policy.DayStart(start))
		if err != nil {
			p.cfg.Logf("look up today's tokens: %v", err)
		}
		req.TokensToday, req.Time = usage, start
	}
	d := policy.Decide(pol, p.cfg.Hook, req)
	if d.Action == policy.ActionDeny || d.Action == policy.ActionAsk {
		sp.PolicyRule, sp.PolicyAction, sp.PolicyEnforced = d.Rule, string(d.Action), d.Enforced
	}
	reject := func(reason string) {
		msg := fmt.Sprintf("Blocked by MCP monitor policy: %s (provider %s, model %q). The request was not sent.", reason, prov.name, info.Model)
		sp.Status, sp.Error, sp.Duration = event.StatusBlocked, reason, time.Since(start)
		sp.Attrs["http_status"] = "403"
		p.cfg.Sink.Emit(sp, true)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write(prov.blocked(msg))
	}
	if d.Blocked() {
		reject(d.Reason)
		return
	}
	if d.NeedsApproval() {
		outcome, timeout := approval.Unavailable, time.Duration(0)
		if p.cfg.Approver != nil {
			timeout = p.cfg.Approver.Timeout()
			outcome = p.cfg.Approver.Ask(r.Context(), approval.Request{
				Kind: "llm", Provider: prov.name, Model: info.Model, Rule: d.Rule, Client: sp.ClientName,
				SessionID: sp.TraceID, SpanID: sp.SpanID, Args: newTurn(prov.name, path, body),
			})
		}
		sp.Attrs["approval"] = string(outcome)
		sp.Attrs["approval_wait_ms"] = strconv.FormatInt(time.Since(start).Milliseconds(), 10)
		if outcome != approval.Approved {
			if outcome == approval.Canceled {
				sp.Status, sp.Error, sp.Duration = event.StatusBlocked, approval.Message(outcome, d.Rule, timeout), time.Since(start)
				p.cfg.Sink.Emit(sp, true)
				return // the client is gone
			}
			reject(approval.Message(outcome, d.Rule, timeout))
			return
		}
	}
	if ep == epCountTokens {
		p.pass(w, r, target, body)
		return
	}

	if injected != "" && p.cfg.InjectionWarn {
		if warned, ok := warnToolResults(prov.name, path, body, injected); ok {
			body = warned
			sp.Attrs["injection_warned"] = "true"
		}
	}

	var addr upstreamAddr
	resp, err := p.roundTrip(r, target, body, &addr)
	addr.attrs(sp)
	if err != nil {
		sp.Status, sp.Error, sp.Duration = event.StatusError, "upstream: "+err.Error(), time.Since(start)
		p.emit(sp)
		http.Error(w, "upstream: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	sp.Attrs["http_status"] = strconv.Itoa(resp.StatusCode)
	if id := resp.Header.Get("Request-Id"); id != "" {
		sp.Attrs["request_id"] = id // Anthropic's id, useful for support tickets
	} else if id := resp.Header.Get("X-Request-Id"); id != "" {
		sp.Attrs["request_id"] = id
	}

	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)

	ps := prov.newParser(path, p.cfg.Capture.Enabled())
	remembered := false
	remember := func(res respInfo) {
		if remembered {
			return
		}
		remembered = true
		if res.ID != "" {
			p.traces.put("resp:"+res.ID, sp.TraceID, sp.SpanID)
		}
		for _, tc := range res.ToolCalls {
			if tc.ID != "" {
				p.traces.put("tool:"+tc.ID, sp.TraceID, sp.SpanID)
			}
		}
	}

	mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	var res respInfo
	var copyErr error
	if mt == "text/event-stream" {
		// Each chunk is parsed before it is forwarded, so the tool calls are
		// remembered before the client can answer them.
		sse := newSSEParser(ps.event)
		_, copyErr = relay(w, resp.Body, func(b []byte) {
			sse.write(b)
			if ps.finished() {
				remember(ps.result())
			}
		})
		sse.close()
		res = ps.result()
	} else {
		// A whole-body response is useless to the client until complete, so
		// holding it until it is complete costs no latency. Bodies above
		// maxCapture are forwarded as they come and not inspected.
		head, err := io.ReadAll(io.LimitReader(resp.Body, maxCapture+1))
		switch {
		case err != nil:
			copyErr = err
		case len(head) > maxCapture:
			sp.Attrs["note"] = "response too large to inspect"
		case resp.StatusCode >= 400:
			res.Error = errorMessage(head)
		default:
			ps.body(head)
			res = ps.result()
			remember(res)
		}
		if _, werr := w.Write(head); werr != nil && copyErr == nil {
			copyErr = werr
		}
		if copyErr == nil && len(head) > maxCapture {
			_, copyErr = relay(w, resp.Body, nil)
		}
	}
	remember(res)
	sp.Duration = time.Since(start)

	sp.Status = event.StatusOK
	switch {
	case resp.StatusCode >= 400:
		sp.Status, sp.Error = event.StatusError, fmt.Sprintf("HTTP %d", resp.StatusCode)
		if res.Error != "" {
			sp.Error += ": " + res.Error
		}
	case res.Error != "":
		sp.Status, sp.Error = event.StatusError, res.Error
	case copyErr != nil:
		sp.Status, sp.Error = event.StatusError, "stream interrupted: "+copyErr.Error()
		if errors.Is(r.Context().Err(), context.Canceled) {
			sp.Error = "canceled by the client"
		}
	}
	if res.Model != "" {
		sp.Model = res.Model // the model that answered, e.g. a dated snapshot
	}
	sp.InputTokens, sp.OutputTokens, sp.CacheReadTokens, sp.CacheWriteTokens = res.Input, res.Output, res.CacheRead, res.CacheWrite
	if res.StopReason != "" {
		sp.Attrs["stop_reason"] = res.StopReason
	}
	if res.ID != "" {
		sp.Attrs["response_id"] = res.ID
	}
	if len(res.ToolCalls) > 0 {
		sp.Attrs["tool_calls"] = string(mustJSON(res.ToolCalls))
	}
	if sp.Content != nil {
		sp.Content.Output = p.cfg.Capture.Value(output(res))
	}
	p.emit(sp)
}

func (p *Proxy) emit(sp *event.Span) {
	p.cfg.Sink.Emit(sp, sp.PolicyAction == string(policy.ActionDeny) || sp.PolicyAction == string(policy.ActionAsk))
}

// resolveTrace picks the trace of a call (README: Design decisions, Recording): an explicit
// header wins; otherwise a request that answers tool calls continues the
// trace that issued them; otherwise the call starts a new agent task.
func (p *Proxy) resolveTrace(r *http.Request, info reqInfo) (trace, parent, link string) {
	if v := r.Header.Get(traceHeader); validTraceID(v) {
		trace, link = v, event.LinkExplicit
	} else if t, pid, ok := event.ParseTraceParent(r.Header.Get("Traceparent")); ok {
		trace, parent, link = t, pid, event.LinkExplicit
	}
	keys := make([]string, 0, len(info.ToolResults)+1)
	for _, id := range info.ToolResults {
		keys = append(keys, "tool:"+id)
	}
	if info.PrevResponseID != "" {
		keys = append(keys, "resp:"+info.PrevResponseID)
	}
	for _, k := range keys {
		if ref, ok := p.traces.get(k); ok {
			if trace == "" {
				return ref.trace, ref.span, event.LinkHeuristic
			}
			if ref.trace == trace {
				parent = ref.span
			}
			break
		}
	}
	if trace == "" {
		trace = newTraceID()
	}
	return trace, parent, link
}

func validTraceID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-_.:", c)) {
			return false
		}
	}
	return true
}

func newTraceID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// upstreamAddr is where a request to the provider went: the IP address of
// the connection, and whether that is an HTTP proxy rather than the
// provider itself.
type upstreamAddr struct {
	ip       string
	viaProxy bool
}

// attrs records the address on a span (dest_ip, dest_ip_via).
func (a *upstreamAddr) attrs(sp *event.Span) {
	if a == nil || a.ip == "" {
		return
	}
	sp.Attrs["dest_ip"] = a.ip
	if a.viaProxy {
		sp.Attrs["dest_ip_via"] = "proxy"
	}
}

// roundTrip forwards a request upstream. addr, when not nil, receives the
// address of the connection it used.
func (p *Proxy) roundTrip(r *http.Request, target *url.URL, body []byte, addr *upstreamAddr) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	} else if r.Body != nil && r.ContentLength != 0 {
		rd = r.Body
	}
	out, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), rd)
	if err != nil {
		return nil, err
	}
	copyHeaders(out.Header, r.Header)
	for _, h := range []string{"Origin", "Referer", "Accept-Encoding", "Cookie", traceHeader} {
		out.Header.Del(h) // the transport negotiates gzip itself and decodes it for the parser
	}
	if body != nil {
		out.ContentLength = int64(len(body))
	} else if rd != nil {
		out.ContentLength = r.ContentLength
	}
	if addr != nil {
		if t, ok := p.cfg.Transport.(*http.Transport); ok && t.Proxy != nil {
			if u, err := t.Proxy(out); err == nil && u != nil {
				addr.viaProxy = true
			}
		}
		// The transport may call GotConn from another goroutine.
		var mu sync.Mutex
		var ip string
		out = out.WithContext(httptrace.WithClientTrace(out.Context(), &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) {
				if info.Conn == nil {
					return
				}
				if host, _, err := net.SplitHostPort(info.Conn.RemoteAddr().String()); err == nil {
					mu.Lock()
					ip = host
					mu.Unlock()
				}
			},
		}))
		resp, err := p.client.Do(out)
		mu.Lock()
		addr.ip = ip
		mu.Unlock()
		return resp, err
	}
	return p.client.Do(out)
}

// relay copies upstream to the client, flushing after every read so stream
// chunks are not delayed. tee (if set) sees each chunk just before the
// client does; it only reads, so the bytes forwarded are never changed.
func relay(w http.ResponseWriter, src io.Reader, tee func([]byte)) (int64, error) {
	rc := http.NewResponseController(w)
	buf := make([]byte, 32<<10)
	var n int64
	for {
		k, err := src.Read(buf)
		if k > 0 {
			if tee != nil {
				tee(buf[:k])
			}
			if _, werr := w.Write(buf[:k]); werr != nil {
				return n, werr
			}
			_ = rc.Flush()
			n += int64(k)
		}
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return n, err
		}
	}
}

var hopHeaders = map[string]bool{
	"Connection": true, "Keep-Alive": true, "Proxy-Authenticate": true, "Proxy-Authorization": true,
	"Proxy-Connection": true, "Te": true, "Trailer": true, "Transfer-Encoding": true, "Upgrade": true,
}

func copyHeaders(dst, src http.Header) {
	for k, vs := range src {
		if hopHeaders[http.CanonicalHeaderKey(k)] {
			continue
		}
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

// apiKeyHash identifies the credential without storing it.
func apiKeyHash(h http.Header) string {
	k := h.Get("X-Api-Key")
	if k == "" {
		k = strings.TrimSpace(strings.TrimPrefix(h.Get("Authorization"), "Bearer "))
	}
	if k == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(k))
	return "sha256:" + hex.EncodeToString(sum[:4])
}

// clientName derives a short client name ("claude-cli") from a User-Agent.
func clientName(ua string) (name, full string) {
	if len(ua) > 200 {
		ua = ua[:200]
	}
	name, _, _ = strings.Cut(ua, " ")
	name, _, _ = strings.Cut(name, "/")
	if len(name) > 40 {
		name = name[:40]
	}
	return name, ua
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
