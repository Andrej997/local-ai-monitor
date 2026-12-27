// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package mcp

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/approval"
	"github.com/Andrej997/local-ai-monitor/internal/content"
	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
)

// RoutePrefix is where remote servers are mounted: /mcp/<name>.
const RoutePrefix = "/mcp/"

const (
	defaultMaxBody = 16 << 20
	sessionIdleTTL = time.Hour
)

// HTTPConfig configures an HTTPProxy.
type HTTPConfig struct {
	Upstream  func(name string) (*url.URL, bool)
	Policy    func() *policy.Policy
	Sink      event.Sink
	Logf      func(string, ...any)
	Transport http.RoundTripper // nil: a clone of http.DefaultTransport
	MaxBody   int64             // per message; 0: 16 MiB
	Capture   *content.Capturer // nil: content is not stored
	Approver  approval.Approver // nil: calls under an "ask" rule are denied
	Hook      policy.Hook       // extension decision; nil: local policy only

	InjectionScan bool // see Config
	InjectionWarn bool
	Usage         func(ctx context.Context, since time.Time) ([]policy.ModelTokens, error) // see Config
}

// HTTPProxy is a reverse proxy for the MCP Streamable HTTP transport. It
// applies the same Session logic as the stdio wrapper to POSTed messages and
// to responses, whether they come back as JSON or as an SSE stream.
type HTTPProxy struct {
	cfg    HTTPConfig
	client *http.Client

	mu        sync.Mutex
	sessions  map[string]*httpSession // name + "\x00" + Mcp-Session-Id
	lastSweep time.Time
}

type httpSession struct {
	s    *Session
	last time.Time
}

// NewHTTPProxy returns an HTTPProxy.
func NewHTTPProxy(cfg HTTPConfig) *HTTPProxy {
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.MaxBody == 0 {
		cfg.MaxBody = defaultMaxBody
	}
	if cfg.Transport == nil {
		cfg.Transport = http.DefaultTransport.(*http.Transport).Clone()
	}
	return &HTTPProxy{
		cfg: cfg,
		client: &http.Client{
			Transport: cfg.Transport,
			// Hand redirects to the client unchanged instead of following them here.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		sessions: map[string]*httpSession{},
	}
}

func (h *HTTPProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Only local callers: the proxy listens on loopback, and checking Host and
	// Origin also stops DNS-rebinding attacks from web pages in a browser.
	if !IsLocalRequest(r) {
		http.Error(w, "forbidden: the monitor proxy only accepts local requests", http.StatusForbidden)
		return
	}
	name, ok := strings.CutPrefix(r.URL.Path, RoutePrefix)
	if !ok || name == "" || strings.Contains(name, "/") {
		http.Error(w, "not found: MCP servers are served at "+RoutePrefix+"<name>", http.StatusNotFound)
		return
	}
	up, ok := h.cfg.Upstream(name)
	if !ok {
		http.Error(w, fmt.Sprintf("unknown MCP server %q: add it to servers.yaml or run `monitor install --remote`", name), http.StatusNotFound)
		return
	}

	switch r.Method {
	case http.MethodPost:
		h.post(w, r, name, up)
	case http.MethodGet:
		h.forward(w, r, name, up, nil, h.session(name, r.Header.Get("Mcp-Session-Id")))
	case http.MethodDelete:
		sid := r.Header.Get("Mcp-Session-Id")
		h.forward(w, r, name, up, nil, h.session(name, sid))
		h.dropSession(name, sid)
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *HTTPProxy) post(w http.ResponseWriter, r *http.Request, name string, up *url.URL) {
	body, err := io.ReadAll(io.LimitReader(r.Body, h.cfg.MaxBody+1))
	if err != nil {
		http.Error(w, "cannot read request body", http.StatusBadRequest)
		return
	}
	if int64(len(body)) > h.cfg.MaxBody {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	sess := h.session(name, r.Header.Get("Mcp-Session-Id"))
	forward, reply := sess.HandleClientCtx(r.Context(), body)
	if forward == nil {
		if reply == nil { // only blocked notifications
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(append(reply, '\n'))
		return
	}
	h.forward(w, r, name, up, forward, sess)
}

// forward sends the request upstream and relays the response, passing
// every JSON-RPC message in it through the session.
func (h *HTTPProxy) forward(w http.ResponseWriter, r *http.Request, name string, up *url.URL, body []byte, sess *Session) {
	target := *up
	if target.RawQuery == "" {
		target.RawQuery = r.URL.RawQuery
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), rd)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	copyHeaders(req.Header, r.Header)
	// The upstream checks Origin against its own site; a localhost origin
	// would be rejected. Let Go negotiate compression so bodies stay readable.
	req.Header.Del("Origin")
	req.Header.Del("Referer")
	req.Header.Del("Accept-Encoding")

	resp, err := h.client.Do(req)
	if err != nil {
		h.cfg.Logf("%s: upstream unreachable: %v", name, err)
		http.Error(w, "upstream MCP server unreachable: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		h.bindSession(name, sid, sess)
	}
	copyHeaders(w.Header(), resp.Header)
	w.Header().Del("Content-Length") // the body may be rewritten

	mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	switch mt {
	case "application/json":
		b, err := io.ReadAll(io.LimitReader(resp.Body, h.cfg.MaxBody))
		if err != nil {
			http.Error(w, "upstream response: "+err.Error(), http.StatusBadGateway)
			return
		}
		out := b
		if len(bytes.TrimSpace(b)) > 0 {
			out = sess.HandleServer(b)
		}
		w.WriteHeader(resp.StatusCode)
		w.Write(out)
	case "text/event-stream":
		w.WriteHeader(resp.StatusCode)
		pipeSSE(w, resp.Body, sess)
	default:
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
	}
}

// pipeSSE relays a server-sent event stream event by event, passing each
// event's data (one JSON-RPC message) through the session.
func pipeSSE(w http.ResponseWriter, body io.Reader, sess *Session) {
	fl, _ := w.(http.Flusher)
	br := bufio.NewReaderSize(body, 64*1024)
	var lines []string

	emit := func() {
		var data []string
		first := -1
		for i, l := range lines {
			if v, ok := strings.CutPrefix(l, "data:"); ok {
				if first < 0 {
					first = i
				}
				data = append(data, strings.TrimPrefix(v, " "))
			}
		}
		out := lines
		if first >= 0 {
			payload := strings.Join(data, "\n")
			if rewritten := sess.HandleServer([]byte(payload)); string(rewritten) != strings.TrimSpace(payload) {
				out = make([]string, 0, len(lines))
				for i, l := range lines {
					switch {
					case i == first:
						out = append(out, "data: "+string(rewritten))
					case strings.HasPrefix(l, "data:"):
					default:
						out = append(out, l)
					}
				}
			}
		}
		var buf bytes.Buffer
		for _, l := range out {
			buf.WriteString(l)
			buf.WriteByte('\n')
		}
		buf.WriteByte('\n')
		w.Write(buf.Bytes())
		if fl != nil {
			fl.Flush()
		}
		lines = lines[:0]
	}

	for {
		line, err := br.ReadString('\n')
		if l := strings.TrimRight(line, "\r\n"); l != "" {
			lines = append(lines, l)
		} else if err == nil && len(lines) > 0 {
			emit() // a blank line ends the event
		}
		if err != nil {
			if len(lines) > 0 {
				emit()
			}
			return
		}
	}
}

// ---- sessions ----

func sessionKey(name, sid string) string { return name + "\x00" + sid }

// session returns the session for an Mcp-Session-Id, or a new one. Requests
// without an id (initialize, stateless servers) get a fresh session.
func (h *HTTPProxy) session(name, sid string) *Session {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sweepLocked()
	if sid != "" {
		if e, ok := h.sessions[sessionKey(name, sid)]; ok {
			e.last = time.Now()
			return e.s
		}
	}
	s := NewSession(Config{ServerName: name, Policy: h.cfg.Policy, Sink: h.cfg.Sink, Logf: h.cfg.Logf,
		Capture: h.cfg.Capture, Approver: h.cfg.Approver, Hook: h.cfg.Hook,
		InjectionScan: h.cfg.InjectionScan, InjectionWarn: h.cfg.InjectionWarn, Usage: h.cfg.Usage})
	if sid != "" {
		h.sessions[sessionKey(name, sid)] = &httpSession{s: s, last: time.Now()}
	}
	return s
}

// bindSession remembers the session the server assigned an id to, so later
// requests keep its client name and pending requests.
func (h *HTTPProxy) bindSession(name, sid string, s *Session) {
	h.mu.Lock()
	defer h.mu.Unlock()
	k := sessionKey(name, sid)
	if _, ok := h.sessions[k]; !ok {
		h.sessions[k] = &httpSession{s: s, last: time.Now()}
	}
}

func (h *HTTPProxy) dropSession(name, sid string) {
	if sid == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.sessions, sessionKey(name, sid))
}

func (h *HTTPProxy) sweepLocked() {
	if time.Since(h.lastSweep) < time.Minute {
		return
	}
	h.lastSweep = time.Now()
	for k, e := range h.sessions {
		if time.Since(e.last) > sessionIdleTTL {
			delete(h.sessions, k)
		}
	}
}

// ---- helpers ----

var hopHeaders = map[string]bool{
	"Connection": true, "Proxy-Connection": true, "Keep-Alive": true, "Proxy-Authenticate": true,
	"Proxy-Authorization": true, "Te": true, "Trailer": true, "Transfer-Encoding": true, "Upgrade": true,
	"Host": true,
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

// IsLocalRequest reports whether r names a loopback host and, if it comes
// from a browser page, a loopback origin. This stops DNS rebinding and
// cross-site requests from web pages.
func IsLocalRequest(r *http.Request) bool {
	return isLoopbackHost(r.Host) && allowedOrigin(r.Header.Get("Origin"))
}

func isLoopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func allowedOrigin(origin string) bool {
	if origin == "" {
		return true // not a browser
	}
	u, err := url.Parse(origin)
	return err == nil && isLoopbackHost(u.Host)
}
