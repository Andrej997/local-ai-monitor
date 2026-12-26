// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package otlp exports recorded spans to an OpenTelemetry collector over
// OTLP/HTTP (JSON encoding), so request paths can be viewed in Jaeger,
// Grafana Tempo, Honeycomb, Langfuse and similar tools.
//
// Spans are written by several processes (`monitor wrap` for each MCP
// server), so `monitor serve` exports from the database: it follows the row
// ids with a cursor kept in the database, and waits a few seconds after a
// span is written so the correlation linker can attach it to its trace
// first. Attribute names follow the OpenTelemetry GenAI and MCP semantic
// conventions where they exist, and use a monitor.* prefix otherwise.
//
// Captured content is never exported: it stays on this machine.
package otlp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

// Source is the part of the store the exporter needs.
type Source interface {
	After(ctx context.Context, after int64, limit int) ([]sqlite.Row, error)
	MaxID(ctx context.Context) (int64, error)
	GetMeta(ctx context.Context, key string) (string, error)
	SetMeta(ctx context.Context, key, value string) error
}

// Exporter sends spans to an OTLP/HTTP endpoint.
type Exporter struct {
	Endpoint string            // collector base URL, e.g. http://localhost:4318
	Headers  map[string]string // e.g. an API key for a hosted backend
	Source   Source
	Version  string // service.version
	Logf     func(string, ...any)
	Client   *http.Client
	// Settle is how long after its end a span is held back so the linker can
	// set its trace first (default 5s).
	Settle time.Duration
	Now    func() time.Time

	lastErr time.Time
}

const batchSize = 512

// URL returns the traces endpoint for a collector base URL. A URL that
// already ends in /v1/traces is used as is.
func URL(endpoint string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("%q is not an http(s) URL", endpoint)
	}
	if !strings.HasSuffix(u.Path, "/v1/traces") {
		u.Path = strings.TrimSuffix(u.Path, "/") + "/v1/traces"
	}
	return u.String(), nil
}

func (e *Exporter) cursorKey() string { return "otlp_cursor:" + e.Endpoint }

func (e *Exporter) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Exporter) logf(f string, a ...any) {
	if e.Logf != nil {
		e.Logf(f, a...)
	}
}

// Run exports until ctx is done. On first use of an endpoint it starts from
// the newest span: history is not replayed into a new collector.
func (e *Exporter) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	backoff := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if backoff > 0 {
			backoff--
			continue
		}
		if _, err := e.Once(ctx); err != nil && ctx.Err() == nil {
			if time.Since(e.lastErr) > time.Minute {
				e.logf("OTLP export to %s: %v (will retry)", e.Endpoint, err)
				e.lastErr = time.Now()
			}
			backoff = 5
		}
	}
}

// Once exports what is ready and returns how many spans were sent.
func (e *Exporter) Once(ctx context.Context) (int, error) {
	target, err := URL(e.Endpoint)
	if err != nil {
		return 0, err
	}
	cur, err := e.cursor(ctx)
	if err != nil {
		return 0, err
	}
	settle := e.Settle
	if settle == 0 {
		settle = 5 * time.Second
	}
	cutoff := e.now().Add(-settle)
	sent := 0
	for {
		rows, err := e.Source.After(ctx, cur, batchSize)
		if err != nil {
			return sent, err
		}
		ready := rows[:0:0]
		for _, r := range rows {
			if r.Start.Add(r.Duration).After(cutoff) {
				break // keep the cursor monotonic: stop at the first unsettled span
			}
			ready = append(ready, r)
		}
		if len(ready) == 0 {
			return sent, nil
		}
		if err := e.post(ctx, target, ready); err != nil {
			return sent, err
		}
		cur = ready[len(ready)-1].ID
		if err := e.Source.SetMeta(ctx, e.cursorKey(), strconv.FormatInt(cur, 10)); err != nil {
			return sent, err
		}
		sent += len(ready)
		if len(ready) < len(rows) || len(rows) < batchSize {
			return sent, nil
		}
	}
}

func (e *Exporter) cursor(ctx context.Context) (int64, error) {
	v, err := e.Source.GetMeta(ctx, e.cursorKey())
	if err != nil {
		return 0, err
	}
	if v != "" {
		return strconv.ParseInt(v, 10, 64)
	}
	id, err := e.Source.MaxID(ctx)
	if err != nil {
		return 0, err
	}
	return id, e.Source.SetMeta(ctx, e.cursorKey(), strconv.FormatInt(id, 10))
}

func (e *Exporter) post(ctx context.Context, target string, rows []sqlite.Row) error {
	body, err := json.Marshal(Encode(rows, e.Version))
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "monitor/"+e.Version)
	for k, v := range e.Headers {
		req.Header.Set(k, v)
	}
	if e.Client == nil {
		e.Client = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := e.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("collector answered HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

// ---- encoding (OTLP JSON: protobuf JSON mapping of ExportTraceServiceRequest) ----

type kv struct {
	Key   string `json:"key"`
	Value any    `json:"value"`
}

func str(k, v string) kv { return kv{k, map[string]string{"stringValue": v}} }
func num(k string, v int64) kv {
	return kv{k, map[string]string{"intValue": strconv.FormatInt(v, 10)}}
}
func boolean(k string, v bool) kv { return kv{k, map[string]bool{"boolValue": v}} }
func strs(k string, v ...string) kv {
	vals := make([]map[string]string, len(v))
	for i, s := range v {
		vals[i] = map[string]string{"stringValue": s}
	}
	return kv{k, map[string]any{"arrayValue": map[string]any{"values": vals}}}
}

// Span kinds and status codes from the OTLP protocol.
const (
	kindInternal = 1
	kindClient   = 3
	statusUnset  = 0
	statusError  = 2
)

// Encode builds an ExportTraceServiceRequest for rows.
func Encode(rows []sqlite.Row, version string) map[string]any {
	spans := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		spans = append(spans, encodeSpan(r))
	}
	return map[string]any{
		"resourceSpans": []any{map[string]any{
			"resource": map[string]any{"attributes": []kv{
				str("service.name", "mcp-monitor"),
				str("service.version", version),
				str("telemetry.sdk.name", "local-ai-monitor"),
			}},
			"scopeSpans": []any{map[string]any{
				"scope": map[string]string{"name": "local-ai-monitor", "version": version},
				"spans": spans,
			}},
		}},
	}
}

func encodeSpan(r sqlite.Row) map[string]any {
	llm := strings.HasPrefix(r.Kind, "llm.")
	attrs := []kv{
		str("monitor.kind", r.Kind),
		str("monitor.status", statusText(r)),
	}
	if r.LinkKind != "" {
		attrs = append(attrs, str("monitor.link_kind", r.LinkKind))
	}
	if r.ClientName != "" {
		attrs = append(attrs, str("monitor.client.name", r.ClientName))
	}
	if r.PolicyAction != "" {
		attrs = append(attrs, str("monitor.policy.action", r.PolicyAction), boolean("monitor.policy.enforced", r.PolicyEnforced))
		if r.PolicyRule != "" {
			attrs = append(attrs, str("monitor.policy.rule", r.PolicyRule))
		}
	}
	if a := r.Attrs["approval"]; a != "" {
		attrs = append(attrs, str("monitor.approval", a))
	}

	var name string
	kind := kindInternal
	if llm {
		kind = kindClient
		op := "chat"
		if r.Kind != "llm.chat" {
			op = "generate_content"
		}
		name = op + " " + r.Model
		attrs = append(attrs,
			str("gen_ai.operation.name", op),
			str("gen_ai.provider.name", r.Provider),
			str("gen_ai.system", r.Provider), // older name, still read by many backends
			str("gen_ai.request.model", r.Model),
			str("url.path", r.Method),
			// Input tokens here include cached ones, as the conventions define.
			num("gen_ai.usage.input_tokens", r.InputTokens+r.CacheReadTokens+r.CacheWriteTokens),
			num("gen_ai.usage.output_tokens", r.OutputTokens),
		)
		if r.CacheReadTokens > 0 {
			attrs = append(attrs, num("gen_ai.usage.cache_read.input_tokens", r.CacheReadTokens))
		}
		if r.CacheWriteTokens > 0 {
			attrs = append(attrs, num("gen_ai.usage.cache_creation.input_tokens", r.CacheWriteTokens))
		}
		if v := r.Attrs["stop_reason"]; v != "" {
			attrs = append(attrs, strs("gen_ai.response.finish_reasons", v))
		}
		if v := r.Attrs["response_id"]; v != "" {
			attrs = append(attrs, str("gen_ai.response.id", v))
		}
		if v := r.Attrs["http_status"]; v != "" {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				attrs = append(attrs, num("http.response.status_code", n))
			}
		}
		if v := r.Attrs["tool_calls"]; v != "" {
			var calls []event.ToolCall
			if json.Unmarshal([]byte(v), &calls) == nil && len(calls) > 0 {
				names := make([]string, len(calls))
				for i, c := range calls {
					names[i] = c.Name
				}
				attrs = append(attrs, strs("monitor.tool_calls", names...))
			}
		}
	} else {
		attrs = append(attrs,
			str("mcp.method.name", r.Method),
			str("mcp.session.id", r.SessionID),
			str("monitor.mcp.server", r.Server),
		)
		name = r.Method
		switch {
		case r.Tool != "":
			name = "tools/call " + r.Tool
			attrs = append(attrs,
				str("gen_ai.operation.name", "execute_tool"),
				str("gen_ai.tool.name", r.Tool),
			)
			if id := r.Attrs["tool_use_id"]; id != "" {
				attrs = append(attrs, str("gen_ai.tool.call.id", id))
			}
		case r.Resource != "":
			name = "resources/read " + r.Resource
			attrs = append(attrs, str("mcp.resource.uri", r.Resource))
		}
		if r.ArgsHash != "" {
			attrs = append(attrs, str("monitor.args_hash", r.ArgsHash))
		}
	}

	status := map[string]any{"code": statusUnset}
	switch r.Status {
	case event.StatusBlocked:
		status = map[string]any{"code": statusError, "message": "blocked by policy: " + r.Error}
		attrs = append(attrs, str("error.type", "blocked_by_policy"))
	case event.StatusError:
		status = map[string]any{"code": statusError, "message": r.Error}
		attrs = append(attrs, str("error.type", "error"))
	}

	sp := map[string]any{
		"traceId":           traceID(r.TraceID),
		"spanId":            spanID(r.SpanID),
		"name":              name,
		"kind":              kind,
		"startTimeUnixNano": strconv.FormatInt(r.Start.UnixNano(), 10),
		"endTimeUnixNano":   strconv.FormatInt(r.Start.Add(r.Duration).UnixNano(), 10),
		"attributes":        attrs,
		"status":            status,
	}
	if p := r.ParentID; p != "" && isHex(p, 16) {
		sp["parentSpanId"] = strings.ToLower(p)
	}
	return sp
}

func statusText(r sqlite.Row) string {
	switch {
	case r.Status == event.StatusBlocked:
		return "blocked"
	case r.PolicyAction == "deny" && !r.PolicyEnforced:
		return "would-block"
	}
	return r.Status
}

// traceID maps a stored trace id to 16 bytes of hex. LLM traces already
// are; MCP session ids (8 bytes) and explicit X-Monitor-Trace values are
// hashed, which is stable, so every span of the trace maps the same way.
func traceID(id string) string {
	if isHex(id, 32) && strings.Trim(id, "0") != "" {
		return strings.ToLower(id)
	}
	sum := sha256.Sum256([]byte("trace:" + id))
	return hex.EncodeToString(sum[:16])
}

func spanID(id string) string {
	if isHex(id, 16) && strings.Trim(id, "0") != "" {
		return strings.ToLower(id)
	}
	sum := sha256.Sum256([]byte("span:" + id))
	return hex.EncodeToString(sum[:8])
}

func isHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F') {
			return false
		}
	}
	return true
}
