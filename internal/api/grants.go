// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/approval"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
	"github.com/Andrej997/local-ai-monitor/pkg/ext"
)

// Grant is a remembered approval as the UI sees it.
type Grant struct {
	ID       string     `json:"id"`
	State    string     `json:"state"` // active | revoked | expired
	Created  time.Time  `json:"created"`
	Expires  time.Time  `json:"expires"`
	Revoked  *time.Time `json:"revoked,omitempty"`
	Kind     string     `json:"kind"`
	Server   string     `json:"server,omitempty"`
	Tool     string     `json:"tool,omitempty"`
	Resource string     `json:"resource,omitempty"`
	Provider string     `json:"provider,omitempty"`
	Model    string     `json:"model,omitempty"`
	Rule     string     `json:"rule"`
	Session  string     `json:"session,omitempty"`
	Path     string     `json:"path,omitempty"`
	By       string     `json:"by,omitempty"`
	Source   string     `json:"source,omitempty"`
	Uses     int64      `json:"uses"`
	LastUsed *time.Time `json:"last_used,omitempty"`
}

func grantJSON(g sqlite.Grant, now time.Time) Grant {
	out := Grant{ID: g.ID, State: "active", Created: g.Created, Expires: g.Expires, Kind: g.Kind,
		Server: g.Server, Tool: g.Tool, Resource: g.Resource, Provider: g.Provider, Model: g.Model,
		Rule: g.Rule, Session: g.SessionID, Path: g.Path, By: g.CreatedBy, Source: g.Source, Uses: g.Uses}
	switch {
	case !g.Revoked.IsZero():
		r := g.Revoked
		out.Revoked, out.State = &r, "revoked"
	case !g.Expires.After(now):
		out.State = "expired"
	}
	if !g.LastUsed.IsZero() {
		l := g.LastUsed
		out.LastUsed = &l
	}
	return out
}

// remember is the optional scope sent with an approval or a new grant.
type remember struct {
	Session bool   `json:"session"`
	For     string `json:"for"`  // Go duration, e.g. "1h"; empty with session: the session limit
	Path    string `json:"path"` // optional folder
}

func (m remember) scope() (approval.Scope, error) {
	sc := approval.Scope{Session: m.Session, Path: strings.TrimSpace(m.Path)}
	if m.For != "" {
		d, err := time.ParseDuration(m.For)
		if err != nil {
			return sc, errors.New(`"for" must be a duration such as "15m" or "1h"`)
		}
		sc.For = d
	}
	if !sc.Session && sc.For == 0 {
		return sc, errors.New(`give "session": true, a duration in "for", or both`)
	}
	return sc, nil
}

// changeAllowed applies the checks every state change in the API makes:
// the process token (which only the UI can read), a browser Origin and a
// JSON body (so a form on another site cannot send one).
func (s *Server) changeAllowed(w http.ResponseWriter, r *http.Request) bool {
	tok := r.Header.Get("X-Monitor-Token")
	if s.Token == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(s.Token)) != 1 {
		writeError(w, http.StatusForbidden, "missing or wrong X-Monitor-Token (reload the web UI)")
		return false
	}
	if r.Header.Get("Origin") == "" {
		writeError(w, http.StatusForbidden, "changes are made in the web UI")
		return false
	}
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "expected application/json")
		return false
	}
	return true
}

// grants lists active grants and those that ended in the last day.
func (s *Server) grants(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	list, err := s.Store.Grants(r.Context(), now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]Grant, 0, len(list))
	for _, g := range list {
		out = append(out, grantJSON(g, now))
	}
	writeJSON(w, out)
}

// grantFromSpan remembers the approval of a recorded call, e.g. one that
// Claude Code asked about in its own prompt.
func (s *Server) grantFromSpan(w http.ResponseWriter, r *http.Request) {
	if !s.changeAllowed(w, r) {
		return
	}
	var body struct {
		SpanID string `json:"span_id"`
		remember
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	sc, err := body.scope()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sp, err := s.Store.Span(r.Context(), body.SpanID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if sp == nil {
		writeError(w, http.StatusNotFound, "no such call")
		return
	}
	if sp.PolicyAction != "ask" {
		writeError(w, http.StatusBadRequest, "only calls under an ask rule can be remembered")
		return
	}
	c := approval.GrantFor{Server: sp.Server, Tool: sp.Tool, Resource: sp.Resource, Provider: sp.Provider,
		Model: sp.Model, Rule: sp.PolicyRule, SessionID: sp.SessionID}
	switch {
	case strings.HasPrefix(sp.Kind, "llm."):
		c.Kind = "llm" // its session is the trace the LLM proxy asked in
	case sp.Kind == "mcp.resource":
		c.Kind = "resource"
	default:
		c.Kind = "tool"
	}
	s.createGrant(w, r, c, sc)
}

func (s *Server) createGrant(w http.ResponseWriter, r *http.Request, c approval.GrantFor, sc approval.Scope) {
	who := PrincipalFrom(r.Context())
	g, err := approval.NewGrant(c, sc, who.Name, "web", s.now())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.Store.CreateGrant(r.Context(), g); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.auditGrant(r, g, "created")
	writeJSON(w, grantJSON(*g, s.now()))
}

// revokeGrant ends a grant.
func (s *Server) revokeGrant(w http.ResponseWriter, r *http.Request) {
	if !s.changeAllowed(w, r) {
		return
	}
	id := r.PathValue("id")
	ok, err := s.Store.RevokeGrant(r.Context(), id, s.now())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	g, _ := s.Store.Grant(r.Context(), id)
	if g == nil {
		writeError(w, http.StatusNotFound, "no such grant")
		return
	}
	if !ok {
		writeError(w, http.StatusConflict, "this grant has already ended")
		return
	}
	s.auditGrant(r, g, "revoked")
	writeJSON(w, grantJSON(*g, s.now()))
}

func (s *Server) auditGrant(r *http.Request, g *sqlite.Grant, what string) {
	who := PrincipalFrom(r.Context())
	if s.Logf != nil {
		s.Logf("grant %s %s in the web UI by %s (rule %q, %s %s)", g.ID, what, who.Name, g.Rule, g.Server, g.Tool)
	}
	if s.Audit == nil {
		return
	}
	data := map[string]string{"grant": g.ID, "change": what, "rule": g.Rule, "kind": g.Kind,
		"expires": g.Expires.UTC().Format(time.RFC3339), "principal_name": who.Name}
	for k, v := range map[string]string{"server": g.Server, "tool": g.Tool, "resource": g.Resource,
		"provider": g.Provider, "model": g.Model, "session": g.SessionID, "path": g.Path} {
		if v != "" {
			data[k] = v
		}
	}
	s.Audit(ext.AuditEvent{Time: s.now(), Kind: ext.AuditApproval, Principal: who.ID, Data: data})
}
