// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package approval

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/policy"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

// Granted is the outcome of a call that matched a remembered approval
// (a grant) and went through without asking.
const Granted Outcome = "granted"

// Allowed reports whether an outcome lets the call run.
func Allowed(o Outcome) bool { return o == Approved || o == Granted }

// Grant limits. There is no "forever": a standing approval belongs in the
// policy file as an allow rule, where it can be read and reviewed.
const (
	MinGrant     = time.Minute
	MaxGrant     = 24 * time.Hour
	SessionGrant = 24 * time.Hour // how long a session grant lasts at most
)

// Scope says how far a grant reaches.
type Scope struct {
	Session bool          // only the session of the call it was made for
	For     time.Duration // how long; 0 with Session means SessionGrant
	Path    string        // optional: only calls whose paths are all under it
}

// Errors from NewGrant.
var (
	ErrProtected = errors.New("the monitor's self-protection cannot be remembered: approve those calls one at a time")
	ErrNoRule    = errors.New("only calls under an ask rule can be remembered")
)

// GrantFor is the call a grant is made for.
type GrantFor struct {
	Kind      string // tool | resource | llm
	Server    string
	Tool      string
	Resource  string
	Provider  string
	Model     string
	Rule      string
	SessionID string
}

// NewGrant checks a scope and builds the grant for one call. It refuses the
// self-protection rule: a grant there would let an agent change the monitor
// freely after one approval.
func NewGrant(c GrantFor, sc Scope, by, source string, now time.Time) (*sqlite.Grant, error) {
	if c.Rule == policy.ProtectRule {
		return nil, ErrProtected
	}
	if c.Rule == "" {
		return nil, ErrNoRule
	}
	switch c.Kind {
	case "tool", "resource", "llm":
	default:
		return nil, fmt.Errorf("unknown call kind %q", c.Kind)
	}
	d := sc.For
	if sc.Session {
		if c.SessionID == "" {
			return nil, errors.New("this call has no session to limit the grant to")
		}
		if d == 0 || d > SessionGrant {
			d = SessionGrant
		}
	}
	if d < MinGrant || d > MaxGrant {
		return nil, fmt.Errorf("a grant lasts from %s to %s, not %s", MinGrant, MaxGrant, d)
	}
	path := ""
	if sc.Path != "" {
		if c.Kind == "llm" {
			return nil, errors.New("an LLM call has no paths to limit the grant to")
		}
		if !filepath.IsAbs(sc.Path) {
			return nil, fmt.Errorf("the folder must be an absolute path, not %q", sc.Path)
		}
		path = filepath.Clean(sc.Path)
		if path == string(filepath.Separator) {
			return nil, errors.New("the folder cannot be the root directory: leave the folder out instead")
		}
	}
	g := &sqlite.Grant{
		ID: newID(), Created: now, Expires: now.Add(d),
		Kind: c.Kind, Server: c.Server, Tool: c.Tool, Resource: c.Resource, Provider: c.Provider, Model: c.Model,
		Rule: c.Rule, Path: path, CreatedBy: by, Source: source,
	}
	if sc.Session {
		g.SessionID = c.SessionID
	}
	return g, nil
}

// Granter finds remembered approvals. *Store is one.
type Granter interface {
	Grant(ctx context.Context, r Request) string
}

// Grant returns the id of an active grant that covers the request, or "".
// A match is counted as a use.
func (s *Store) Grant(ctx context.Context, r Request) string {
	if s == nil || s.St == nil {
		return ""
	}
	return MatchGrant(ctx, s.St, r, s.now(), s.logf)
}

// MatchGrant looks up an active grant for r in st.
func MatchGrant(ctx context.Context, st *sqlite.Store, r Request, now time.Time, logf func(string, ...any)) string {
	if st == nil || r.Rule == "" || r.Rule == policy.ProtectRule {
		return ""
	}
	list, err := st.ActiveGrants(ctx, r.Kind, r.Rule, r.Server, r.Tool, r.Resource, r.Provider, r.Model, now)
	if err != nil {
		if logf != nil {
			logf("look up remembered approvals: %v", err)
		}
		return ""
	}
	for _, g := range list {
		if g.SessionID != "" && g.SessionID != r.SessionID {
			continue
		}
		if g.Path != "" && !ArgsUnder(r.Args, g.Path) {
			continue
		}
		if err := st.UseGrant(ctx, g.ID, now); err != nil && logf != nil {
			logf("count a remembered approval: %v", err)
		}
		return g.ID
	}
	return ""
}

// ArgsUnder reports whether a call's arguments name at least one path and
// every path is under base. Arguments that carry a command or code are never
// under a folder: what they touch cannot be read from them.
func ArgsUnder(args any, base string) bool {
	var paths []string
	if !collectPaths(args, "", &paths, 0) || len(paths) == 0 {
		return false
	}
	for _, p := range paths {
		if !policy.PathUnder(p, base) {
			return false
		}
	}
	return true
}

// codeKeys hold something that runs.
var codeKeys = map[string]bool{"command": true, "cmd": true, "script": true, "code": true, "commands": true, "shell": true}

// isPathKey reports whether an argument name holds a file path.
func isPathKey(k string) bool {
	k = strings.ToLower(k)
	switch k {
	case "path", "paths", "file", "files", "filename", "dir", "directory", "folder", "source", "destination",
		"target", "uri", "src", "dest", "cwd", "root":
		return true
	}
	return strings.HasSuffix(k, "path") || strings.HasSuffix(k, "paths") || strings.HasSuffix(k, "_file") ||
		strings.HasSuffix(k, "_dir") || strings.HasSuffix(k, "_directory")
}

// collectPaths gathers string values under path keys. It returns false when
// the arguments carry a command or are too deep to read.
func collectPaths(v any, key string, out *[]string, depth int) bool {
	if depth > 16 {
		return false
	}
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			if codeKeys[strings.ToLower(k)] {
				if s, ok := e.(string); !ok || s != "" {
					return false
				}
			}
			if !collectPaths(e, k, out, depth+1) {
				return false
			}
		}
	case []any:
		for _, e := range t {
			if !collectPaths(e, key, out, depth+1) {
				return false
			}
		}
	case string:
		if key != "" && isPathKey(key) && t != "" {
			if key == "uri" && !strings.HasPrefix(t, "file://") {
				return false // a URI that is not a file: not a path under a folder
			}
			*out = append(*out, t)
		}
	}
	return true
}
