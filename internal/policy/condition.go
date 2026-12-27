// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package policy

import (
	"encoding/json"
	"net/url"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"

	"github.com/Andrej997/local-ai-monitor/internal/redact"
)

// Condition tests one argument of a tool call: `{arg: path, not_path_under: "~/projects"}`.
// contains_secret may leave out arg to test every argument: `{contains_secret: true}`.
// after_injection tests the session, not the arguments: `{after_injection: true}`.
type Condition struct {
	Arg   string // dot path into the arguments, e.g. "options.path"; "" for all of them
	Op    string
	Value string
	re    *regexp.Regexp
}

var knownOps = map[string]bool{
	"equals": true, "not_equals": true,
	"prefix": true, "not_prefix": true,
	"contains": true, "not_contains": true,
	"regex": true, "not_regex": true,
	"path_under": true, "not_path_under": true,
	"contains_secret": true, "not_contains_secret": true,
	"after_injection": true, "not_after_injection": true,
}

// flagOps take only the value true, and need no arg (contains_secret may have one).
var flagOps = map[string]bool{"contains_secret": true, "after_injection": true}

// macOS and Windows file systems are case-insensitive by default, so
// "/ETC/passwd" must count as being under "/etc".
var caseInsensitiveFS = runtime.GOOS == "darwin" || runtime.GOOS == "windows"

func (c Condition) negated() bool { return strings.HasPrefix(c.Op, "not_") }

// sessionOnly reports whether the condition looks at the session rather than the arguments.
func (c Condition) sessionOnly() bool { return strings.TrimPrefix(c.Op, "not_") == "after_injection" }

// eval returns whether the condition holds and whether that answer is known.
// A missing argument is known: positive ops fail and negated ops hold.
// A relative or ~ path is unknown, because only the server knows what it resolves to.
func (c Condition) eval(args map[string]any) (holds, known bool) {
	holds, known, _ = c.evalNote(Request{Args: args})
	return holds, known
}

// evalNote is eval, plus a note for the decision's reason when the
// condition found something (the kinds of secrets).
func (c Condition) evalNote(r Request) (holds, known bool, note string) {
	args := r.Args
	if c.sessionOnly() {
		if r.InjectionSeen && !c.negated() {
			note = "a tool result in this session looked like a prompt injection"
		}
		return r.InjectionSeen != c.negated(), true, note
	}
	if strings.TrimPrefix(c.Op, "not_") == "contains_secret" {
		var v any = args
		ok := true
		if c.Arg != "" {
			v, ok = lookupArgValue(args, c.Arg)
		}
		var kinds []string
		if ok {
			kinds = redact.SecretsIn(v)
			if r.Redacted {
				kinds = mergeKinds(kinds, redact.SecretMarks(v))
			}
		}
		if len(kinds) > 0 {
			note = "the arguments contain a secret: " + strings.Join(kinds, ", ")
		}
		if c.negated() {
			return len(kinds) == 0, true, ""
		}
		return len(kinds) > 0, true, note
	}
	v, ok := lookupArg(args, c.Arg)
	if !ok {
		return c.negated(), true, ""
	}
	pos, known := c.positive(v)
	if !known {
		return false, false, ""
	}
	if c.negated() {
		return !pos, true, ""
	}
	return pos, true, ""
}

func (c Condition) positive(v string) (bool, bool) {
	switch strings.TrimPrefix(c.Op, "not_") {
	case "equals":
		return v == c.Value, true
	case "prefix":
		return strings.HasPrefix(v, c.Value), true
	case "contains":
		return strings.Contains(v, c.Value), true
	case "regex":
		return c.re.MatchString(v), true
	case "path_under":
		return pathUnder(v, c.Value)
	}
	return false, false
}

// pathUnder reports whether p is base or inside it, after cleaning "..".
// base is already absolute and clean.
func pathUnder(p, base string) (under, known bool) {
	if strings.HasPrefix(p, "file://") {
		u, err := url.Parse(p)
		if err != nil {
			return false, false
		}
		p = u.Path
	}
	if !filepath.IsAbs(p) {
		return false, false
	}
	p = filepath.Clean(p)
	if caseInsensitiveFS {
		p, base = strings.ToLower(p), strings.ToLower(base)
	}
	if base == string(filepath.Separator) {
		return true, true
	}
	return p == base || strings.HasPrefix(p, base+string(filepath.Separator)), true
}

func mergeKinds(a, b []string) []string {
	if len(b) == 0 {
		return a
	}
	seen := map[string]bool{}
	var out []string
	for _, k := range append(a, b...) {
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// lookupArgValue follows a dot path into args and returns the value as is.
func lookupArgValue(args map[string]any, path string) (any, bool) {
	var cur any = args
	for _, part := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = m[part]
		if !ok || cur == nil {
			return nil, false
		}
	}
	return cur, true
}

// lookupArg follows a dot path into args and returns the value as a string.
// Non-string values are returned as JSON. null counts as missing.
func lookupArg(args map[string]any, path string) (string, bool) {
	var cur any = args
	for _, part := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		cur, ok = m[part]
		if !ok || cur == nil {
			return "", false
		}
	}
	if s, ok := cur.(string); ok {
		return s, true
	}
	b, err := json.Marshal(cur)
	if err != nil {
		return "", false
	}
	return string(b), true
}
