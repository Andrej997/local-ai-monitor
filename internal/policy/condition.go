// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package policy

import (
	"encoding/json"
	"net/url"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// Condition tests one argument of a tool call: `{arg: path, not_path_under: "~/projects"}`.
type Condition struct {
	Arg   string // dot path into the arguments, e.g. "options.path"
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
}

// macOS and Windows file systems are case-insensitive by default, so
// "/ETC/passwd" must count as being under "/etc".
var caseInsensitiveFS = runtime.GOOS == "darwin" || runtime.GOOS == "windows"

func (c Condition) negated() bool { return strings.HasPrefix(c.Op, "not_") }

// eval returns whether the condition holds and whether that answer is known.
// A missing argument is known: positive ops fail and negated ops hold.
// A relative or ~ path is unknown, because only the server knows what it resolves to.
func (c Condition) eval(args map[string]any) (holds, known bool) {
	v, ok := lookupArg(args, c.Arg)
	if !ok {
		return c.negated(), true
	}
	pos, known := c.positive(v)
	if !known {
		return false, false
	}
	if c.negated() {
		return !pos, true
	}
	return pos, true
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
