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
// repeats, repeats_failed, calls_per_minute_over and tokens_today_over
// test the session's earlier calls and the day's usage (history.go).
// contains_secret may leave out arg to test every argument: `{contains_secret: true}`.
// after_injection and tainted_by test the session, not the arguments:
// `{after_injection: true}`, `{tainted_by: secrets}`. sends_out, host_in
// and not_host_in test where the call sends data (flow.go).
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
	"tainted_by": true, "not_tainted_by": true,
	"sends_out": true, "not_sends_out": true,
	"host_in": true, "not_host_in": true,
	"repeats": true, "repeats_failed": true,
	"calls_per_minute_over": true, "tokens_today_over": true,
}

// flagOps take only the value true, and need no arg (contains_secret may have one).
var flagOps = map[string]bool{"contains_secret": true, "after_injection": true, "sends_out": true}

// noArgOps test the call or the session as a whole: they take no arg.
var noArgOps = map[string]bool{"after_injection": true, "tainted_by": true, "sends_out": true, "host_in": true,
	"repeats": true, "repeats_failed": true, "calls_per_minute_over": true, "tokens_today_over": true}

// taintKinds are the values of tainted_by.
var taintKinds = map[string]bool{TaintSecrets: true}

// macOS and Windows file systems are case-insensitive by default, so
// "/ETC/passwd" must count as being under "/etc".
var caseInsensitiveFS = runtime.GOOS == "darwin" || runtime.GOOS == "windows"

func (c Condition) negated() bool { return strings.HasPrefix(c.Op, "not_") }

// sessionOnly reports whether the condition looks at the session (or the
// day's usage) rather than the arguments. repeats compares the hash of the
// arguments, which is kept even when the arguments are not.
func (c Condition) sessionOnly() bool {
	base := strings.TrimPrefix(c.Op, "not_")
	return base == "after_injection" || base == "tainted_by" || historyOps[base] || tokenOps[base]
}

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
	if historyOps[c.Op] {
		holds, note = c.evalHistory(r)
		return holds, true, note
	}
	switch strings.TrimPrefix(c.Op, "not_") {
	case "after_injection":
		if r.InjectionSeen && !c.negated() {
			note = "a tool result in this session looked like a prompt injection"
		}
		return r.InjectionSeen != c.negated(), true, note
	case "tainted_by":
		if r.TaintSeen && !c.negated() {
			note = "secrets were read earlier in this session"
			if r.TaintSource != "" {
				note += " (" + r.TaintSource + ")"
			}
		}
		return r.TaintSeen != c.negated(), true, note
	case "sends_out":
		e := EgressOf(r.Server, r.Tool, args)
		if e.Out && !c.negated() {
			note = "it sends data out of the machine" + destNote(e)
		}
		return e.Out != c.negated(), true, note
	case "host_in":
		// Only calls that send out have a destination: for any other call
		// both host_in and not_host_in are false.
		e := EgressOf(r.Server, r.Tool, args)
		if !e.Out {
			return false, true, ""
		}
		allowed := hostList(c.Value)
		var outside []string
		for _, h := range e.Hosts {
			in := false
			for _, a := range allowed {
				in = in || hostMatch(a, h)
			}
			if !in {
				outside = append(outside, h)
			}
		}
		all := len(outside) == 0 && !e.Unknown
		if !c.negated() {
			return all, true, ""
		}
		switch {
		case len(outside) > 0:
			note = "it sends data to " + strings.Join(outside, ", ") + ", which is not in the list"
		case e.Unknown:
			note = "it sends data out and the destination cannot be read from the arguments"
		}
		return !all, true, note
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
			// Not "a secret: kind", which redaction takes for a secret and its value.
			note = "the arguments contain a secret (" + strings.Join(kinds, ", ") + ")"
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

func destNote(e Egress) string {
	switch {
	case len(e.Hosts) > 0 && e.Unknown:
		return ": " + strings.Join(e.Hosts, ", ") + " and an unknown destination"
	case len(e.Hosts) > 0:
		return ": " + strings.Join(e.Hosts, ", ")
	case e.Unknown:
		return " (destination unknown)"
	}
	return ""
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

// PathUnder reports whether p is an absolute path equal to or inside base,
// with the same rules as the path_under condition (".." cleaned, case
// ignored on macOS and Windows, file:// URLs read as paths). base must be
// absolute; relative or unreadable paths are never under it.
func PathUnder(p, base string) bool {
	if !filepath.IsAbs(base) {
		return false
	}
	under, known := pathUnder(p, filepath.Clean(base))
	return known && under
}
