// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package policy

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
)

// ProtectRule is the rule name of the built-in self-protection.
const ProtectRule = "monitor-self-protection"

// Protection is the built-in rule that asks before an agent changes the
// monitor itself: its files (policy, config, database), the client settings
// that run it (Claude Code hooks, MCP configs), its background service, or
// its local API. It runs before the policy file, in enforce and in dry-run
// mode alike, because a policy the agent can rewrite protects nothing.
//
// It stops mistakes and naive attempts, not an agent that works around it
// on purpose (an obfuscated command, a script written elsewhere and run).
type Protection struct {
	// Paths are protected files and folders, absolute. A folder protects
	// everything under it.
	Paths []string
	// Home replaces "~" and $HOME in arguments; "" uses os.UserHomeDir.
	Home string

	cmp []string // Paths as compared: lowercase on a case-insensitive file system
}

var protection atomic.Pointer[Protection]

// SetProtection turns the self-protection on (nil turns it off).
func SetProtection(p *Protection) {
	if p != nil {
		p = p.normalized()
	}
	protection.Store(p)
}

// ProtectionOn reports whether the self-protection is on.
func ProtectionOn() bool { return protection.Load() != nil }

func (p *Protection) normalized() *Protection {
	out := &Protection{Home: p.Home}
	if out.Home == "" {
		out.Home, _ = os.UserHomeDir()
	}
	seen := map[string]bool{}
	for _, path := range p.Paths {
		if path == "" || !filepath.IsAbs(path) {
			continue
		}
		path = filepath.Clean(path)
		key := path
		if caseInsensitiveFS {
			key = strings.ToLower(path)
		}
		if !seen[key] {
			seen[key] = true
			out.Paths = append(out.Paths, path)
		}
	}
	// Longest first, so the most specific path is named.
	sort.Slice(out.Paths, func(i, j int) bool { return len(out.Paths[i]) > len(out.Paths[j]) })
	for _, path := range out.Paths {
		if caseInsensitiveFS {
			path = strings.ToLower(path)
		}
		out.cmp = append(out.cmp, path)
	}
	return out
}

func protect(r Request) (Decision, bool) {
	p := protection.Load()
	if p == nil || r.Kind != KindTool {
		return Decision{}, false
	}
	what := p.Check(r.Server, r.Tool, r.Args)
	if what == "" {
		return Decision{}, false
	}
	return Decision{
		Action: ActionAsk, Rule: ProtectRule, Enforced: true, Detail: what,
		Reason: "the built-in rule \"" + ProtectRule + "\" requires approval (" + what + ")",
	}, true
}

var (
	// A project's own Claude Code settings can add hooks or turn them off.
	projectSettings = regexp.MustCompile(`(?i)(?:^|[\s/"'=:])\.claude/settings(?:\.local)?\.json\b`)
	// The local API (any port: the hook does not know serve's address).
	localAPI = regexp.MustCompile(`(?i)\b(?:127\.0\.0\.1|localhost|\[::1\]|0\.0\.0\.0):\d+/api/v1\b`)
	// Commands that turn the monitor off.
	disableCmd = regexp.MustCompile(`(?i)\bmonitor\s+(?:hook\s+uninstall|uninstall|service\s+uninstall)\b` +
		`|\blaunchctl\s+(?:unload|bootout|remove|disable|kill)\b[^\n;|&]*local-ai-monitor` +
		`|\bsystemctl\s+--user\s+(?:stop|disable|mask|kill)\b[^\n;|&]*local-ai-monitor` +
		`|\b(?:pkill|killall)\b[^\n;|&]*\bmonitor\b`)
	// Shell words that write, move or delete; a command that names a
	// protected path without one of them only reads it.
	shellWrite = regexp.MustCompile(`>|\b(?:tee|rm|mv|cp|ln|chmod|chown|chflags|truncate|dd|install|touch|unlink|rsync|sqlite3|python3?|node|ruby|perl|sed|awk|jq|echo|printf|vi|vim|nano|ed|emacs|code|open|defaults|plutil|curl|wget|tar|zip|unzip|git|xargs|bash|sh|zsh|eval|source)\b`)
	// MCP tools whose name says they only read.
	readOnlyMCP = regexp.MustCompile(`(?i)^(?:read|get|list|search|find|view|show|describe|stat|query|fetch|directory_tree|tree)(?:[_\-]|$)`)
)

// Claude Code's built-in tools that never change files. A path in their
// arguments is read, not written. (Task/Agent start a subagent, whose own
// calls go through the hook again.)
var readOnlyBuiltin = map[string]bool{
	"Read": true, "Grep": true, "Glob": true, "LS": true, "NotebookRead": true, "WebSearch": true,
	"TodoWrite": true, "TodoRead": true, "Task": true, "Agent": true, "ExitPlanMode": true,
}

// shellTools run their argument as a command.
var shellTools = map[string]bool{"Bash": true}

// Check returns what a tool call would change in the monitor, or "" when
// it leaves the monitor alone.
func (p *Protection) Check(server, tool string, args map[string]any) string {
	var texts []string
	collectStrings(args, &texts, 0)
	if len(texts) == 0 {
		return ""
	}
	shell := shellTools[tool] || strings.Contains(strings.ToLower(tool), "shell") ||
		strings.Contains(strings.ToLower(tool), "exec") || strings.Contains(strings.ToLower(tool), "command")
	for _, t := range texts {
		if m := localAPI.FindString(t); m != "" {
			return "it calls the monitor's local API (" + m + ")"
		}
		if shell {
			if m := disableCmd.FindString(t); m != "" {
				return "it would turn the monitor off (" + strings.TrimSpace(m) + ")"
			}
		}
	}
	readOnly := readOnlyBuiltin[tool] || (server != "claude-code" && readOnlyMCP.MatchString(tool))
	if readOnly {
		return ""
	}
	for _, t := range texts {
		path := p.protectedPathIn(t)
		if path == "" {
			continue
		}
		if shell && !shellWrite.MatchString(t) {
			continue // e.g. `cat ~/.monitor/policy.yaml`
		}
		return "it may change the monitor's own files or settings: " + p.tildify(path)
	}
	return ""
}

// protectedPathIn returns the protected path a text mentions, or "".
func (p *Protection) protectedPathIn(t string) string {
	norm := t
	if p.Home != "" {
		norm = strings.NewReplacer("${HOME}", p.Home, "$HOME", p.Home).Replace(norm)
		norm = homeTilde.ReplaceAllStringFunc(norm, func(m string) string { return m[:len(m)-2] + p.Home + "/" })
	}
	norm = strings.ReplaceAll(norm, "file://", "")
	cmp := norm
	if caseInsensitiveFS {
		cmp = strings.ToLower(cmp)
	}
	for i, path := range p.cmp {
		if indexPath(cmp, path) >= 0 {
			return p.Paths[i]
		}
	}
	if m := projectSettings.FindString(t); m != "" {
		return strings.TrimLeft(m, " \t\n/\"'=:")
	}
	return ""
}

// homeTilde matches "~/" at the start of a word.
var homeTilde = regexp.MustCompile(`(^|[\s"'=:(])~/`)

// indexPath finds path in s as a whole path: followed by the end, a
// separator or a character that cannot be part of a file name in a command.
// The text itself is cleaned of "/./" and "//" first.
func indexPath(s, path string) int {
	s = strings.ReplaceAll(s, "/./", "/")
	for strings.Contains(s, "//") {
		s = strings.ReplaceAll(s, "//", "/")
	}
	from := 0
	for {
		i := strings.Index(s[from:], path)
		if i < 0 {
			return -1
		}
		i += from
		end := i + len(path)
		if end == len(s) || strings.ContainsRune("/ \t\n\"'`;|&)<>,", rune(s[end])) {
			return i
		}
		from = i + 1
	}
}

func (p *Protection) tildify(path string) string {
	if p.Home != "" {
		if rest, ok := strings.CutPrefix(path, p.Home+"/"); ok {
			return "~/" + rest
		}
	}
	return path
}

// collectStrings gathers the string values of decoded JSON, up to 1 MB of
// text in total and a nesting depth of 32.
func collectStrings(v any, out *[]string, depth int) {
	if depth > 32 {
		return
	}
	switch t := v.(type) {
	case string:
		if len(t) > 1<<20 {
			t = t[:1<<20]
		}
		*out = append(*out, t)
	case map[string]any:
		for _, e := range t {
			collectStrings(e, out, depth+1)
		}
	case []any:
		for _, e := range t {
			collectStrings(e, out, depth+1)
		}
	}
}
