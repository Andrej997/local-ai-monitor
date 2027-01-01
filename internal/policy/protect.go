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
	// Secrets are files that an agent should not even read, such as the
	// Telegram bot token: any call that names one is asked about.
	Secrets []string
	// Home replaces "~" and $HOME in arguments; "" uses os.UserHomeDir.
	Home string

	cmp    []string // Paths as compared: lowercase on a case-insensitive file system
	secret []string // Secrets as compared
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
	out.Paths, out.cmp = cleanPaths(p.Paths)
	out.Secrets, out.secret = cleanPaths(p.Secrets)
	return out
}

// cleanPaths keeps the absolute paths, once each, longest first (so the
// most specific path is named), and returns them as compared too.
func cleanPaths(in []string) (paths, cmp []string) {
	seen := map[string]bool{}
	for _, path := range in {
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
			paths = append(paths, path)
		}
	}
	sort.Slice(paths, func(i, j int) bool { return len(paths[i]) > len(paths[j]) })
	for _, path := range paths {
		if caseInsensitiveFS {
			path = strings.ToLower(path)
		}
		cmp = append(cmp, path)
	}
	return paths, cmp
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
	// Commands that approve calls on the developer's behalf. Denying,
	// listing and revoking only take permissions away.
	approveCmd = regexp.MustCompile(`(?i)\bmonitor\s+(?:approve|grant\s+add)\b`)
	// A command that writes learned rules into the policy file.
	policyWriteCmd = regexp.MustCompile(`(?i)\bmonitor\s+policy\s+suggest\b[^\n;|&]*--write\b`)
	// Commands that pair a Telegram chat (whoever holds it approves calls)
	// or disconnect it.
	telegramCmd = regexp.MustCompile(`(?i)\bmonitor\s+telegram\s+(?:setup|off|self-protection\s+on)\b|\bmonitor\s+hook\s+ask\s+(?:claude|web)\b`)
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
			if m := approveCmd.FindString(t); m != "" {
				return "it would approve calls on the developer's behalf (" + strings.TrimSpace(m) + ")"
			}
			if m := policyWriteCmd.FindString(t); m != "" {
				return "it would change the policy (" + strings.TrimSpace(m) + ")"
			}
			if m := telegramCmd.FindString(t); m != "" {
				return "it would change where approvals are answered (" + strings.TrimSpace(m) + ")"
			}
		}
		if path := p.secretIn(t); path != "" {
			return "it would read a secret of the monitor: " + p.tildify(path)
		}
	}
	readOnly := readOnlyBuiltin[tool] || (server != "claude-code" && readOnlyMCP.MatchString(tool))
	if readOnly {
		return ""
	}
	for _, t := range texts {
		if shell {
			t = dropCopiesOut(p, t)
		}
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

// shellSegment splits a command at ;, &, |, && , || and newlines.
var shellSegment = regexp.MustCompile(`&&|\|\||[;&|\n]`)

// dropCopiesOut removes from a shell command the plain `cp` commands that
// only copy out of protected paths, such as a backup of policy.yaml, so
// that they alone do not count as a write. A segment is dropped only when
// it is `cp` with flags and at least two plain arguments, no quotes,
// variables, substitutions, redirections or -t/--target-directory, and its
// last argument (the destination) is not protected. Everything else in the
// command is still checked as before.
func dropCopiesOut(p *Protection, cmd string) string {
	segs := shellSegment.Split(cmd, -1)
	kept := segs[:0]
	for _, seg := range segs {
		if !isCopyOut(p, seg) {
			kept = append(kept, seg)
		}
	}
	return strings.Join(kept, "\n")
}

func isCopyOut(p *Protection, seg string) bool {
	if strings.ContainsAny(seg, "\"'`$<>\\*?[{") {
		return false
	}
	f := strings.Fields(seg)
	if len(f) < 3 || f[0] != "cp" {
		return false
	}
	var plain []string
	for _, a := range f[1:] {
		if strings.HasPrefix(a, "-") {
			if strings.HasPrefix(a, "--target") || (!strings.HasPrefix(a, "--") && strings.Contains(a, "t")) {
				return false
			}
			continue
		}
		plain = append(plain, a)
	}
	if len(plain) < 2 {
		return false
	}
	return p.protectedPathIn(plain[len(plain)-1]) == ""
}

// protectedPathIn returns the protected path a text mentions, or "".
func (p *Protection) protectedPathIn(t string) string {
	cmp := p.normText(t)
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

// secretIn returns the secret file a text mentions, or "".
func (p *Protection) secretIn(t string) string {
	if len(p.secret) == 0 {
		return ""
	}
	cmp := p.normText(t)
	for i, path := range p.secret {
		if indexPath(cmp, path) >= 0 {
			return p.Secrets[i]
		}
	}
	return ""
}

// normText expands ~ and $HOME in a text and lowercases it on a
// case-insensitive file system, for comparing with paths.
func (p *Protection) normText(t string) string {
	norm := t
	if p.Home != "" {
		norm = strings.NewReplacer("${HOME}", p.Home, "$HOME", p.Home).Replace(norm)
		norm = homeTilde.ReplaceAllStringFunc(norm, func(m string) string { return m[:len(m)-2] + p.Home + "/" })
	}
	norm = strings.ReplaceAll(norm, "file://", "")
	if caseInsensitiveFS {
		norm = strings.ToLower(norm)
	}
	return norm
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
