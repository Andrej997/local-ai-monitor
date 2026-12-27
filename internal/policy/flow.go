// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package policy

import (
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Data flow: which calls bring secrets into a session (taint) and which
// send data out of the machine (egress). Together they catch "read the
// secret, then send it somewhere", even when what is sent does not look
// like a known key. Both are heuristics over the arguments: they see
// ordinary commands, not deliberately disguised ones.

// TaintWindow is how long a session stays tainted after secrets were read:
// what the model has read stays in its context.
const TaintWindow = 24 * time.Hour

// TaintSecrets is the one kind of taint so far: `tainted_by: secrets`.
const TaintSecrets = "secrets"

// ---- sources ----

// sensitiveNames are file names that hold credentials wherever they are.
var sensitiveNames = map[string]bool{
	".env": true, ".netrc": true, "_netrc": true, ".npmrc": true, ".pypirc": true, ".pgpass": true,
	".git-credentials": true, ".dockercfg": true, "credentials": true, "credentials.json": true,
	"id_rsa": true, "id_dsa": true, "id_ecdsa": true, "id_ed25519": true,
	"secrets.yaml": true, "secrets.yml": true, "secrets.json": true, "secrets.toml": true,
	"service-account.json": true, "keyfile.json": true,
}

// sensitiveExts are extensions of key and certificate stores.
var sensitiveExts = map[string]bool{".pem": true, ".key": true, ".p12": true, ".pfx": true, ".keystore": true, ".jks": true, ".ppk": true}

// sensitiveDirs are directories under the home directory that hold
// credentials; anything inside counts.
var sensitiveDirs = []string{
	".ssh", ".aws", ".gnupg", ".kube", ".azure", ".password-store",
	".config/gcloud", ".config/gh", ".docker", ".terraform.d", ".vault-token",
}

// envTemplates are .env variants that are examples, not secrets.
var envTemplates = []string{"example", "sample", "template", "dist", "defaults"}

// sensitivePath reports whether p names a credential file. home expands ~.
func sensitivePath(p, home string) bool {
	if p == "" {
		return false
	}
	if home != "" {
		switch {
		case p == "~" || strings.HasPrefix(p, "~/"):
			p = home + p[1:]
		case strings.HasPrefix(p, "$HOME/"):
			p = home + p[5:]
		case strings.HasPrefix(p, "${HOME}/"):
			p = home + p[7:]
		}
	}
	clean := filepath.ToSlash(filepath.Clean(p))
	base := strings.ToLower(filepath.Base(clean))
	if sensitiveNames[base] || sensitiveExts[filepath.Ext(base)] {
		return true
	}
	if strings.HasPrefix(base, ".env.") {
		rest := strings.TrimPrefix(base, ".env.")
		for _, t := range envTemplates {
			if rest == t {
				return false
			}
		}
		return true
	}
	if home != "" {
		h := filepath.ToSlash(filepath.Clean(home))
		for _, d := range sensitiveDirs {
			dir := h + "/" + d
			if clean == dir || strings.HasPrefix(clean, dir+"/") {
				return true
			}
		}
	}
	return false
}

// pathArgs are argument names that carry a file path.
var pathArgs = []string{"file_path", "path", "file", "filename", "notebook_path", "uri", "source", "src"}

// secretCommands read credentials without naming a file.
var secretCommands = regexp.MustCompile(`(?:^|[\s;&|(])(?:` +
	`printenv|env\s*(?:$|[;&|>])|export\s+-p|` +
	`security\s+find-(?:generic|internet)-password|` +
	`gh\s+auth\s+token|aws\s+configure\s+(?:get|export-credentials)|` +
	`gcloud\s+auth\s+(?:print-access-token|print-identity-token)|` +
	`az\s+account\s+get-access-token|op\s+(?:read|item\s+get)|pass\s+show|vault\s+(?:kv\s+get|read)` +
	`)`)

// shellWord splits a command into rough words: enough to find paths.
var shellWord = regexp.MustCompile(`[^\s'"<>|;&()=]+`)

// claudeCode is the server name of Claude Code's own tools.
const claudeCode = "claude-code"

// flowHome is the home directory for ~ in arguments; tests set it.
var flowHome = func() string { h, _ := os.UserHomeDir(); return h }

// SensitiveSource reports whether a call reads credentials, and from
// where: a credential file in a path argument or a shell command, or a
// command that prints secrets. "" means it does not.
func SensitiveSource(server, tool string, args map[string]any) string {
	if len(args) == 0 {
		return ""
	}
	home := flowHome()
	if server == claudeCode && tool == "Bash" {
		cmd, _ := args["command"].(string)
		if m := secretCommands.FindString(cmd); m != "" {
			return strings.TrimSpace(strings.Trim(m, ";&|( "))
		}
		for _, w := range shellWord.FindAllString(cmd, -1) {
			if strings.ContainsAny(w, "/.") && sensitivePath(w, home) {
				return homeRel(w, home)
			}
		}
		return ""
	}
	// Writing a file is not reading it.
	if server == claudeCode && (tool == "Write" || tool == "Edit" || tool == "MultiEdit" || tool == "NotebookEdit") {
		return ""
	}
	for _, k := range pathArgs {
		if v, ok := args[k].(string); ok {
			v = strings.TrimPrefix(v, "file://")
			if sensitivePath(v, home) {
				return homeRel(v, home)
			}
		}
	}
	return ""
}

func homeRel(p, home string) string {
	if home != "" {
		if rest, ok := strings.CutPrefix(p, home+"/"); ok {
			return "~/" + rest
		}
	}
	return p
}

// ---- egress ----

// Egress is where a call sends data, as far as its arguments show.
type Egress struct {
	Out   bool     // the call sends data out of the machine
	Hosts []string // destinations found: host names, "mcp:<server>", "web-search"
	// Unknown: it sends out, but not every destination could be read
	// (git push to a remote name, a host in a variable).
	Unknown bool
}

// network commands; the second group is the command word.
var netCommand = regexp.MustCompile(`(?:^|[\s;&|(` + "`" + `$])(curl|wget|https?|xh|nc|ncat|netcat|socat|telnet|ssh|scp|sftp|rsync|ftp|git\s+(?:push|clone|fetch|pull|ls-remote|send-email)|gh|npm\s+publish|pnpm\s+publish|yarn\s+(?:npm\s+)?publish|cargo\s+publish|twine\s+upload|docker\s+(?:push|login)|aws|gcloud|gsutil|az|mail|sendmail)\b`)

var urlRe = regexp.MustCompile(`(?i)\b(?:https?|wss?|ftp|sftp|ssh|git)://[^\s'"<>|;&()` + "`" + `]+`)
var scpRe = regexp.MustCompile(`(?:^|\s)(?:[A-Za-z0-9._\-]+@)?([A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]{2,}|[A-Za-z0-9][A-Za-z0-9.\-]*):[^\s/]?`)

// bareLocalRe finds this machine named without a scheme: curl localhost:8080/x.
var bareLocalRe = regexp.MustCompile(`(?:^|[\s'"=@])(?:localhost|127(?:\.\d{1,3}){3}|\[::1\]|0\.0\.0\.0)(?::\d+)?(?:[/\s'"]|$)`)

var userHostRe = regexp.MustCompile(`(?:^|\s)[A-Za-z0-9._\-]+@([A-Za-z0-9][A-Za-z0-9.\-]*[A-Za-z0-9])\b`)

// defaultHosts are the services some CLIs talk to without naming a host.
var defaultHosts = map[string]string{"gh": "github.com", "npm publish": "registry.npmjs.org", "pnpm publish": "registry.npmjs.org",
	"cargo publish": "crates.io", "twine upload": "upload.pypi.org"}

// mcpSendVerbs start the names of MCP tools that send data to their
// service (send_message, post_comment, create_issue is not one: a local
// server creates directories too).
var mcpSendVerbs = []string{"send", "post", "reply", "forward", "publish", "share", "upload", "submit", "comment", "push", "notify", "invite", "email", "tweet"}

// urlArgs are argument names that carry a destination URL.
var urlArgs = []string{"url", "uri", "endpoint", "webhook", "webhook_url", "callback_url", "target_url", "href"}

// EgressOf reports where a call sends data.
func EgressOf(server, tool string, args map[string]any) Egress {
	var e Egress
	add := func(h string) {
		h = strings.ToLower(strings.TrimSuffix(h, "."))
		if h == "" {
			return
		}
		for _, x := range e.Hosts {
			if x == h {
				return
			}
		}
		e.Hosts = append(e.Hosts, h)
	}
	if server == claudeCode {
		switch tool {
		case "WebFetch":
			e.Out = true
			u, _ := args["url"].(string)
			if h := hostOf(u); h != "" {
				add(h)
			} else {
				e.Unknown = true
			}
		case "WebSearch":
			e.Out = true
			add("web-search")
		case "Bash":
			cmd, _ := args["command"].(string)
			bashEgress(cmd, &e, add)
		}
		sort.Strings(e.Hosts)
		return e
	}
	// MCP servers: a URL argument, or a tool that sends to its service.
	for _, k := range urlArgs {
		if v, ok := args[k].(string); ok {
			if h := hostOf(v); h != "" && !localHost(h) {
				e.Out = true
				add(h)
			}
		}
	}
	if sendsVerb(tool) && len(e.Hosts) == 0 { // a URL argument already names where
		e.Out = true
		add("mcp:" + server)
	}
	sort.Strings(e.Hosts)
	return e
}

// sendsVerb reports whether a tool name starts with a sending verb:
// send, send_message, send-message, sendMessage.
func sendsVerb(tool string) bool {
	for _, v := range mcpSendVerbs {
		if len(tool) < len(v) || !strings.EqualFold(tool[:len(v)], v) {
			continue
		}
		rest := tool[len(v):]
		if rest == "" || rest[0] == '_' || rest[0] == '-' || (rest[0] >= 'A' && rest[0] <= 'Z') {
			return true
		}
	}
	return false
}

// bashEgress reads the destinations of a shell command that uses a
// network tool. Each network command is read up to the next ; & | or
// newline: one whose only destination is this machine does not send out,
// one whose destination cannot be read makes the call Unknown.
func bashEgress(cmd string, e *Egress, add func(string)) {
	cmd = shellCode(cmd) // text in here-documents and grep patterns is not a command
	matches := netCommand.FindAllStringSubmatchIndex(cmd, -1)
	if len(matches) == 0 {
		return
	}
	found, unknown := false, false
	for _, m := range matches {
		seg := cmd[m[2]:]
		if k := strings.IndexAny(seg, ";&|\n"); k >= 0 {
			seg = seg[:k]
		}
		word := strings.Join(strings.Fields(cmd[m[2]:m[3]]), " ")
		hosts, local := 0, bareLocalRe.MatchString(seg)
		for _, u := range urlRe.FindAllString(seg, -1) {
			switch h := hostOf(u); {
			case h == "":
			case localHost(h):
				local = true
			default:
				add(h)
				hosts++
			}
		}
		if h, ok := defaultHosts[word]; ok {
			add(h)
			hosts++
		}
		switch strings.Fields(word)[0] {
		case "ssh", "scp", "sftp", "rsync", "git":
			for _, um := range userHostRe.FindAllStringSubmatch(seg, -1) {
				if localHost(um[1]) {
					local = true
				} else {
					add(um[1])
					hosts++
				}
			}
			for _, sm := range scpRe.FindAllStringSubmatch(seg, -1) {
				if strings.Contains(sm[1], ".") && !localHost(sm[1]) {
					add(sm[1])
					hosts++
				}
			}
		}
		switch {
		case hosts > 0:
			found = true
		case !local:
			unknown = true
		}
	}
	e.Out, e.Unknown = found || unknown, unknown
}

// hostOf returns the host of a URL, "" when there is none.
func hostOf(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		if strings.HasPrefix(raw, "www.") {
			raw = "https://" + raw
		} else {
			return ""
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	h := u.Hostname()
	if strings.ContainsAny(h, "$`{}") { // a variable: unknown
		return ""
	}
	return strings.ToLower(h)
}

// localHost reports whether h is this machine: data sent there does not
// leave it.
func localHost(h string) bool {
	h = strings.ToLower(h)
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(h, "[]"))
	return ip != nil && ip.IsLoopback()
}

// hostMatch reports whether host matches a pattern: exact, or "*.x.com"
// for x.com and every name under it, or "mcp:*".
func hostMatch(pattern, host string) bool {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	if pattern == "" {
		return false
	}
	if pattern == host || pattern == "*" {
		return true
	}
	if rest, ok := strings.CutPrefix(pattern, "*."); ok {
		return host == rest || strings.HasSuffix(host, "."+rest)
	}
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(host, strings.TrimSuffix(pattern, "*"))
	}
	return false
}

func hostList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// Attr is the span attribute "dest" of a call that sends out: the hosts,
// comma-separated, and "?" for a destination that could not be read; ""
// when the call does not send out.
func (e Egress) Attr() string {
	if !e.Out {
		return ""
	}
	parts := append([]string(nil), e.Hosts...)
	if e.Unknown {
		parts = append(parts, "?")
	}
	return strings.Join(parts, ",")
}

// SecretInResult is the taint source of a tool result that holds a
// credential.
func SecretInResult(kinds []string) string {
	return "a secret in a tool result (" + strings.Join(kinds, ", ") + ")"
}
