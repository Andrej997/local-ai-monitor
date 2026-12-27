// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package redact

import (
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// secretKinds are the patterns that find credentials: what must not leave
// the machine in a tool call. E-mail addresses, card numbers and other
// personal data are redacted when stored but are not secrets: sending an
// e-mail address to a mail tool is normal.
var secretKinds = map[string]bool{
	"private-key": true, "anthropic-key": true, "openai-key": true, "github-token": true,
	"aws-key": true, "slack-token": true, "google-key": true, "stripe-key": true,
	"jwt": true, "bearer": true, "url-credentials": true, "secret": true,
}

// maxSecretScan bounds the text searched per value; a secret is short, and
// policy evaluation is on the request path.
const maxSecretScan = 1 << 20

// Secrets returns the kinds of credentials found in s, sorted, each once.
func Secrets(s string) []string {
	found := map[string]bool{}
	secretsIn(s, found)
	return sortedKinds(found)
}

// SecretsIn returns the kinds of credentials found anywhere in v (decoded
// JSON: maps, slices, strings), sorted, each once. A value under a key such
// as "password" or "api_key" counts as a secret ("secret") when it looks
// like a real one.
func SecretsIn(v any) []string {
	found := map[string]bool{}
	walkSecrets(v, found)
	return sortedKinds(found)
}

func walkSecrets(v any, found map[string]bool) {
	switch t := v.(type) {
	case string:
		secretsIn(t, found)
	case map[string]any:
		for k, val := range t {
			if s, ok := val.(string); ok && SensitiveKey(k) && plausibleSecret(s, 8) {
				found["secret"] = true
			}
			walkSecrets(val, found)
		}
	case []any:
		for _, e := range t {
			walkSecrets(e, found)
		}
	}
}

// secretHints are literal strings that each pattern's match must contain:
// a cheap check that skips the regexp on the usual text without them.
// Keys of hintsLower are matched against the lowercased text.
var (
	secretHints = map[string][]string{
		"private-key": {"PRIVATE KEY"}, "anthropic-key": {"sk-ant-"}, "openai-key": {"sk-"},
		"github-token": {"gh", "github_pat_"}, "aws-key": {"AKIA", "ASIA"}, "slack-token": {"xox"},
		"google-key": {"AIza"}, "stripe-key": {"_live_", "_test_"}, "jwt": {"eyJ"}, "url-credentials": {"://"},
	}
	secretHintsLower = map[string][]string{
		"bearer": {"bearer", "basic"},
		"secret": {"pass", "pwd", "secret", "key", "token", "credential", "lozink", "sifr", "šifr"},
	}
)

func hinted(s, lower, kind string) bool {
	hints, text := secretHints[kind], s
	if h, ok := secretHintsLower[kind]; ok {
		hints, text = h, lower
	}
	if hints == nil {
		return true
	}
	for _, h := range hints {
		if strings.Contains(text, h) {
			return true
		}
	}
	return false
}

func secretsIn(s string, found map[string]bool) {
	if len(s) > maxSecretScan {
		s = s[:maxSecretScan]
	}
	lower := strings.ToLower(s)
	for _, p := range patterns {
		if !secretKinds[p.kind] || found[p.kind] || !hinted(s, lower, p.kind) {
			continue
		}
		for _, m := range p.re.FindAllStringSubmatchIndex(s, -1) {
			start, end := m[0], m[1]
			if p.group > 0 {
				if start, end = m[2*p.group], m[2*p.group+1]; start < 0 {
					continue
				}
			}
			v := s[start:end]
			if p.valid != nil && !p.valid(v) {
				continue
			}
			// Patterns that take whatever follows a word ("password: …",
			// "Bearer …", "user:…@") also see placeholders and examples.
			switch p.kind {
			case "openai-key":
				if strings.HasPrefix(v, "sk-ant-") { // an Anthropic key, found above
					continue
				}
			case "secret", "bearer":
				if !plausibleSecret(v, 8) {
					continue
				}
			case "url-credentials":
				if !plausibleSecret(v, 6) {
					continue
				}
			}
			found[p.kind] = true
			break
		}
	}
}

// placeholders are parts of values that are examples or templates, not
// real credentials.
var placeholders = []string{"$", "<", ">", "{{", "%s", "***", "xxx", "...", "[redacted", "example", "changeme", "your_", "your-", "placeholder", "dummy"}

// plausibleSecret reports whether v looks like a real credential: long
// enough, not a placeholder, and made of at least two kinds of characters
// (so "password: required" is not one, "hunter22" is).
func plausibleSecret(v string, minLen int) bool {
	if len(v) < minLen {
		return false
	}
	lv := strings.ToLower(v)
	for _, p := range placeholders {
		if strings.Contains(lv, p) {
			return false
		}
	}
	var lower, upper, digit, other bool
	for _, r := range v {
		switch {
		case unicode.IsLower(r):
			lower = true
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsDigit(r):
			digit = true
		default:
			other = true
		}
	}
	classes := 0
	for _, b := range []bool{lower, upper, digit, other} {
		if b {
			classes++
		}
	}
	return classes >= 2
}

func sortedKinds(found map[string]bool) []string {
	if len(found) == 0 {
		return nil
	}
	out := make([]string, 0, len(found))
	for k := range found {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// redactionMark matches a mark written by redaction: "[REDACTED:github-token]".
var redactionMark = regexp.MustCompile(`\[REDACTED:([a-z\-]+)\]`)

// SecretMarks returns the credential kinds of the redaction marks anywhere
// in v (decoded JSON), sorted, each once. Stored arguments were redacted, so
// a simulation over them finds the secrets by their marks.
func SecretMarks(v any) []string {
	found := map[string]bool{}
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case string:
			for _, m := range redactionMark.FindAllStringSubmatch(t, -1) {
				if secretKinds[m[1]] {
					found[m[1]] = true
				}
			}
		case map[string]any:
			for _, e := range t {
				walk(e)
			}
		case []any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(v)
	return sortedKinds(found)
}

// MaskSecrets replaces the credentials in s with redaction marks and
// returns the kinds it replaced. Unlike String it leaves personal data
// (e-mail addresses, card numbers) alone: it is for text that must still
// work, such as a prompt on its way to a model.
func MaskSecrets(s string) (string, []string) {
	if s == "" {
		return s, nil
	}
	lower := strings.ToLower(s)
	found := map[string]bool{}
	for _, p := range patterns {
		if !secretKinds[p.kind] || !hinted(s, lower, p.kind) {
			continue
		}
		idx := p.re.FindAllStringSubmatchIndex(s, -1)
		if idx == nil {
			continue
		}
		var b strings.Builder
		last, changed := 0, false
		for _, m := range idx {
			start, end := m[0], m[1]
			if p.group > 0 {
				if start, end = m[2*p.group], m[2*p.group+1]; start < 0 {
					continue
				}
			}
			v := s[start:end]
			if start < last || strings.HasPrefix(v, "[REDACTED:") || !plausibleMatch(p.kind, v) {
				continue
			}
			b.WriteString(s[last:start])
			b.WriteString(Mark(p.kind))
			last, changed = end, true
			found[p.kind] = true
		}
		if changed {
			b.WriteString(s[last:])
			s = b.String()
			lower = strings.ToLower(s)
		}
	}
	return s, sortedKinds(found)
}

// plausibleMatch applies the checks of secretsIn to one match.
func plausibleMatch(kind, v string) bool {
	switch kind {
	case "openai-key":
		return !strings.HasPrefix(v, "sk-ant-")
	case "secret", "bearer":
		return plausibleSecret(v, 8)
	case "url-credentials":
		return plausibleSecret(v, 6)
	}
	return true
}
