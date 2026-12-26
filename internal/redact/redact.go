// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package redact removes secrets and personal data from captured content
// before it is stored. It is always on when content capture is enabled.
//
// It works in two passes. Structured values (decoded JSON) are walked first:
// values under sensitive keys ("password", "api_key", "authorization"…) are
// replaced whatever they look like, and long base64 blobs (images, files)
// are dropped. Then the text is scanned for known token formats, e-mail
// addresses, payment card numbers (Luhn), IBANs (mod 97) and JMBGs
// (checksum). Checksums keep ordinary long numbers from being redacted.
package redact

import (
	"encoding/json"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// Mark returns the placeholder that replaces a redacted value.
func Mark(kind string) string { return "[REDACTED:" + kind + "]" }

type pattern struct {
	kind string
	re   *regexp.Regexp
	// group, when > 0, is the submatch that is replaced (the rest is kept).
	group int
	// valid, when set, must accept the match (checksums).
	valid func(string) bool
}

var patterns = []pattern{
	{kind: "private-key", re: regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)},
	{kind: "anthropic-key", re: regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_\-]{20,}`)},
	{kind: "openai-key", re: regexp.MustCompile(`\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}`)},
	{kind: "github-token", re: regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{22,})`)},
	{kind: "aws-key", re: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{kind: "slack-token", re: regexp.MustCompile(`\bxox[abposr]-[A-Za-z0-9\-]{10,}`)},
	{kind: "google-key", re: regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}`)},
	{kind: "stripe-key", re: regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}`)},
	{kind: "jwt", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}`)},
	{kind: "bearer", re: regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+([A-Za-z0-9._~+/\-]{16,}=*)`), group: 1},
	{kind: "url-credentials", re: regexp.MustCompile(`\b[a-z][a-z0-9+.\-]*://[^\s/:@"']+:([^\s/@"']+)@`), group: 1},
	// key=value / "key": "value" for secret-sounding keys in free text, and
	// the spoken form ("my password is X", "lozinka je X"). Over-redacting
	// ("password is incorrect") is the safe side. \b is ASCII-only, so
	// "šifra" is its own alternative.
	{kind: "secret", re: regexp.MustCompile(`(?i)(?:\b(?:[a-z0-9]+[_\-])*(?:password|passwd|pwd|passphrase|secret|client[_-]?secret|api[_ -]?key|apikey|access[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|token|credentials?|private[_-]?key|lozink[aeu]|sifr[aeu])|šifr[aeu])\b["']?(?:\s*[:=]\s*|\s+(?:is|was|je|glasi)\s+)["']?([^\s"',;}{\]\[]{4,})`), group: 1},
	{kind: "email", re: regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)},
	{kind: "iban", re: regexp.MustCompile(`\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b`), valid: validIBAN},
	{kind: "jmbg", re: regexp.MustCompile(`\b\d{13}\b`), valid: validJMBG},
	// Card numbers: written in card groups (4-4-4-4, Amex 4-6-5) or next to
	// a card word, they are redacted without the Luhn check (a mistyped or
	// made-up number is still meant as a card); a bare run of digits must
	// pass Luhn, or every long id would go.
	{kind: "card", re: regexp.MustCompile(`\b(?:\d{4}(?: \d{4}){3}(?: \d{1,3})?|\d{4}(?:-\d{4}){3}(?:-\d{1,3})?|\d{4}[ \-]\d{6}[ \-]\d{5})\b`)},
	{kind: "card", re: regexp.MustCompile(`(?i)(?:kartic[a-z]*|kartic|card(?:\s*(?:no|number|nr))?|visa|master\s?card|maestro|amex|american\s+express|dinacard|cc)\b[^\d\n]{0,24}(\d(?:[ \-]?\d){11,18})\b`), group: 1},
	{kind: "card", re: regexp.MustCompile(`\b\d(?:[ \-]?\d){12,18}\b`), valid: validCard},
}

// String redacts free text.
func String(s string) string {
	if s == "" {
		return s
	}
	for _, p := range patterns {
		if p.group == 0 && p.valid == nil {
			s = p.re.ReplaceAllLiteralString(s, Mark(p.kind))
			continue
		}
		s = replaceFunc(s, p)
	}
	if categoriesOn.Load() {
		s = categories(s)
	}
	return s
}

func replaceFunc(s string, p pattern) string {
	idx := p.re.FindAllStringSubmatchIndex(s, -1)
	if idx == nil {
		return s
	}
	var b strings.Builder
	last := 0
	for _, m := range idx {
		start, end := m[0], m[1]
		if p.group > 0 {
			start, end = m[2*p.group], m[2*p.group+1]
			if start < 0 {
				continue
			}
		}
		if p.valid != nil && !p.valid(s[start:end]) {
			continue
		}
		if strings.HasPrefix(s[start:end], "[REDACTED:") {
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString(Mark(p.kind))
		last = end
	}
	b.WriteString(s[last:])
	return b.String()
}

var sensitiveKey = regexp.MustCompile(`(?i)^(?:[a-z0-9]+[_\-])*(?:password|passwd|pwd|passphrase|secret|client_?secret|api[_-]?key|apikey|x-api-key|access[_-]?key(?:_?id)?|secret[_-]?access[_-]?key|auth|authorization|proxy-authorization|cookie|set-cookie|session[_-]?token|auth[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|token|bearer|private[_-]?key|credentials?)$`)

// SensitiveKey reports whether a map key names a secret.
func SensitiveKey(k string) bool { return sensitiveKey.MatchString(k) }

// minBlob is the length from which a base64-looking string is treated as
// binary data (an image, a file) and dropped.
const minBlob = 1024

// Value redacts a decoded JSON value in place and returns it: secrets under
// sensitive keys, base64 blobs, and every string through String.
func Value(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			if s, ok := val.(string); ok && SensitiveKey(k) && s != "" {
				t[k] = Mark("secret")
				continue
			}
			if s, ok := val.(string); ok && CategoryKey(k) && s != "" {
				t[k] = Mark("category")
				continue
			}
			t[k] = Value(val)
		}
		return t
	case []any:
		for i := range t {
			t[i] = Value(t[i])
		}
		return t
	case string:
		if blob(t) {
			return "[binary data, " + strconv.Itoa(len(t)) + " bytes, not stored]"
		}
		return String(t)
	case nil, bool, float64, float32, int, int64, int32, uint, uint64, uint32, json.Number:
		return v
	}
	// Any other type (typed slices or maps, structs) is walked in its
	// generic JSON form, so nothing escapes redaction by its Go type.
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var g any
	if json.Unmarshal(b, &g) != nil {
		return nil
	}
	return Value(g)
}

func blob(s string) bool {
	if len(s) < minBlob {
		return false
	}
	if strings.HasPrefix(s, "data:") {
		if i := strings.Index(s, ";base64,"); i > 0 && i < 100 {
			return true
		}
	}
	for _, c := range s[:minBlob] {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=' || c == '-' || c == '_' || c == '\n' || c == '\r') {
			return false
		}
	}
	return true
}

// ---- checksums ----

func digitsOnly(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsDigit(r) {
			return r
		}
		return -1
	}, s)
}

// validCard: 13–19 digits passing the Luhn check, not all the same digit.
func validCard(s string) bool {
	d := digitsOnly(s)
	if len(d) < 13 || len(d) > 19 || strings.Count(d, d[:1]) == len(d) {
		return false
	}
	sum, alt := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}

// validIBAN: the ISO 13616 mod-97 check.
func validIBAN(s string) bool {
	s = strings.ReplaceAll(s, " ", "")
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	re := s[4:] + s[:4]
	var b strings.Builder
	for _, c := range re {
		switch {
		case c >= '0' && c <= '9':
			b.WriteRune(c)
		case c >= 'A' && c <= 'Z':
			b.WriteString(strconv.Itoa(int(c-'A') + 10))
		default:
			return false
		}
	}
	n, ok := new(big.Int).SetString(b.String(), 10)
	return ok && new(big.Int).Mod(n, big.NewInt(97)).Int64() == 1
}

// validJMBG: the 13-digit personal number used in Serbia and the region
// (DDMMYYYRRBBBK), with a plausible date and the mod-11 check digit.
func validJMBG(s string) bool {
	if len(s) != 13 {
		return false
	}
	d := make([]int, 13)
	for i, c := range s {
		d[i] = int(c - '0')
	}
	day, month := d[0]*10+d[1], d[2]*10+d[3]
	if day < 1 || day > 31 || month < 1 || month > 12 {
		return false
	}
	w := []int{7, 6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2}
	sum := 0
	for i, x := range w {
		sum += x * d[i]
	}
	k := 11 - sum%11
	if k > 9 {
		k = 0
	}
	return k == d[12]
}
