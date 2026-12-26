// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestStringRedacts(t *testing.T) {
	cases := map[string]struct{ in, kind, gone string }{
		"anthropic": {"key sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789 ok", "anthropic-key", "sk-ant-api03"},
		"openai":    {"OPENAI=sk-proj-AbCdEfGhIjKlMnOpQrStUvWx", "openai-key", "sk-proj-"},
		"github":    {"token ghp_0123456789abcdefghijABCDEFGHIJ0123456789", "github-token", "ghp_"},
		"aws":       {"AKIAIOSFODNN7EXAMPLE", "aws-key", "AKIAIOSFODNN7EXAMPLE"},
		"spoken":    {"My DB password is hunter2-SECRET and more", "secret", "hunter2"},
		"spoken sr": {"lozinka je Tajna123! za bazu", "secret", "Tajna123"},
		"sifra":     {"šifra: ZlatnaRibica9", "secret", "ZlatnaRibica9"},
		"api key":   {"the api key is abcd1234efgh", "secret", "abcd1234efgh"},
		"token":     {"exit 1: token=supersecret123", "secret", "supersecret123"},
		"slack":     {"xoxb-1234567890-abcdefghij", "slack-token", "xoxb-"},
		"jwt":       {"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "jwt", "eyJhbGci"},
		"bearer":    {"Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456", "bearer", "abcdefghijklmnop"},
		"url creds": {"postgres://admin:hunter2secret@db.local:5432/app", "url-credentials", "hunter2secret"},
		"password":  {`{"user":"a","password":"hunter2!"}`, "secret", "hunter2!"},
		"env line":  {"DB_PASSWORD=supersecret\nAPI_KEY: abc123xyz", "secret", "supersecret"},
		"email":     {"write to ana.petrovic@example.rs today", "email", "ana.petrovic@"},
		"card grp":  {"Moj broj kartice je 1234 2132 1231 4322", "card", "1234 2132"},
		"card dash": {"pay with 1234-2132-1231-4322 now", "card", "1234-2132"},
		"card amex": {"amex 3714 496353 98431", "card", "496353"},
		"card word": {"card number: 1234567812345670", "card", "1234567812345670"},
		"kartica":   {"kartica 5555123412341234, hvala", "card", "5555123412341234"},
		"card":      {"card 4111 1111 1111 1111 exp 12/29", "card", "4111 1111"},
		"iban":      {"IBAN: RS35 2600 0560 1001 6113 79", "iban", "2600 0560"},
		"iban de":   {"DE89370400440532013000", "iban", "DE8937"},
		"jmbg":      {"JMBG 0101990710008 je tu", "jmbg", "0101990710008"},
		"pem":       {"-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----", "private-key", "MIIabc"},
	}
	for name, c := range cases {
		got := String(c.in)
		if !strings.Contains(got, Mark(c.kind)) || strings.Contains(got, c.gone) {
			t.Errorf("%s: %q → %q (want %s, without %q)", name, c.in, got, Mark(c.kind), c.gone)
		}
	}
}

func TestStringKeepsOrdinaryText(t *testing.T) {
	keep := []string{
		"order 1234567890123 shipped", // 13 digits, not a JMBG (month 34)
		"timestamp 1734567890123",     // epoch millis
		"commit 3f2a9c1e8b7d6f5a4c3b2a1908f7e6d5c4b3a291",
		"id 550e8400-e29b-41d4-a716-446655440000",
		"phone +381 64 123 4567",
		"sum 1234567890123456 is not a card", // bare digits failing Luhn
		"build 2026 took 1234 ms, 12 steps",  // groups, but not a card shape
		"uuid parts 1234-5678 and 9012",      // too few groups
		"read /tmp/a.txt with limit 5",
		"version v1.2.3 and port 8787",
		"the token count was 1200",    // the word token, no value
		"DE00 1234 5678 is not valid", // fails mod 97
	}
	for _, s := range keep {
		if got := String(s); got != s {
			t.Errorf("changed ordinary text: %q → %q", s, got)
		}
	}
}

func TestValueWalksStructure(t *testing.T) {
	blob := strings.Repeat("iVBORw0KGgoAAAANSUhEUgAA", 100)
	v := Value(map[string]any{
		"path":    "/home/ana/.env",
		"headers": map[string]any{"Authorization": "Basic abc", "X-Api-Key": "k-123", "Accept": "*/*"},
		"token":   "plain-looking-value",
		"env":     map[string]any{"DB_PASSWORD": "pw-1", "GITHUB_TOKEN": "t-1", "HOME": "/home/ana", "max_tokens": float64(5)},
		"items":   []any{"mail me: x@y.io", float64(3), map[string]any{"client_secret": "s"}},
		"image":   map[string]any{"type": "base64", "data": blob},
		"count":   float64(2),
	}).(map[string]any)
	h := v["headers"].(map[string]any)
	if h["Authorization"] != Mark("secret") || h["X-Api-Key"] != Mark("secret") || h["Accept"] != "*/*" {
		t.Errorf("headers = %v", h)
	}
	if e := v["env"].(map[string]any); e["DB_PASSWORD"] != Mark("secret") || e["GITHUB_TOKEN"] != Mark("secret") || e["HOME"] != "/home/ana" || e["max_tokens"] != float64(5) {
		t.Errorf("env = %v", e)
	}
	if v["token"] != Mark("secret") {
		t.Errorf("token = %v", v["token"])
	}
	items := v["items"].([]any)
	if !strings.Contains(items[0].(string), Mark("email")) || items[1] != float64(3) || items[2].(map[string]any)["client_secret"] != Mark("secret") {
		t.Errorf("items = %v", items)
	}
	if d := v["image"].(map[string]any)["data"].(string); !strings.HasPrefix(d, "[binary data") {
		t.Errorf("blob kept: %.40s", d)
	}
	if v["path"] != "/home/ana/.env" || v["count"] != float64(2) {
		t.Errorf("ordinary values changed: %v %v", v["path"], v["count"])
	}
}

func TestChecksums(t *testing.T) {
	if !validJMBG("0101990710008") || validJMBG("0101990710009") || validJMBG("3213990710008") {
		t.Error("JMBG check")
	}
	if !validCard("4111111111111111") || validCard("4111111111111112") || validCard("0000000000000000") {
		t.Error("Luhn check")
	}
	if !validIBAN("RS35260005601001611379") || validIBAN("RS35260005601001611378") {
		t.Error("IBAN check")
	}
}

// Typed Go values (not only decoded JSON) must be walked too: a
// []map[string]any once slipped through unredacted.
func TestValueTypedContainers(t *testing.T) {
	type call struct {
		Args map[string]string `json:"args"`
	}
	in := map[string]any{
		"tool_calls": []map[string]any{{"arguments": map[string]any{"command": "echo jmbg 0101990710008 lozinka je Hunter2Tajna"}}},
		"typed":      []call{{Args: map[string]string{"note": "mail petar.test@example.com"}}},
		"strs":       []string{"token=supersecret123"},
		"n":          3.5,
		"ok":         true,
	}
	b, _ := json.Marshal(Value(in))
	out := string(b)
	for _, gone := range []string{"0101990710008", "Hunter2Tajna", "petar.test@", "supersecret123"} {
		if strings.Contains(out, gone) {
			t.Errorf("%q not redacted: %s", gone, out)
		}
	}
	if !strings.Contains(out, `"n":3.5`) || !strings.Contains(out, `"ok":true`) {
		t.Errorf("scalars changed: %s", out)
	}
}
