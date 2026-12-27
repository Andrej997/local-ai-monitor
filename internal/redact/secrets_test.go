// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package redact

import (
	"reflect"
	"strings"
	"testing"
)

func TestSecrets(t *testing.T) {
	for name, c := range map[string]struct {
		in   string
		want []string
	}{
		"curl bearer":   {`curl -H "Authorization: Bearer abcDEF1234567890ghij" https://x.example`, []string{"bearer"}},
		"github":        {"git push https://ghp_0123456789abcdefghijABCDEFGHIJ0123456789@github.com/o/r", []string{"github-token"}},
		"url password":  {"psql postgres://app:S3cretPw@db:5432/app", []string{"url-credentials"}},
		"env line":      {"export API_KEY=Zk81bP0qLm2", []string{"secret"}},
		"aws":           {"aws configure set aws_access_key_id AKIAIOSFODNN7EXAMPLE", []string{"aws-key"}},
		"two kinds":     {"sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789 and AKIAIOSFODNN7EXAMPLE", []string{"anthropic-key", "aws-key"}},
		"pem":           {"-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbn\n-----END OPENSSH PRIVATE KEY-----", []string{"private-key"}},
		"plain command": {"ls -la ~/projects && git status", nil},
		"email is not":  {"send the report to ana@example.org", nil},
		"card is not":   {"card 4111 1111 1111 1111", nil},
		"placeholder":   {"export API_KEY=$API_KEY; password: <your-password>", nil},
		"word value":    {"password: required, token: optional", nil},
		"short url pw":  {"redis://user:pw@localhost", nil},
	} {
		if got := Secrets(c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: Secrets(%q) = %v, want %v", name, c.in, got, c.want)
		}
	}
}

func TestSecretsIn(t *testing.T) {
	args := map[string]any{
		"url":     "https://api.example.org/v1",
		"headers": map[string]any{"x-api-key": "Q9mZ7xT2vR8wK4pL"},
		"body":    []any{"hello", map[string]any{"note": "see ghp_0123456789abcdefghijABCDEFGHIJ0123456789"}},
	}
	if got, want := SecretsIn(args), []string{"github-token", "secret"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("SecretsIn = %v, want %v", got, want)
	}
	clean := map[string]any{"path": "/tmp/a.txt", "password_policy": "min 12 chars", "token": ""}
	if got := SecretsIn(clean); got != nil {
		t.Fatalf("clean args: %v", got)
	}
}

func BenchmarkSecrets64K(b *testing.B) {
	s := strings.Repeat("Run go test ./... then deploy; the handler returns an error if the file is missing. ", 780)
	b.SetBytes(int64(len(s)))
	for i := 0; i < b.N; i++ {
		Secrets(s)
	}
}

func TestMaskSecrets(t *testing.T) {
	in := "deploy with AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP and token: ghp_abcdefghijklmnopqrstuvwxyz0123456789, mail ana@example.com"
	out, kinds := MaskSecrets(in)
	if strings.Contains(out, "AKIA") || strings.Contains(out, "ghp_") || !strings.Contains(out, "ana@example.com") {
		t.Fatalf("masked: %q", out)
	}
	if strings.Join(kinds, ",") != "aws-key,github-token" && strings.Join(kinds, ",") != "aws-key,github-token,secret" {
		t.Fatalf("kinds: %v", kinds)
	}
	if out, kinds := MaskSecrets("password: required, see docs"); out != "password: required, see docs" || kinds != nil {
		t.Fatalf("placeholder masked: %q %v", out, kinds)
	}
}
