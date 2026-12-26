// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSettingsPrecedence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	t.Setenv("MONITOR_CONFIG", path)
	for _, k := range []string{"MONITOR_CAPTURE_CONTENT", "MONITOR_CAPTURE_TOOLS", "MONITOR_CAPTURE_PROMPTS", "MONITOR_RETENTION", "MONITOR_OTLP_ENDPOINT", "MONITOR_ASK_TIMEOUT"} {
		t.Setenv(k, "")
	}

	s, err := LoadSettings()
	if err != nil || s.CaptureTools || s.Retention != DefaultRetention || s.AskTimeout != DefaultAskTimeout || !s.AskNotify || s.Source != "" {
		t.Fatalf("defaults: %+v %v", s, err)
	}

	os.WriteFile(path, []byte(`
capture: { content: true, max_bytes: 2048 }
retention: 7d
otlp: { endpoint: "http://localhost:4318", headers: { x-api-key: k } }
ask: { timeout: 30s, notify: false }
`), 0o600)
	s, err = LoadSettings()
	if err != nil || !s.CaptureTools || s.MaxContentBytes != 2048 || s.Retention != 7*24*time.Hour ||
		s.OTLPEndpoint != "http://localhost:4318" || s.OTLPHeaders["x-api-key"] != "k" || s.AskTimeout != 30*time.Second || s.AskNotify {
		t.Fatalf("file: %+v %v", s, err)
	}

	t.Setenv("MONITOR_CAPTURE_CONTENT", "false")
	t.Setenv("MONITOR_RETENTION", "off")
	if s, err = LoadSettings(); err != nil || s.CaptureTools || s.Retention != 0 {
		t.Fatalf("env: %+v %v", s, err)
	}

	os.WriteFile(path, []byte("capture: { contnet: true }"), 0o600)
	if _, err := LoadSettings(); err == nil {
		t.Fatal("a typo must be an error")
	}
	t.Setenv("MONITOR_CAPTURE_CONTENT", "yes please")
	os.WriteFile(path, nil, 0o600)
	if _, err := LoadSettings(); err == nil {
		t.Fatal("bad env value must be an error")
	}
}

func TestParseRetention(t *testing.T) {
	for in, want := range map[string]time.Duration{"30d": 30 * 24 * time.Hour, "12h": 12 * time.Hour, "off": 0, "0": 0} {
		if d, err := ParseRetention(in); err != nil || d != want {
			t.Errorf("%s: %v %v", in, d, err)
		}
	}
	for _, bad := range []string{"10m", "-1d", "abc", "1.5d"} {
		if _, err := ParseRetention(bad); err == nil {
			t.Errorf("%s: expected an error", bad)
		}
	}
	if FormatRetention(30*24*time.Hour) != "30d" || FormatRetention(0) != "forever" {
		t.Error("format")
	}
}

func TestSensitiveCategoriesSetting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	t.Setenv("MONITOR_CONFIG", path)
	t.Setenv("MONITOR_REDACT_CATEGORIES", "")
	if s, err := LoadSettings(); err != nil || !s.SensitiveCategories {
		t.Fatalf("default must be on: %+v %v", s, err)
	}
	os.WriteFile(path, []byte("capture: { sensitive_categories: false }"), 0o600)
	if s, err := LoadSettings(); err != nil || s.SensitiveCategories {
		t.Fatalf("file off: %+v %v", s, err)
	}
	t.Setenv("MONITOR_REDACT_CATEGORIES", "true")
	if s, err := LoadSettings(); err != nil || !s.SensitiveCategories {
		t.Fatalf("env on: %+v %v", s, err)
	}
	t.Setenv("MONITOR_REDACT_CATEGORIES", "maybe")
	if _, err := LoadSettings(); err == nil {
		t.Fatal("bad env value must be an error")
	}
}

func TestCaptureSplit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	t.Setenv("MONITOR_CONFIG", path)
	for _, k := range []string{"MONITOR_CAPTURE_CONTENT", "MONITOR_CAPTURE_TOOLS", "MONITOR_CAPTURE_PROMPTS", "MONITOR_REDACT_LANGUAGES"} {
		t.Setenv(k, "")
	}
	load := func(yaml string) Settings {
		t.Helper()
		os.WriteFile(path, []byte(yaml), 0o600)
		s, err := LoadSettings()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s := load(""); s.CaptureTools || s.CapturePrompts || s.RedactLanguages != nil {
		t.Fatalf("defaults: %+v", s)
	}
	// The old key means tools only: prompts stay off unless asked for.
	if s := load("capture: { content: true }"); !s.CaptureTools || s.CapturePrompts {
		t.Fatalf("legacy content: %+v", s)
	}
	if s := load("capture: { content: true, tools: false, prompts: true }"); s.CaptureTools || !s.CapturePrompts {
		t.Fatalf("tools wins over content: %+v", s)
	}
	if s := load("capture: { languages: [en] }"); len(s.RedactLanguages) != 1 || s.RedactLanguages[0] != "en" {
		t.Fatalf("languages: %+v", s)
	}
	t.Setenv("MONITOR_CAPTURE_PROMPTS", "true")
	t.Setenv("MONITOR_REDACT_LANGUAGES", "en, sr")
	if s := load(""); !s.CapturePrompts || len(s.RedactLanguages) != 2 || s.RedactLanguages[1] != "sr" {
		t.Fatalf("env: %+v", s)
	}
	t.Setenv("MONITOR_CAPTURE_CONTENT", "true")
	if s := load(""); !s.CaptureTools {
		t.Fatalf("legacy env: %+v", s)
	}
}
