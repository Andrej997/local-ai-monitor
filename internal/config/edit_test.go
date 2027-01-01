// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetSetting(t *testing.T) {
	cases := []struct{ name, in, key, value, want string }{
		{"empty file", "", "hook.ask", "web", "hook:\n  ask: web\n"},
		{"new section", "capture:\n  tools: true   # keep\n", "hook.ask", "web", "capture:\n  tools: true   # keep\nhook:\n  ask: web\n"},
		{"no final newline", "retention: 30d", "hook.ask", "web", "retention: 30d\nhook:\n  ask: web\n"},
		{"flow value", "hook: { ask: claude }\n", "hook.ask", "web", "hook: { ask: web }\n"},
		{"flow add", "ask: { notify: true }\n", "ask.timeout", "10m", "ask: { notify: true, timeout: 10m }\n"},
		{"flow empty", "hook: {}\n", "hook.ask", "web", "hook: { ask: web }\n"},
		{"block value keeps comment", "hook:\n  ask: claude   # where\nx: 1\n", "hook.ask", "web", "hook:\n  ask: web   # where\nx: 1\n"},
		{"block add", "ask:\n    notify: false\n", "ask.timeout", "10m", "ask:\n    timeout: 10m\n    notify: false\n"},
		{"null section", "# top\nhook:\nretention: 7d\n", "hook.ask", "web", "# top\nhook:\n  ask: web\nretention: 7d\n"},
		{"quoted", "hook:\n  ask: \"claude\" # q\n", "hook.ask", "web", "hook:\n  ask: web # q\n"},
		{"empty key", "hook:\n  ask:\n", "hook.ask", "web", "hook:\n  ask: web\n"},
		{"same value", "hook: { ask: web }\n", "hook.ask", "web", "hook: { ask: web }\n"},
	}
	for _, c := range cases {
		got, err := setSetting(c.in, c.key, c.value)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
	for _, bad := range []struct{ in, key, value string }{
		{"hook: [1]\n", "hook.ask", "web"},
		{"hook:\n  ask: [web]\n", "hook.ask", "web"},
		{"", "hook", "web"},
		{"", "hook.ask", "web; rm"},
		{"hook: {\n  x: 1 }\n", "hook.ask", "web"},
	} {
		if got, err := setSetting(bad.in, bad.key, bad.value); err == nil {
			t.Errorf("setSetting(%q, %s=%s) = %q, want an error", bad.in, bad.key, bad.value, got)
		}
	}
}

func TestSetSettings(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MONITOR_HOME", dir)
	path := filepath.Join(dir, "config.yaml")
	t.Setenv("MONITOR_CONFIG", path)
	orig := "capture:\n  tools: true   # store arguments\nhook: { ask: claude }\n"
	if err := os.WriteFile(path, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SetSettings([][2]string{{"hook.ask", "web"}, {"ask.timeout", "10m"}}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	want := "capture:\n  tools: true   # store arguments\nhook: { ask: web }\nask:\n  timeout: 10m\n"
	if string(b) != want {
		t.Fatalf("file:\n%s\nwant:\n%s", b, want)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode changed to %v", fi.Mode().Perm())
	}
	s, err := LoadSettings()
	if err != nil || s.HookAsk != AskInWeb || s.AskTimeout.String() != "10m0s" {
		t.Fatalf("settings: %+v %v", s, err)
	}
	backups, _ := os.ReadDir(filepath.Join(dir, "backups"))
	if len(backups) != 1 || !strings.HasPrefix(backups[0].Name(), "config-") {
		t.Fatalf("backups: %v", backups)
	}
	// An invalid value changes nothing.
	if err := SetSettings([][2]string{{"hook.ask", "phone"}}); err == nil {
		t.Fatal("an invalid value was written")
	}
	if err := SetSettings([][2]string{{"ask.timeout", "1h"}}); err == nil {
		t.Fatal("an out-of-range timeout was written")
	}
	if b2, _ := os.ReadFile(path); string(b2) != want {
		t.Fatalf("file changed by a refused edit:\n%s", b2)
	}
}
