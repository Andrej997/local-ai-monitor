// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package clients

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const userSettings = `{
  "theme": "dark",
  "permissions": { "allow": ["Bash(ls:*)"] },
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash", "hooks": [ { "type": "command", "command": "~/bin/guard.sh <x> & y" } ] }
    ],
    "Stop": [ { "hooks": [ { "type": "command", "command": "say done" } ] } ]
  },
  "model": "opus"
}
`

func TestInstallHooks(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "settings.json")
	os.WriteFile(p, []byte(userSettings), 0o644)
	opt := HookOptions{Path: p, MonitorPath: "/Users/a/DM tree/monitor/bin/monitor", PreTimeout: 630, BackupDir: filepath.Join(dir, "b")}

	res, err := InstallHooks(opt)
	if err != nil || len(res.Added) != 3 || res.Backup == "" {
		t.Fatalf("%+v %v", res, err)
	}
	b, _ := os.ReadFile(p)
	s := string(b)
	for _, want := range []string{`"theme": "dark"`, `guard.sh <x> & y`, `"say done"`, `"model": "opus"`,
		`"command": "'/Users/a/DM tree/monitor/bin/monitor' hook pre"`, `"timeout": 630`, `"PostToolUseFailure"`, `"matcher": "*"`} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s in\n%s", want, s)
		}
	}
	if strings.Index(s, `"theme"`) > strings.Index(s, `"model"`) {
		t.Error("key order changed")
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o644 {
		t.Error("permissions changed")
	}

	if res, _ := InstallHooks(opt); !res.Already {
		t.Fatalf("second install: %+v", res)
	}
	// A moved binary replaces the old entry instead of adding a second one.
	opt.MonitorPath = "/opt/monitor"
	InstallHooks(opt)
	b, _ = os.ReadFile(p)
	if strings.Count(string(b), " hook pre") != 1 || !strings.Contains(string(b), "'/opt/monitor' hook pre") {
		t.Fatalf("replace:\n%s", b)
	}

	res, err = UninstallHooks(opt)
	if err != nil || len(res.Removed) != 3 {
		t.Fatalf("uninstall %+v %v", res, err)
	}
	b, _ = os.ReadFile(p)
	if strings.Contains(string(b), "monitor") || !strings.Contains(string(b), "guard.sh") || !strings.Contains(string(b), `"Stop"`) {
		t.Fatalf("after uninstall:\n%s", b)
	}
}

func TestInstallHooksNewFileAndDryRun(t *testing.T) {
	p := filepath.Join(t.TempDir(), ".claude", "settings.json")
	if res, err := InstallHooks(HookOptions{Path: p, MonitorPath: "/m/monitor", DryRun: true}); err != nil || len(res.Added) != 3 {
		t.Fatalf("%+v %v", res, err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("dry run wrote the file")
	}
	if _, err := InstallHooks(HookOptions{Path: p, MonitorPath: "/m/monitor"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); !strings.Contains(string(b), "'/m/monitor' hook failure") {
		t.Fatalf("%s", b)
	}
	os.WriteFile(p, []byte(`{"hooks": []}`), 0o600)
	if _, err := InstallHooks(HookOptions{Path: p, MonitorPath: "/m/monitor"}); err == nil {
		t.Fatal("hooks that are not an object must be refused, not overwritten")
	}
}
