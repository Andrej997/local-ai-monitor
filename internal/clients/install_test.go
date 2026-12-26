// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package clients

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Andrej997/local-ai-monitor/internal/upstream"
)

const self = "/opt/monitor/bin/monitor"

func opts(t *testing.T, remote bool) Options {
	return Options{
		MonitorPath: self, Remote: remote, ProxyAddr: "127.0.0.1:8787",
		BackupDir: filepath.Join(t.TempDir(), "backups"),
		Servers:   &upstream.File{Servers: map[string]upstream.Server{}},
	}
}

func writeFile(t *testing.T, content string) Client {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
	return FromFile(path)
}

func read(t *testing.T, path string) map[string]any {
	t.Helper()
	b, _ := os.ReadFile(path)
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("not valid JSON after write: %v\n%s", err, b)
	}
	return m
}

const desktopConfig = `{
  "globalShortcut": "Alt+Space",
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/Users/me/projects"],
      "env": { "DEBUG": "1" }
    },
    "git": { "command": "uvx", "args": ["mcp-server-git"] },
    "noargs": { "command": "/usr/local/bin/thing" },
    "remote": { "url": "https://mcp.example.com/mcp", "headers": { "Authorization": "Bearer x" } },
    "legacy": { "url": "https://old.example.com/sse" }
  },
  "bigNumber": 12345678901234567890,
  "zLast": true
}
`

func TestInstallWrapsStdioAndKeepsEverythingElse(t *testing.T) {
	c := writeFile(t, desktopConfig)
	res, err := Install(c, opts(t, false))
	if err != nil || !res.Written {
		t.Fatalf("install: %v %+v", err, res)
	}

	data, _ := os.ReadFile(c.Path)
	s := string(data)
	// Untouched values stay byte-identical, key order is preserved.
	if !strings.Contains(s, "12345678901234567890") {
		t.Error("big number was altered")
	}
	if strings.Index(s, `"globalShortcut"`) > strings.Index(s, `"mcpServers"`) ||
		strings.Index(s, `"bigNumber"`) > strings.Index(s, `"zLast"`) {
		t.Error("key order changed")
	}
	if !strings.HasSuffix(s, "}\n") {
		t.Error("trailing newline lost")
	}
	if fi, _ := os.Stat(c.Path); fi.Mode().Perm() != 0o640 {
		t.Errorf("file mode changed to %v", fi.Mode().Perm())
	}

	servers := read(t, c.Path)["mcpServers"].(map[string]any)
	fsrv := servers["filesystem"].(map[string]any)
	if fsrv["command"] != self {
		t.Errorf("command = %v", fsrv["command"])
	}
	wantArgs := []any{"wrap", "--name", "filesystem", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/Users/me/projects"}
	if !reflect.DeepEqual(fsrv["args"], wantArgs) {
		t.Errorf("args = %v", fsrv["args"])
	}
	if fsrv["env"].(map[string]any)["DEBUG"] != "1" {
		t.Error("env lost")
	}
	if servers["remote"].(map[string]any)["url"] != "https://mcp.example.com/mcp" {
		t.Error("remote server must be untouched without --remote")
	}

	actions := map[string]string{}
	for _, ch := range res.Changes {
		actions[ch.Server] = ch.Action
	}
	want := map[string]string{"filesystem": "wrapped", "git": "wrapped", "noargs": "wrapped", "remote": "skipped", "legacy": "skipped"}
	if !reflect.DeepEqual(actions, want) {
		t.Errorf("actions = %v", actions)
	}

	// Backup holds the original bytes, privately.
	b, _ := os.ReadFile(res.Backup)
	if string(b) != desktopConfig {
		t.Error("backup differs from the original")
	}
	if fi, _ := os.Stat(res.Backup); fi.Mode().Perm() != 0o600 {
		t.Errorf("backup mode %v", fi.Mode().Perm())
	}
}

func TestInstallIsIdempotentAndUninstallRestores(t *testing.T) {
	c := writeFile(t, desktopConfig)
	o := opts(t, false)
	if _, err := Install(c, o); err != nil {
		t.Fatal(err)
	}
	afterFirst, _ := os.ReadFile(c.Path)

	res, err := Install(c, o)
	if err != nil || res.Written {
		t.Fatalf("second install should change nothing: %v %+v", err, res)
	}
	if again, _ := os.ReadFile(c.Path); string(again) != string(afterFirst) {
		t.Fatal("second install changed the file")
	}

	if _, err := Uninstall(c, o); err != nil {
		t.Fatal(err)
	}
	var orig map[string]any
	json.Unmarshal([]byte(desktopConfig), &orig)
	got := read(t, c.Path)
	if !reflect.DeepEqual(got, orig) {
		gb, _ := json.MarshalIndent(got, "", " ")
		t.Fatalf("uninstall did not restore the original:\n%s", gb)
	}
}

func TestDryRunWritesNothing(t *testing.T) {
	c := writeFile(t, desktopConfig)
	o := opts(t, false)
	o.DryRun = true
	res, err := Install(c, o)
	if err != nil || res.Written || len(res.Changes) == 0 {
		t.Fatalf("%v %+v", err, res)
	}
	if b, _ := os.ReadFile(c.Path); string(b) != desktopConfig {
		t.Fatal("dry run changed the file")
	}
}

func TestRemoteRoundTrip(t *testing.T) {
	c := writeFile(t, desktopConfig)
	o := opts(t, true)
	saved := 0
	o.SaveServers = func() error { saved++; return nil }
	if _, err := Install(c, o); err != nil {
		t.Fatal(err)
	}
	if saved == 0 {
		t.Error("servers.yaml must be saved before the client file is written")
	}
	servers := read(t, c.Path)["mcpServers"].(map[string]any)
	r := servers["remote"].(map[string]any)
	if r["url"] != "http://127.0.0.1:8787/mcp/remote" {
		t.Errorf("url = %v", r["url"])
	}
	if r["headers"].(map[string]any)["Authorization"] != "Bearer x" {
		t.Error("headers must stay in the client config")
	}
	if o.Servers.Servers["remote"].URL != "https://mcp.example.com/mcp" {
		t.Errorf("registry: %+v", o.Servers.Servers)
	}
	if servers["legacy"].(map[string]any)["url"] != "https://old.example.com/sse" {
		t.Error("legacy SSE server must be left alone")
	}

	if _, err := Uninstall(c, o); err != nil {
		t.Fatal(err)
	}
	r = read(t, c.Path)["mcpServers"].(map[string]any)["remote"].(map[string]any)
	if r["url"] != "https://mcp.example.com/mcp" {
		t.Errorf("remote not restored: %v", r["url"])
	}
}

func TestClaudeCodeProjectScopes(t *testing.T) {
	cfg := `{
  "numStartups": 42,
  "mcpServers": { "user-srv": { "type": "stdio", "command": "node", "args": ["u.js"], "env": {} } },
  "projects": {
    "/Users/me/app": {
      "allowedTools": [],
      "mcpServers": { "proj-srv": { "type": "stdio", "command": "python", "args": ["-m", "srv"] } }
    },
    "/Users/me/empty": { "allowedTools": [] }
  }
}`
	path := filepath.Join(t.TempDir(), ".claude.json")
	os.WriteFile(path, []byte(cfg), 0o600)
	c := Client{ID: "claude-code", Name: "Claude Code", Path: path, serverMaps: claudeCodeMaps}

	res, err := Install(c, opts(t, false))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Changes) != 2 || res.Changes[1].Scope != "project /Users/me/app" {
		t.Fatalf("changes: %+v", res.Changes)
	}
	got := read(t, path)
	p := got["projects"].(map[string]any)["/Users/me/app"].(map[string]any)["mcpServers"].(map[string]any)["proj-srv"].(map[string]any)
	if p["command"] != self || p["type"] != "stdio" {
		t.Errorf("project server: %v", p)
	}
	if got["numStartups"].(float64) != 42 {
		t.Error("other state lost")
	}
}

func TestInvalidJSONIsLeftAlone(t *testing.T) {
	c := writeFile(t, `{ "mcpServers": { `)
	if _, err := Install(c, opts(t, false)); err == nil {
		t.Fatal("expected an error")
	}
	if b, _ := os.ReadFile(c.Path); string(b) != `{ "mcpServers": { ` {
		t.Fatal("invalid file was modified")
	}
}

func TestMissingFile(t *testing.T) {
	res, err := Install(FromFile(filepath.Join(t.TempDir(), "nope.json")), opts(t, false))
	if err != nil || !res.Missing {
		t.Fatalf("%v %+v", err, res)
	}
}
