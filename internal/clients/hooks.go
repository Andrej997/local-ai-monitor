// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package clients

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// HookEvents are the Claude Code hook events monitor registers, with the
// `monitor hook` argument for each.
var HookEvents = []struct{ Event, Arg string }{
	{"PreToolUse", "pre"},
	{"PostToolUse", "post"},
	{"PostToolUseFailure", "failure"},
}

// ClaudeSettingsPath is Claude Code's user settings file.
func ClaudeSettingsPath() string {
	if d := os.Getenv("CLAUDE_CONFIG_DIR"); d != "" {
		return filepath.Join(d, "settings.json")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".claude", "settings.json")
}

// HookOptions control InstallHooks.
type HookOptions struct {
	Path        string // settings file (default ClaudeSettingsPath)
	MonitorPath string // absolute path of the monitor binary
	PreTimeout  int    // seconds; must exceed the longest approval wait
	DryRun      bool
	BackupDir   string
}

// HookResult says what changed.
type HookResult struct {
	Path    string
	Added   []string // events
	Removed []string
	Already bool
	Backup  string
}

// ShellQuote quotes s for /bin/sh (Claude Code runs hook commands in a shell).
func ShellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func hookCommand(monitor, arg string) string { return ShellQuote(monitor) + " hook " + arg }

// isOurHook recognizes a hook entry written by any monitor binary.
func isOurHook(cmd, arg string) bool {
	if !strings.HasSuffix(cmd, " hook "+arg) {
		return false
	}
	bin := strings.Trim(strings.TrimSuffix(cmd, " hook "+arg), `'"`)
	return filepath.Base(bin) == "monitor" || strings.HasPrefix(filepath.Base(bin), "monitor")
}

// InstallHooks registers `monitor hook` for every tool call in Claude
// Code's settings, replacing an older monitor entry. Other settings and
// hooks are kept as they are.
func InstallHooks(opt HookOptions) (HookResult, error) {
	return editHooks(opt, true)
}

// UninstallHooks removes the entries InstallHooks added.
func UninstallHooks(opt HookOptions) (HookResult, error) {
	return editHooks(opt, false)
}

func editHooks(opt HookOptions, install bool) (HookResult, error) {
	if opt.Path == "" {
		opt.Path = ClaudeSettingsPath()
	}
	res := HookResult{Path: opt.Path}
	data, err := os.ReadFile(opt.Path)
	perm := fs.FileMode(0o600)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if !install {
			return res, nil
		}
		data = []byte("{}")
	case err != nil:
		return res, err
	default:
		if st, e := os.Stat(opt.Path); e == nil {
			perm = st.Mode().Perm()
		}
	}
	root, err := parseObject(data)
	if err != nil {
		return res, fmt.Errorf("%s: %w", opt.Path, err)
	}
	hooks, ok := root.child("hooks")
	if !ok {
		if root.has("hooks") {
			return res, fmt.Errorf("%s: \"hooks\" is not an object", opt.Path)
		}
		hooks = &object{vals: map[string]json.RawMessage{}}
	}
	changed := false
	for _, he := range HookEvents {
		var groups []json.RawMessage
		if raw, ok := hooks.vals[he.Event]; ok {
			if err := json.Unmarshal(raw, &groups); err != nil {
				return res, fmt.Errorf("%s: hooks.%s is not a list", opt.Path, he.Event)
			}
		}
		want := hookCommand(opt.MonitorPath, he.Arg)
		kept := groups[:0:0]
		present := false
		for _, g := range groups {
			cmd, ours := ourGroup(g, he.Arg)
			switch {
			case !ours:
				kept = append(kept, g)
			case install && cmd == want && !present:
				present = true
				kept = append(kept, g)
			default:
				changed = true
				if !install {
					res.Removed = append(res.Removed, he.Event)
				}
			}
		}
		if install && !present {
			h := map[string]any{"type": "command", "command": want}
			if he.Arg == "pre" && opt.PreTimeout > 0 {
				h["timeout"] = opt.PreTimeout
			} else {
				h["timeout"] = 30
			}
			g := json.RawMessage(marshalNoEscape(map[string]any{"matcher": "*", "hooks": []any{h}}))
			kept = append(kept, g)
			res.Added = append(res.Added, he.Event)
			changed = true
		}
		if len(kept) == 0 {
			hooks.del(he.Event)
		} else {
			b := marshalNoEscape(kept)
			hooks.set(he.Event, b)
		}
	}
	if !changed {
		res.Already = install
		return res, nil
	}
	if len(hooks.keys) == 0 {
		root.del("hooks")
	} else {
		root.set("hooks", hooks.marshal())
	}
	if opt.DryRun {
		return res, nil
	}
	if len(bytes.TrimSpace(data)) > 2 && opt.BackupDir != "" {
		if res.Backup, err = writeBackup(opt.BackupDir, Client{ID: "claude-code-settings", Path: opt.Path}, data); err != nil {
			return res, fmt.Errorf("backup: %w", err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(opt.Path), 0o700); err != nil {
		return res, err
	}
	return res, atomicWrite(opt.Path, append(pretty(root.marshal()), '\n'), perm)
}

// ourGroup reports whether a matcher group holds only a monitor hook.
func ourGroup(raw json.RawMessage, arg string) (string, bool) {
	var g struct {
		Hooks []struct {
			Command string `json:"command"`
		} `json:"hooks"`
	}
	if json.Unmarshal(raw, &g) != nil || len(g.Hooks) != 1 {
		return "", false
	}
	return g.Hooks[0].Command, isOurHook(g.Hooks[0].Command, arg)
}
