// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"runtime"

	"github.com/Andrej997/local-ai-monitor/internal/clients"
	"github.com/Andrej997/local-ai-monitor/internal/config"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
	"github.com/Andrej997/local-ai-monitor/internal/telegram"
)

// configureProtection turns the built-in self-protection on or off
// (self_protection in config.yaml) and lists what it protects: the
// monitor's data folder and files, this binary, the client configs and
// Claude Code settings that run it, and its background service.
func configureProtection(s config.Settings, policyPath string) {
	if !s.SelfProtection {
		policy.SetProtection(nil)
		return
	}
	home, _ := os.UserHomeDir()
	abs := func(p string) string {
		if a, err := filepath.Abs(p); err == nil {
			return a
		}
		return p
	}
	claudeSettings := clients.ClaudeSettingsPath()
	paths := []string{
		abs(config.Home()), abs(policyPath), abs(config.DBPath()), abs(config.SettingsPath()), abs(serversPath()),
		claudeSettings, filepath.Join(filepath.Dir(claudeSettings), "settings.local.json"),
	}
	for _, c := range clients.Known() {
		paths = append(paths, c.Path)
	}
	h := serviceHost{goos: runtime.GOOS, home: home, env: os.Getenv}
	paths = append(paths, h.unitPath())
	if exe, err := os.Executable(); err == nil {
		if real, err := filepath.EvalSymlinks(exe); err == nil {
			exe = real
		}
		paths = append(paths, exe)
	}
	// The bot token lets whoever holds it send approval buttons in the
	// developer's chat, so an agent is asked before it even reads it.
	secrets := []string{abs(telegram.Path())}
	policy.SetProtection(&policy.Protection{Paths: paths, Secrets: secrets, Home: home})
}
