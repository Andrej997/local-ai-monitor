// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package clients finds MCP client config files (Claude Desktop, Claude
// Code, Cursor) and routes their MCP servers through the monitor, and back.
package clients

import (
	"os"
	"path/filepath"
	"runtime"
)

// Client is one config file that holds MCP servers.
type Client struct {
	ID   string // claude-desktop | claude-code | cursor | file
	Name string
	Path string
	// RestartHint tells the user how to make the client pick up the change.
	RestartHint string
	// serverMaps returns where in the file the "mcpServers" maps are, as
	// key paths, each with a label for the scope.
	serverMaps func(root *object) []scopedPath
}

type scopedPath struct {
	scope string
	path  []string
}

func topLevel(*object) []scopedPath {
	return []scopedPath{{scope: "", path: []string{"mcpServers"}}}
}

// claudeCodeMaps: user-scope servers at the top level, local-scope servers
// per project under projects.<dir>.mcpServers.
func claudeCodeMaps(root *object) []scopedPath {
	out := []scopedPath{{scope: "user", path: []string{"mcpServers"}}}
	if projects, ok := root.child("projects"); ok {
		for _, dir := range projects.keys {
			out = append(out, scopedPath{scope: "project " + dir, path: []string{"projects", dir, "mcpServers"}})
		}
	}
	return out
}

// Known returns the clients this tool knows, with their paths on this OS.
// Files that do not exist are skipped later.
func Known() []Client {
	home, _ := os.UserHomeDir()

	desktop := filepath.Join(home, ".config", "Claude", "claude_desktop_config.json")
	switch runtime.GOOS {
	case "darwin":
		desktop = filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
	case "windows":
		desktop = filepath.Join(os.Getenv("APPDATA"), "Claude", "claude_desktop_config.json")
	}

	claudeCode := filepath.Join(home, ".claude.json")
	if dir := os.Getenv("CLAUDE_CONFIG_DIR"); dir != "" {
		claudeCode = filepath.Join(dir, ".claude.json")
	}

	return []Client{
		{ID: "claude-desktop", Name: "Claude Desktop", Path: desktop, serverMaps: topLevel,
			RestartHint: "Quit and reopen Claude Desktop."},
		{ID: "claude-code", Name: "Claude Code", Path: claudeCode, serverMaps: claudeCodeMaps,
			RestartHint: "Start a new Claude Code session."},
		{ID: "cursor", Name: "Cursor", Path: filepath.Join(home, ".cursor", "mcp.json"), serverMaps: topLevel,
			RestartHint: "Reload MCP servers in Cursor settings, or restart Cursor."},
	}
}

// FromFile is any mcp.json-style file, e.g. a project's .mcp.json or .cursor/mcp.json.
func FromFile(path string) Client {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	return Client{ID: "file", Name: "File", Path: abs, serverMaps: topLevel,
		RestartHint: "Restart the client that uses this file."}
}
