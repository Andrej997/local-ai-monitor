// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Andrej997/local-ai-monitor/internal/clients"
	"github.com/Andrej997/local-ai-monitor/internal/config"
	"github.com/Andrej997/local-ai-monitor/internal/upstream"
)

func runInstall(args []string) int   { return installCmd("install", args) }
func runUninstall(args []string) int { return installCmd("uninstall", args) }

func installCmd(verb string, args []string) int {
	fs := flag.NewFlagSet(verb, flag.ContinueOnError)
	client := fs.String("client", "all", "claude-desktop, claude-code, cursor or all")
	file := fs.String("file", "", "an mcp.json-style file instead (e.g. a project's .mcp.json)")
	dryRun := fs.Bool("dry-run", false, "show what would change, change nothing")
	remote := fs.Bool("remote", false, "also route remote (HTTP) servers through `monitor serve`")
	addr := fs.String("addr", DefaultAddr, "address of `monitor serve` (with --remote)")
	monitorPath := fs.String("monitor-path", "", "path of the monitor binary to put in configs (default: this binary)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	self, err := selfPath(*monitorPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}

	var targets []clients.Client
	if *file != "" {
		targets = []clients.Client{clients.FromFile(*file)}
	} else {
		for _, c := range clients.Known() {
			if *client == "all" || *client == c.ID {
				targets = append(targets, c)
			}
		}
		if len(targets) == 0 {
			fmt.Fprintf(os.Stderr, "unknown client %q (claude-desktop, claude-code, cursor, all)\n", *client)
			return 2
		}
	}

	servers, err := upstream.Load(serversPath())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	opt := clients.Options{
		MonitorPath: self,
		Remote:      *remote,
		ProxyAddr:   *addr,
		DryRun:      *dryRun,
		BackupDir:   filepath.Join(config.Home(), "backups"),
		Servers:     servers,
		SaveServers: func() error { return servers.Save(serversPath()) },
	}

	run := clients.Install
	if verb == "uninstall" {
		run = clients.Uninstall
	}

	failed, found, anyWritten, needServe := false, false, false, false
	var hints []string
	for _, c := range targets {
		res, err := run(c, opt)
		if res.Missing {
			if *file != "" {
				fmt.Fprintf(os.Stderr, "%s does not exist\n", c.Path)
				failed = true
			}
			continue
		}
		found = true
		fmt.Printf("%s  %s\n", c.Name, tildify(c.Path))
		if err != nil {
			fmt.Printf("  error: %v\n", err)
			failed = true
			continue
		}
		if len(res.Changes) == 0 {
			fmt.Println("  (no MCP servers to change)")
		}
		for _, ch := range res.Changes {
			label := ch.Action
			if *dryRun && (ch.Action == clients.ActionWrapped || ch.Action == clients.ActionUnwrapped) {
				label = "would be " + label
			}
			line := fmt.Sprintf("  %-20s %s", label, ch.Server)
			if ch.Scope != "" {
				line += "  (" + tildify(ch.Scope) + ")"
			}
			if ch.Note != "" {
				line += "  - " + ch.Note
			}
			fmt.Println(line)
			if strings.Contains(ch.Note, "monitor serve") && ch.Action == clients.ActionWrapped {
				needServe = true
			}
		}
		if res.Written {
			anyWritten = true
			fmt.Printf("  backup: %s\n", tildify(res.Backup))
			hints = append(hints, c.RestartHint)
		}
	}

	if !found && *file == "" {
		fmt.Println("No MCP client configs found (looked for Claude Desktop, Claude Code and Cursor).")
	}
	if *dryRun {
		fmt.Println("\nDry run: nothing was changed.")
	} else if anyWritten {
		fmt.Println()
		for _, h := range hints {
			fmt.Println(h)
		}
		if needServe {
			fmt.Println("Remote servers now go through the proxy: keep `monitor serve` running.")
		}
	}
	if failed {
		return 1
	}
	return 0
}

// selfPath is the absolute path of the monitor binary (see stableExe) that
// client configs should launch.
func selfPath(override string) (string, error) {
	var p string
	if override == "" {
		exe, err := stableExe()
		if err != nil {
			return "", err
		}
		p = exe
	} else {
		abs, err := filepath.Abs(override)
		if err != nil {
			return "", err
		}
		p = abs
		if resolved, err := filepath.EvalSymlinks(p); err == nil {
			p = resolved
		}
	}
	if strings.Contains(p, string(filepath.Separator)+"go-build") {
		return "", errors.New("this binary is temporary (go run); build it with `go build` or pass --monitor-path")
	}
	return p, nil
}

func tildify(p string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return p
	}
	if p == home {
		return "~"
	}
	if rest, ok := strings.CutPrefix(p, home+string(filepath.Separator)); ok {
		return "~/" + rest
	}
	return strings.ReplaceAll(p, " "+home+string(filepath.Separator), " ~/")
}
