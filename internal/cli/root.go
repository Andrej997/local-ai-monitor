// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package cli implements the monitor subcommands.
package cli

import (
	"fmt"
	"os"
	"runtime/debug"
	"sort"
	"strings"

	"github.com/Andrej997/local-ai-monitor/pkg/ext"
)

// Version is set at build time with -ldflags "-X github.com/Andrej997/local-ai-monitor/internal/cli.Version=..."
// (release builds). Otherwise it is the module version that `go install
// ...@v0.1.0` records, or "dev" for a build from a checkout.
var Version = ""

func init() {
	if Version != "" {
		return
	}
	Version = "dev"
	if bi, ok := debug.ReadBuildInfo(); ok && strings.HasPrefix(bi.Main.Version, "v") {
		Version = strings.TrimPrefix(bi.Main.Version, "v")
	}
}

const usage = `monitor - local-ai-monitor: see and control what AI agents do (MCP and LLM requests)

Usage:
  monitor wrap [--name NAME] [--policy FILE] [--capture-tools] -- <MCP server command> [args...]
      Run an MCP server (stdio) behind the monitor: record and enforce policy.
  monitor install [--client C] [--file F] [--remote] [--dry-run]
      Route the MCP servers of Claude Desktop, Claude Code and Cursor through
      the monitor. A backup of each changed file goes to $MONITOR_HOME/backups.
  monitor uninstall [--client C] [--file F] [--dry-run]
      Restore the original server entries.
  monitor hook install | uninstall [--dry-run]
      Check every Claude Code tool call against the policy (built-in tools,
      claude.ai connectors, plugin and MCP servers) through Claude Code hooks
      in ~/.claude/settings.json. Claude Code runs "monitor hook pre|post|failure".
  monitor hook ask [claude | web] [--timeout 10m]
      Answer ask rules in Claude Code's prompt (claude) or in the monitor:
      web UI, desktop notification, Telegram (web). Applies to the next call.
  monitor serve [--addr 127.0.0.1:8787] [--open] [--capture-tools] [--capture-prompts]
                [--retention 30d] [--otlp-endpoint URL] [--ask-timeout 60s]
      Web UI at http://127.0.0.1:8787/ (also where "ask" calls are approved),
      proxy for the remote (Streamable HTTP) MCP servers listed in
      servers.yaml, and LLM proxy for Anthropic (/anthropic) and OpenAI
      (/openai) calls. Deletes requests older than the retention period.
  monitor service install [-- serve flags] | uninstall | status | restart
      Run "monitor serve" in the background: started at login, restarted if
      it stops (macOS launchd, Linux systemd). "monitor" with no command
      runs "monitor serve" in the foreground.
  monitor env [--unset]
      Print ANTHROPIC_BASE_URL / OPENAI_BASE_URL for the LLM proxy:
      eval "$(monitor env)" then start the agent (e.g. claude) in that shell.
  monitor tail [-f] [-n N] [--server NAME] [--blocked] [--json]
      Show recorded requests.
  monitor policy init | check | test | simulate | suggest
      Create, validate or try out the policy file; simulate replays the
      recorded calls through it; suggest proposes rules from what the agents
      did (--write adds them).
  monitor approve [ID] [--session] [--for 1h] [--path DIR] | deny [ID]
      Answer a call waiting for approval (no ID: list them); the flags also
      remember the approval as a grant.
  monitor telegram setup | status | test | off
      Answer calls that wait for approval from your phone, with a Telegram
      bot you make (Allow / Allow 1h / Deny buttons; see "monitor telegram").
  monitor grant list | add | revoke ID
      Remembered approvals for ask rules (at most 24h; see "monitor grant").
  monitor prune [--older-than 7d]
      Delete old requests now (default: the configured retention).
  monitor redact [--lang en,sr] [TEXT...] | --list
      Show how a text would be stored after redaction, or list the language
      packs (built in, plus $MONITOR_HOME/redact/<code>.yaml).
  monitor version

Environment:
  MONITOR_HOME    data directory (default ~/.monitor)
  MONITOR_POLICY  policy file    (default $MONITOR_HOME/policy.yaml)
  MONITOR_DB      event database (default $MONITOR_HOME/monitor.db)
  MONITOR_SERVERS remote servers (default $MONITOR_HOME/servers.yaml)
  MONITOR_CONFIG  settings file  (default $MONITOR_HOME/config.yaml)
  MONITOR_ANTHROPIC_UPSTREAM, MONITOR_OPENAI_UPSTREAM
                  where LLM calls are forwarded (default: the official APIs)
  MONITOR_CAPTURE_TOOLS, MONITOR_CAPTURE_PROMPTS, MONITOR_REDACT_LANGUAGES,
  MONITOR_RETENTION, MONITOR_OTLP_ENDPOINT, MONITOR_ASK_TIMEOUT
                  override config.yaml; flags override both

Settings file (config.yaml), all optional:
  capture: { tools: false, prompts: false, max_bytes: 65536,
             sensitive_categories: true, languages: [en, sr] }
  retention: 30d
  otlp: { endpoint: "http://localhost:4318", headers: { x-api-key: "..." } }
  ask: { timeout: 60s, notify: true }
`

// exts are the extensions this binary runs with (the defaults unless
// a build passes others to Run through pkg/app).
var exts = ext.Set{}.Defaults()

// Main runs the command line with the default extensions.
func Main(args []string) int { return Run(args, ext.Set{}) }

// Run runs the command line with the given extensions and returns the exit code.
func Run(args []string, set ext.Set) int {
	exts = set.Defaults()
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, `monitor: no command, starting "monitor serve" ("monitor help" lists the commands)`)
		return runServe(nil)
	}
	for _, c := range exts.Commands {
		if c.Name == args[0] {
			return c.Run(args[1:])
		}
	}
	switch args[0] {
	case "wrap":
		return runWrap(args[1:])
	case "install":
		return runInstall(args[1:])
	case "uninstall":
		return runUninstall(args[1:])
	case "serve":
		return runServe(args[1:])
	case "env":
		return runEnv(args[1:])
	case "tail":
		return runTail(args[1:])
	case "policy":
		return runPolicy(args[1:])
	case "hook":
		return runHook(args[1:])
	case "prune":
		return runPrune(args[1:])
	case "grant":
		return runGrant(args[1:])
	case "approve":
		return runDecide(true, args[1:])
	case "deny":
		return runDecide(false, args[1:])
	case "telegram":
		return runTelegram(args[1:])
	case "redact":
		return runRedact(args[1:])
	case "service":
		return runService(args[1:])
	case "version", "--version":
		fmt.Println(versionLine())
		return 0
	case "help", "-h", "--help":
		fmt.Print(fullUsage())
		return 0
	}
	fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", args[0], fullUsage())
	return 2
}

func fullUsage() string {
	if len(exts.Commands) == 0 {
		return usage
	}
	cmds := append([]ext.Command(nil), exts.Commands...)
	sort.Slice(cmds, func(i, j int) bool { return cmds[i].Name < cmds[j].Name })
	var b strings.Builder
	b.WriteString("\nCommands of " + exts.Name + ":\n")
	for _, c := range cmds {
		u := c.Usage
		if u == "" {
			u = c.Name
		}
		fmt.Fprintf(&b, "  monitor %s\n      %s\n", u, c.Summary)
	}
	i := strings.Index(usage, "\nEnvironment:")
	return usage[:i] + b.String() + usage[i:]
}

// versionLine is "<name> <version>", plus the build's About line if any.
func versionLine() string {
	s := exts.Name + " " + Version
	if exts.About != "" {
		s += " (" + exts.About + ")"
	}
	return s
}
