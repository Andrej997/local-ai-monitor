// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/approval"
	"github.com/Andrej997/local-ai-monitor/internal/bridge"
	"github.com/Andrej997/local-ai-monitor/internal/clients"
	"github.com/Andrej997/local-ai-monitor/internal/config"
	"github.com/Andrej997/local-ai-monitor/internal/content"
	"github.com/Andrej997/local-ai-monitor/internal/hook"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

const hookUsage = `usage: monitor hook install [--dry-run] [--settings FILE] | uninstall [--dry-run] [--settings FILE]
       monitor hook ask [claude | web] [--timeout 10m]   (where ask rules are answered)
       monitor hook pre | post | failure   (run by Claude Code, JSON on stdin)
`

func runHook(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, hookUsage)
		return 2
	}
	switch args[0] {
	case "pre", "post", "failure":
		return runHookEvent(args[0])
	case "install", "uninstall":
		return runHookInstall(args[0], args[1:])
	case "ask":
		return runHookAsk(args[1:])
	}
	fmt.Fprint(os.Stderr, hookUsage)
	return 2
}

// hookLog appends to $MONITOR_HOME/hook.log: Claude Code shows hook stderr
// only in verbose mode, and a hook must never print noise on stdout.
func hookLog() func(string, ...any) {
	return func(f string, a ...any) {
		p := filepath.Join(config.Home(), "hook.log")
		fh, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		if err != nil {
			return
		}
		defer fh.Close()
		fmt.Fprintf(fh, "%s %s\n", time.Now().Format(time.RFC3339), fmt.Sprintf(f, a...))
	}
}

func runHookEvent(ev string) (code int) {
	logf := hookLog()
	data, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<20))
	if err != nil {
		logf("read input: %v", err)
		return 0
	}
	var in hook.Input
	if err := json.Unmarshal(data, &in); err != nil {
		logf("bad input: %v", err)
		return 0
	}
	settings, err := config.LoadSettings()
	if err != nil {
		logf("%v; using defaults", err)
		settings = config.DefaultSettings()
	}
	configureRedactionLenient(settings)
	ctx, cancel := context.WithTimeout(context.Background(), settings.AskTimeout+10*time.Second)
	defer cancel()

	var st *sqlite.Store
	if s, err := sqlite.Open(config.DBPath()); err != nil {
		logf("cannot open the event store (%v); deciding without recording", err)
	} else {
		st = s
		defer st.Close()
	}
	if len(exts.Audit) > 0 && st != nil {
		defer bridge.Close(exts.Audit)
	}
	h := &hook.Handler{
		Policy:  func() (*policy.Policy, error) { return policy.Load(config.PolicyPath()) },
		Hook:    bridge.PolicyHook(exts.Policy, logf),
		Store:   st,
		Capture: content.New(settings.CaptureTools, settings.MaxContentBytes),
		AskIn:   settings.HookAsk,
		Logf:    logf,

		InjectionScan: settings.InjectionScan,
		InjectionWarn: settings.InjectionWarn,
	}
	configureProtection(settings, config.PolicyPath())
	if st != nil {
		h.Approver = &approval.Store{St: st, Wait: settings.AskTimeout, Logf: logf}
	}

	var out any
	switch ev {
	case "pre":
		if o := h.Pre(ctx, in); o != nil {
			out = o
		}
	case "post":
		if o := h.Post(ctx, in, false); o != nil {
			out = o
		}
	case "failure":
		h.Post(ctx, in, true)
	}
	if out != nil {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(out)
		os.Stdout.Write(buf.Bytes())
	}
	return 0
}

func runHookInstall(verb string, args []string) int {
	fs := flag.NewFlagSet("hook "+verb, flag.ContinueOnError)
	dry := fs.Bool("dry-run", false, "show what would change, change nothing")
	path := fs.String("settings", clients.ClaudeSettingsPath(), "Claude Code settings file")
	monitorPath := fs.String("monitor-path", "", "path of the monitor binary to put in the settings (default: this binary)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	exe := *monitorPath
	if exe == "" {
		var err error
		if exe, err = stableExe(); err != nil {
			fmt.Fprintln(os.Stderr, "cannot find this binary:", err)
			return 1
		}
	}
	// Longer than the longest approval wait (10m), so Claude Code never
	// times the hook out while a call waits in the web UI.
	opt := clients.HookOptions{Path: *path, MonitorPath: exe, PreTimeout: 630, DryRun: *dry,
		BackupDir: filepath.Join(config.Home(), "backups")}
	var res clients.HookResult
	var err error
	if verb == "install" {
		res, err = clients.InstallHooks(opt)
	} else {
		res, err = clients.UninstallHooks(opt)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Printf("Claude Code  %s\n", tildify(res.Path))
	switch {
	case res.Already:
		fmt.Println("  hooks already installed")
	case len(res.Added) > 0:
		fmt.Printf("  + monitor hook for %v (every tool: built-in, connectors, plugins, MCP servers)\n", res.Added)
		fmt.Printf("    command: %s hook pre|post|failure\n", clients.ShellQuote(exe))
	case len(res.Removed) > 0:
		fmt.Printf("  - removed monitor hook from %v\n", res.Removed)
	default:
		fmt.Println("  (no monitor hooks)")
	}
	if res.Backup != "" {
		fmt.Printf("  backup: %s\n", tildify(res.Backup))
	}
	if *dry {
		fmt.Println("\nDry run: nothing was changed.")
		return 0
	}
	if verb == "install" && !res.Already {
		fmt.Println("\nNew Claude Code sessions pick it up; running sessions need a restart.")
		fmt.Printf("Policy: %s (`monitor policy check`). Built-in tools are on server %q, e.g.\n", tildify(config.PolicyPath()), hook.BuiltinServer)
		fmt.Println(`  match: { server: claude-code, tool: Bash }   or   match: { server: claude_ai_Gmail, tool: send_message }`)
	}
	return 0
}
