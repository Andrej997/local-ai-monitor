// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/approval"
	"github.com/Andrej997/local-ai-monitor/internal/bridge"
	"github.com/Andrej997/local-ai-monitor/internal/config"
	"github.com/Andrej997/local-ai-monitor/internal/content"
	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/mcp"
	"github.com/Andrej997/local-ai-monitor/internal/pipeline"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

// How long a server gets to exit after the client closes stdin, before
// SIGTERM and then SIGKILL (the shutdown sequence the MCP spec describes).
const shutdownGrace = 5 * time.Second

// stderr is the only place the wrapper may log: stdout carries the protocol.
func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "[monitor] "+format+"\n", args...)
}

func runWrap(args []string) int {
	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	name := fs.String("name", "", "server name used in policy rules (default: derived from the command)")
	policyPath := fs.String("policy", config.PolicyPath(), "policy file")
	sf := addSettingsFlags(fs, false)
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: monitor wrap [--name NAME] [--policy FILE] [--capture-tools] -- <command> [args...]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	settings, err := sf.resolve(fs)
	if err != nil {
		// The wrapper must not take the MCP server down over a settings
		// mistake: content capture stays off, ask rules use the default wait.
		logf("%v; using defaults", err)
		settings = config.DefaultSettings()
	}
	configureRedactionLenient(settings)
	cmdline := fs.Args()
	if len(cmdline) == 0 {
		fs.Usage()
		return 2
	}
	serverName := *name
	if serverName == "" {
		serverName = deriveName(cmdline)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	configureProtection(settings, *policyPath)
	watcher := policy.NewWatcher(*policyPath, logf)
	go watcher.Run(ctx, time.Second)

	var sink event.Sink = event.Discard
	var writer *pipeline.AsyncWriter
	var approver approval.Approver
	var usage func(context.Context, time.Time) ([]policy.ModelTokens, error) // for tokens_today_over
	defer bridge.Close(exts.Audit)
	if st, err := sqlite.Open(config.DBPath()); err != nil {
		logf("cannot open the event store (%v); calls are still checked, but not recorded, and calls under an ask rule are denied", err)
		if len(exts.Audit) > 0 {
			writer = pipeline.NewAsyncWriter(&bridge.Inserter{Sinks: exts.Audit, Logf: logf}, 4096, logf)
			sink = writer
		}
	} else {
		defer st.Close()
		usage = st.TokensSince
		writer = pipeline.NewAsyncWriter(&bridge.Inserter{Store: st, Sinks: exts.Audit, Logf: logf}, 4096, logf)
		sink = writer
		approver = &approval.Store{St: st, Wait: settings.AskTimeout, Logf: logf}
	}

	cmd := exec.Command(cmdline[0], cmdline[1:]...)
	cmd.Stderr = os.Stderr
	serverIn, err := cmd.StdinPipe()
	if err != nil {
		logf("%v", err)
		return 1
	}
	serverOut, err := cmd.StdoutPipe()
	if err != nil {
		logf("%v", err)
		return 1
	}
	if err := cmd.Start(); err != nil {
		logf("cannot start MCP server %q: %v", cmdline[0], err)
		return 127
	}

	sigc := make(chan os.Signal, 1)
	signal.Notify(sigc, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for s := range sigc {
			_ = cmd.Process.Signal(s)
		}
	}()

	exited := make(chan struct{})
	proxy := mcp.NewProxy(mcp.Config{
		ServerName: serverName,
		SessionID:  mcp.NewID(),
		Policy:     watcher.Current,
		Sink:       sink,
		Logf:       logf,
		Capture:    content.New(settings.CaptureTools, settings.MaxContentBytes),
		Approver:   approver,
		Hook:       bridge.PolicyHook(exts.Policy, logf),

		InjectionScan: settings.InjectionScan,
		InjectionWarn: settings.InjectionWarn,
		Usage:         usage,
		OnClientClosed: func() {
			select {
			case <-exited:
				return
			case <-time.After(shutdownGrace):
			}
			_ = cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-exited:
			case <-time.After(shutdownGrace):
				_ = cmd.Process.Kill()
			}
		},
	})

	if err := proxy.Run(os.Stdin, os.Stdout, serverIn, serverOut); err != nil {
		logf("server stream: %v", err)
	}
	waitErr := cmd.Wait()
	close(exited)
	signal.Stop(sigc)

	if writer != nil {
		if dropped := writer.Close(2 * time.Second); dropped > 0 {
			logf("%d events were dropped (buffer full or store unavailable)", dropped)
		}
	}

	if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() >= 0 {
		return cmd.ProcessState.ExitCode()
	}
	if waitErr != nil {
		return 1
	}
	return 0
}

// deriveName guesses a readable server name from its command line:
// "npx -y @modelcontextprotocol/server-filesystem /tmp" → "server-filesystem".
func deriveName(cmdline []string) string {
	base := filepath.Base(cmdline[0])
	switch base {
	case "npx", "bunx", "pnpx", "uvx", "pipx":
		for _, a := range cmdline[1:] {
			if strings.HasPrefix(a, "-") {
				continue
			}
			if i := strings.LastIndex(a, "@"); i > 0 { // strip @version, keep @scope
				a = a[:i]
			}
			return filepath.Base(a)
		}
	}
	return base
}
