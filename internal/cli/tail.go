// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/api"
	"github.com/Andrej997/local-ai-monitor/internal/config"
	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

func runTail(args []string) int {
	fs := flag.NewFlagSet("tail", flag.ContinueOnError)
	follow := fs.Bool("f", false, "keep printing new requests")
	n := fs.Int("n", 50, "how many recent requests to show")
	server := fs.String("server", "", "only this server")
	blocked := fs.Bool("blocked", false, "only blocked and would-block requests")
	asJSON := fs.Bool("json", false, "one JSON object per line")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	st, err := sqlite.Open(config.DBPath())
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot open the event store:", err)
		return 1
	}
	defer st.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	color := !*asJSON && isTerminal(os.Stdout)
	filter := sqlite.Filter{Server: *server, PolicyHits: *blocked, Limit: *n}
	var last int64
	for {
		rows, err := st.Query(ctx, filter)
		if err != nil {
			if ctx.Err() != nil {
				return 0
			}
			fmt.Fprintln(os.Stderr, "query:", err)
			return 1
		}
		for _, r := range rows {
			if *asJSON {
				printJSON(r)
			} else {
				fmt.Println(formatRow(r, color))
			}
			last = r.ID
		}
		if !*follow {
			return 0
		}
		filter.Follow, filter.AfterID, filter.Limit = true, last, 500
		select {
		case <-ctx.Done():
			return 0
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func statusLabel(r sqlite.Row) string {
	if st := api.StatusOf(r); st != "ok" {
		return strings.ToUpper(st)
	}
	return "ok"
}

func formatRow(r sqlite.Row, color bool) string {
	label := statusLabel(r)
	target, server := r.Tool, r.Server
	if target == "" {
		target = r.Resource
	}
	if r.Provider != "" {
		target, server = r.Model, r.Provider
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s  %-11s  %-20s  %-15s  %-24s  %6s",
		r.Start.Local().Format("2006-01-02 15:04:05"), label, trunc(server, 20),
		trunc(r.Method, 15), trunc(target, 24), fmtDur(r.Duration))
	if r.Provider != "" && r.InputTokens+r.OutputTokens+r.CacheReadTokens+r.CacheWriteTokens > 0 {
		fmt.Fprintf(&b, "  tokens=%d→%d", r.InputTokens+r.CacheReadTokens+r.CacheWriteTokens, r.OutputTokens)
	}
	if tc := r.Attrs["tool_calls"]; tc != "" {
		fmt.Fprintf(&b, "  tool_calls=%d", strings.Count(tc, `"id":`))
	}
	if r.LinkKind == event.LinkHeuristic || r.LinkKind == event.LinkExplicit {
		fmt.Fprintf(&b, "  trace=%s", trunc(r.TraceID, 12))
	}
	if r.PolicyRule != "" && (r.PolicyAction == "deny" || r.PolicyAction == "ask") {
		fmt.Fprintf(&b, "  rule=%s", r.PolicyRule)
	}
	if a := r.Attrs["approval"]; a != "" {
		fmt.Fprintf(&b, "  approval=%s", a)
	}
	if k := r.Attrs["injection"]; k != "" {
		fmt.Fprintf(&b, "  injection=%s", k)
	}
	if r.Error != "" && r.Status != event.StatusBlocked {
		fmt.Fprintf(&b, "  error=%q", trunc(r.Error, 80))
	}
	if h := r.Attrs["hidden_tools"]; h != "" {
		fmt.Fprintf(&b, "  hidden_tools=%s", h)
	}
	if r.ClientName != "" {
		fmt.Fprintf(&b, "  [%s]", r.ClientName)
	}
	line := b.String()
	if !color {
		return line
	}
	switch label {
	case "BLOCKED":
		return "\x1b[31m" + line + "\x1b[0m"
	case "WOULD-BLOCK":
		return "\x1b[33m" + line + "\x1b[0m"
	case "ERROR":
		return "\x1b[35m" + line + "\x1b[0m"
	}
	return line
}

func printJSON(r sqlite.Row) {
	b, _ := json.Marshal(api.ToSpan(r))
	fmt.Println(string(b))
}

func fmtDur(d time.Duration) string {
	switch {
	case d < time.Millisecond:
		return "<1ms"
	case d < 10*time.Second:
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	return fmt.Sprintf("%.1fs", d.Seconds())
}

func trunc(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
