// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/config"
	"github.com/Andrej997/local-ai-monitor/internal/telegram"
)

const hookAskUsage = `monitor hook ask [claude | web] [--timeout 10m]

Where Claude Code calls under an ask rule are answered:

  claude  in Claude Code's own prompt, in the terminal (the default)
  web     by the monitor: the web UI, a desktop notification and, with
          "monitor telegram setup", your phone

Without an argument it shows the current choice. It changes hook.ask (and
ask.timeout) in config.yaml, keeping the rest of the file; the hook reads it
on every call, so it applies to the next call without a restart. With web, a
timeout under 2m is raised to 10m, to leave time to answer from the phone.
`

// minPhoneWait is the shortest wait that leaves time to answer from a phone.
const minPhoneWait = 2 * time.Minute

func runHookAsk(args []string) int {
	var mode string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		mode, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("hook ask", flag.ContinueOnError)
	timeout := fs.String("timeout", "", "how long a call waits for an answer (5s to 10m)")
	fs.Usage = func() { fmt.Fprint(os.Stderr, hookAskUsage) }
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if mode == "" {
		if *timeout != "" {
			fmt.Fprintln(os.Stderr, "give claude or web with --timeout")
			return 2
		}
		s, err := config.LoadSettings()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Println(describeAskIn(s.HookAsk, s.AskTimeout))
		return 0
	}
	var d time.Duration
	if *timeout != "" {
		var err error
		if d, err = config.ParseAskTimeout(*timeout); err != nil {
			fmt.Fprintln(os.Stderr, "--timeout", err)
			return 2
		}
	}
	note, err := setHookAsk(mode, d, true)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	s, _ := config.LoadSettings()
	fmt.Println(describeAskIn(s.HookAsk, s.AskTimeout))
	if note != "" {
		fmt.Println(note)
	}
	return 0
}

func describeAskIn(mode string, wait time.Duration) string {
	if mode == config.AskInWeb {
		where := "in the web UI and a desktop notification"
		if c, _ := telegram.Load(telegram.Path()); c != nil {
			where = "in the web UI, a desktop notification and Telegram (@" + c.Bot + ")"
		}
		return fmt.Sprintf("Claude Code calls under an ask rule are answered %s; they wait %s.", where, formatWait(wait))
	}
	return "Claude Code calls under an ask rule are answered in Claude Code's own prompt."
}

// setHookAsk writes hook.ask, and ask.timeout when given (or, for web,
// when the current one is too short for a phone). The note says what else
// changed or still keeps the choice from working; cli adds what only the
// command line needs to hear (the web UI runs inside serve).
func setHookAsk(mode string, timeout time.Duration, cli bool) (string, error) {
	if mode != config.AskInClaude && mode != config.AskInWeb {
		return "", fmt.Errorf("where to answer: %q or %q, not %q", config.AskInClaude, config.AskInWeb, mode)
	}
	cur, err := config.LoadSettings()
	if err != nil {
		return "", err
	}
	values := [][2]string{{"hook.ask", mode}}
	var notes []string
	if timeout == 0 && mode == config.AskInWeb && cur.AskTimeout < minPhoneWait {
		timeout = 10 * time.Minute
		notes = append(notes, fmt.Sprintf("Calls now wait up to 10m (was %s), to leave time to answer from the phone.", formatWait(cur.AskTimeout)))
	}
	if timeout != 0 {
		values = append(values, [2]string{"ask.timeout", formatWait(timeout)})
	}
	if err := config.SetSettings(values); err != nil {
		return "", err
	}
	if v := os.Getenv("MONITOR_ASK_TIMEOUT"); v != "" && timeout != 0 {
		notes = append(notes, "MONITOR_ASK_TIMEOUT="+v+" in the environment still overrides the timeout.")
	}
	if mode == config.AskInWeb && cli {
		notes = append(notes, "Only monitor serve shows these requests: keep it running (monitor service install).")
	}
	return strings.Join(notes, " "), nil
}

// formatWait writes a duration the way config.yaml has it (10m, 90s).
func formatWait(d time.Duration) string {
	if d%time.Minute == 0 {
		return fmt.Sprintf("%dm", int(d/time.Minute))
	}
	return fmt.Sprintf("%ds", int(d/time.Second))
}
