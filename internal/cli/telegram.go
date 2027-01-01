// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/approval"
	"github.com/Andrej997/local-ai-monitor/internal/config"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
	"github.com/Andrej997/local-ai-monitor/internal/telegram"
)

const telegramUsage = `monitor telegram setup [--hide-args] | status | test | off

Answer calls that wait for approval from your phone. Make a bot with
@BotFather in Telegram (/newbot), then run "monitor telegram setup": it asks
for the bot's token and pairs your chat with a one-time code. Each waiting
call then arrives in that chat with Allow / Allow 1h / Deny buttons.

  setup   pair a bot and your chat (token: prompt, or MONITOR_TELEGRAM_TOKEN)
          --hide-args  leave the call's (redacted) arguments out of messages
  status  show the paired bot and whether Claude Code calls can be answered
  test    send a test message
  off     forget the bot and the chat

Messages pass through Telegram's servers. Only the paired user's buttons in
the paired chat count, each signed with a secret kept in telegram.json.
Calls that would change the monitor itself can only be denied from the
phone. Claude Code calls reach the phone only with hook.ask: web in
config.yaml; a longer ask.timeout (up to 10m) leaves time to answer.
`

func runTelegram(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, telegramUsage)
		return 2
	}
	switch args[0] {
	case "setup":
		return telegramSetup(args[1:])
	case "status":
		return telegramStatus()
	case "test":
		return telegramTest()
	case "off":
		return telegramOff()
	case "help", "-h", "--help":
		fmt.Print(telegramUsage)
		return 0
	}
	fmt.Fprintf(os.Stderr, "unknown telegram command %q\n\n%s", args[0], telegramUsage)
	return 2
}

func telegramClient(token string) *telegram.Client {
	return &telegram.Client{Token: token, API: os.Getenv("MONITOR_TELEGRAM_API")}
}

func telegramSetup(args []string) int {
	fs := flag.NewFlagSet("telegram setup", flag.ContinueOnError)
	hide := fs.Bool("hide-args", false, "leave the call's arguments out of the messages")
	wait := fs.Duration("wait", 5*time.Minute, "how long to wait for the pairing code")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	path := telegram.Path()
	if c, err := telegram.Load(path); err != nil || c != nil {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
		} else {
			fmt.Fprintf(os.Stderr, "already paired with @%s: run \"monitor telegram off\" first\n", c.Bot)
		}
		return 1
	}
	token, err := readToken()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	ctx := context.Background()
	cl := telegramClient(token)
	c, cancel := context.WithTimeout(ctx, 15*time.Second)
	me, err := cl.GetMe(c)
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, "the token does not work:", err)
		return 1
	}
	if !me.IsBot || me.Username == "" {
		fmt.Fprintln(os.Stderr, "the token does not belong to a bot")
		return 1
	}

	// Skip whatever the bot got before now.
	var offset int64
	c, cancel = context.WithTimeout(ctx, 15*time.Second)
	old, err := cl.GetUpdates(c, -1, 0)
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	for _, u := range old {
		offset = u.UpdateID + 1
	}

	code := pairingCode()
	fmt.Printf("Bot: @%s\n\nOn the phone, open https://t.me/%s?start=%s and press Start,\nor send the bot this code: %s\n\nWaiting up to %s…\n",
		me.Username, me.Username, code, code, *wait)
	deadline := time.Now().Add(*wait)
	var user, chat int64
	for user == 0 {
		left := time.Until(deadline)
		if left <= 0 {
			fmt.Fprintln(os.Stderr, "no code arrived in time; nothing was saved")
			return 1
		}
		poll := 25 * time.Second
		if left < poll {
			poll = left.Truncate(time.Second) + time.Second
		}
		c, cancel = context.WithTimeout(ctx, poll+15*time.Second)
		ups, err := cl.GetUpdates(c, offset, poll)
		cancel()
		if err != nil {
			var ae *telegram.APIError
			if errors.As(err, &ae) && ae.Code == 409 {
				fmt.Fprintln(os.Stderr, "another program reads this bot's updates (is monitor serve still paired with it?)")
			} else {
				fmt.Fprintln(os.Stderr, err)
			}
			time.Sleep(3 * time.Second)
			continue
		}
		for _, u := range ups {
			offset = u.UpdateID + 1
			m := u.Message
			if m == nil || m.From == nil || m.From.IsBot || m.Chat.Type != "private" {
				continue
			}
			text := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(m.Text), "/start"))
			if text == code {
				user, chat = m.From.ID, m.Chat.ID
				break
			}
		}
	}
	// Mark the pairing message as read, so that serve does not see it.
	c, cancel = context.WithTimeout(ctx, 15*time.Second)
	_, _ = cl.GetUpdates(c, offset, 0)
	cancel()

	cfg := &telegram.Config{Token: token, Bot: me.Username, ChatID: chat, UserID: user,
		Secret: telegram.NewSecret(), Paired: time.Now().UTC(), HideArgs: *hide}
	if err := telegram.Save(path, cfg); err != nil {
		fmt.Fprintln(os.Stderr, "cannot save the pairing:", err)
		return 1
	}
	c, cancel = context.WithTimeout(ctx, 15*time.Second)
	_, _ = cl.Send(c, chat, "Paired with local-ai-monitor. Calls that wait for your approval will appear here.", nil)
	cancel()
	fmt.Printf("\nPaired. Saved to %s (mode 600).\nmonitor serve picks it up within a few seconds.\n", path)
	telegramHints()
	return 0
}

// telegramHints says what still keeps calls from reaching the phone.
func telegramHints() {
	s, err := config.LoadSettings()
	if err != nil {
		return
	}
	if s.HookAsk != config.AskInWeb {
		fmt.Printf(`
Claude Code calls are asked in Claude Code's own prompt (hook.ask: claude),
which the phone cannot answer. To answer them in Telegram, put this in
%s and run "monitor service restart":
  hook: { ask: web }
  ask: { timeout: 10m }
`, config.SettingsPath())
	} else if s.AskTimeout < 2*time.Minute {
		fmt.Printf("\nCalls wait %s for an answer. To leave time to reach the phone, set ask: { timeout: 10m } in %s.\n",
			s.AskTimeout, config.SettingsPath())
	}
}

func telegramStatus() int {
	c, err := telegram.Load(telegram.Path())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if c == nil {
		fmt.Println("Telegram is not set up: monitor telegram setup")
		return 0
	}
	args := "shown (redacted)"
	if c.HideArgs {
		args = "hidden"
	}
	fmt.Printf("Bot:       @%s\nChat:      %d (paired %s)\nArguments: %s\n", c.Bot, c.ChatID, c.Paired.Local().Format("Jan 2 2006 15:04"), args)
	if st, err := sqlite.Open(config.DBPath()); err == nil {
		running := approval.ServeRunning(context.Background(), st, time.Now())
		st.Close()
		if running {
			fmt.Println("Serve:     running; requests are sent")
		} else {
			fmt.Println("Serve:     not running; nothing is sent until monitor serve runs")
		}
	}
	telegramHints()
	return 0
}

func telegramTest() int {
	c, err := telegram.Load(telegram.Path())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if c == nil {
		fmt.Fprintln(os.Stderr, "Telegram is not set up: monitor telegram setup")
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := telegramClient(c.Token).Send(ctx, c.ChatID, "Test from local-ai-monitor: approval requests will arrive here.", nil); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Printf("Sent a test message to @%s.\n", c.Bot)
	return 0
}

func telegramOff() int {
	path := telegram.Path()
	c, _ := telegram.Load(path)
	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Println("Telegram was not set up.")
			return 0
		}
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if c != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = telegramClient(c.Token).Send(ctx, c.ChatID, "local-ai-monitor disconnected: approvals no longer arrive here.", nil)
		cancel()
	}
	fmt.Println("Telegram is off. You can also delete the bot in @BotFather (/deletebot).")
	return 0
}

// readToken takes the bot token from MONITOR_TELEGRAM_TOKEN or asks for it
// without echoing it.
func readToken() (string, error) {
	if t := strings.TrimSpace(os.Getenv("MONITOR_TELEGRAM_TOKEN")); t != "" {
		return t, nil
	}
	fi, _ := os.Stdin.Stat()
	tty := fi != nil && fi.Mode()&os.ModeCharDevice != 0
	if tty {
		fmt.Print("Bot token from @BotFather (not shown): ")
		if runtime.GOOS != "windows" {
			if quiet(false) == nil {
				defer func() { _ = quiet(true); fmt.Println() }()
			}
		}
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", errors.New("no token given")
	}
	t := strings.TrimSpace(line)
	if !strings.Contains(t, ":") || strings.ContainsAny(t, " /") {
		return "", errors.New("that does not look like a bot token (123456:ABC…)")
	}
	return t, nil
}

// quiet turns the terminal's echo off or back on.
func quiet(echo bool) error {
	arg := "-echo"
	if echo {
		arg = "echo"
	}
	cmd := exec.Command("stty", arg)
	cmd.Stdin = os.Stdin
	return cmd.Run()
}

func pairingCode() string {
	n, _ := rand.Int(rand.Reader, big.NewInt(900000))
	return fmt.Sprint(100000 + n.Int64())
}
