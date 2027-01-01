// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package approval

import (
	"context"
	"os/exec"
	"runtime"
	"strconv"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

// Host runs in `monitor serve`: it keeps the heartbeat fresh (so wrappers
// know someone can approve), expires requests whose process died, and
// announces new pending requests with a desktop notification.
type Host struct {
	St     *sqlite.Store
	Notify bool
	UIURL  string
	Logf   func(string, ...any)
	// Watchers also hear about new and settled requests (the Telegram bot).
	Watchers []Watcher

	seen map[string]bool
}

// Watcher is told about approval requests. Its methods must not block.
type Watcher interface {
	Pending(a sqlite.Approval) // a new pending request
	Settled(id string)         // a request is no longer pending
}

// Run works until ctx is done, then clears the heartbeat.
func (h *Host) Run(ctx context.Context) {
	h.seen = map[string]bool{}
	h.beat(ctx)
	beat := time.NewTicker(heartbeatEvery)
	defer beat.Stop()
	scan := time.NewTicker(500 * time.Millisecond)
	defer scan.Stop()
	for {
		select {
		case <-ctx.Done():
			c, cancel := context.WithTimeout(context.Background(), time.Second)
			_ = h.St.SetMeta(c, HeartbeatKey, "0")
			cancel()
			return
		case <-beat.C:
			h.beat(ctx)
			_ = h.St.ExpireApprovals(ctx, time.Now())
		case <-scan.C:
			h.announce(ctx)
		}
	}
}

func (h *Host) beat(ctx context.Context) {
	if err := h.St.SetMeta(ctx, HeartbeatKey, strconv.FormatInt(time.Now().UnixNano(), 10)); err != nil && h.Logf != nil {
		h.Logf("approval heartbeat: %v", err)
	}
}

func (h *Host) announce(ctx context.Context) {
	list, err := h.St.Approvals(ctx, 0)
	if err != nil {
		return
	}
	pending := map[string]bool{}
	for _, a := range list {
		if a.State != sqlite.ApprovalPending {
			continue
		}
		pending[a.ID] = true
		if h.seen[a.ID] {
			continue
		}
		h.seen[a.ID] = true
		if h.Logf != nil {
			h.Logf("approval needed: %s (rule %s) — open %s", Describe(a), a.Rule, h.UIURL)
		}
		if h.Notify {
			notify("MCP monitor: approval needed", Describe(a)+" — open the monitor to allow or deny")
		}
		for _, w := range h.Watchers {
			w.Pending(a)
		}
	}
	for id := range h.seen {
		if !pending[id] {
			delete(h.seen, id)
			for _, w := range h.Watchers {
				w.Settled(id)
			}
		}
	}
}

// Describe is a one-line summary of what awaits approval.
func Describe(a sqlite.Approval) string {
	who := a.ClientName
	if who == "" {
		who = "an agent"
	}
	switch a.Kind {
	case "llm":
		return who + " wants to call " + a.Provider + " model " + a.Model
	case "resource":
		return who + " wants to read " + a.Server + " › " + a.Resource
	}
	return who + " wants to run " + a.Server + " › " + a.Tool
}

// notify shows a desktop notification where the OS has a standard way to.
// Text is passed as arguments, never spliced into a script.
func notify(title, msg string) {
	if len(msg) > 200 {
		msg = msg[:200] + "…"
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("osascript",
			"-e", "on run argv",
			"-e", "display notification (item 2 of argv) with title (item 1 of argv) sound name \"Ping\"",
			"-e", "end run", title, msg)
	case "linux":
		if _, err := exec.LookPath("notify-send"); err != nil {
			return
		}
		cmd = exec.Command("notify-send", "--app-name=monitor", title, msg)
	default:
		return
	}
	if err := cmd.Start(); err == nil {
		go func() { _ = cmd.Wait() }()
	}
}
