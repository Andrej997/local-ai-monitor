// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package policy

import (
	"context"
	"os"
	"sync/atomic"
	"time"
)

// Watcher keeps the current policy and reloads it when the file changes.
// It polls the file, which also works with editors that replace files on save.
type Watcher struct {
	path string
	logf func(string, ...any)
	cur  atomic.Pointer[Policy]

	exists  bool
	modTime time.Time
	size    int64
}

// NewWatcher loads the policy at path once. If it is invalid, the watcher
// starts with a fail-closed policy that explains the error.
func NewWatcher(path string, logf func(string, ...any)) *Watcher {
	w := &Watcher{path: path, logf: logf}
	w.reload(true)
	return w
}

// Current returns the policy in effect. Safe for concurrent use.
func (w *Watcher) Current() *Policy { return w.cur.Load() }

// Run polls for changes until ctx is done.
func (w *Watcher) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if w.changed() {
				w.reload(false)
			}
		}
	}
}

func (w *Watcher) changed() bool {
	fi, err := os.Stat(w.path)
	exists := err == nil
	if exists != w.exists {
		return true
	}
	return exists && (!fi.ModTime().Equal(w.modTime) || fi.Size() != w.size)
}

func (w *Watcher) reload(initial bool) {
	fi, err := os.Stat(w.path)
	w.exists = err == nil
	if w.exists {
		w.modTime, w.size = fi.ModTime(), fi.Size()
	}

	p, err := Load(w.path)
	if err != nil {
		if prev := w.cur.Load(); prev != nil && prev.Invalid == "" {
			w.logf("policy reload failed, keeping the previous policy: %v", err)
			return
		}
		w.logf("policy is invalid, blocking all tool calls until it is fixed: %v", err)
		w.cur.Store(invalidPolicy(w.path, err))
		return
	}
	if !initial {
		if p.Source == "" {
			w.logf("policy file removed, everything is allowed")
		} else {
			w.logf("policy reloaded: %d rules, mode %s", len(p.Rules), p.Mode)
		}
	}
	w.cur.Store(p)
}
