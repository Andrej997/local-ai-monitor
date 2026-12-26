// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package llm

import (
	"context"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Andrej997/local-ai-monitor/pkg/ext"
)

const trackerTTL = 6 * time.Hour

// tracker remembers which trace issued each tool_use id and response id, so
// the request that answers them joins the same trace. It keeps its entries
// in an ext.StateStore: in memory by default, where a restart of `monitor
// serve` only splits a path; a shared store lets instances share traces.
type tracker struct {
	st      ext.StateStore
	logf    func(string, ...any)
	lastErr atomic.Int64 // unix nanos of the last logged error
}

type traceRef struct{ trace, span string }

func newTracker(st ext.StateStore, logf func(string, ...any)) *tracker {
	if st == nil {
		st = ext.NewMemoryState(100_000)
	}
	return &tracker{st: st, logf: logf}
}

// Short timeouts: the tracker is on the request path.
const stateTimeout = 200 * time.Millisecond

func (t *tracker) put(key, trace, span string) {
	ctx, cancel := context.WithTimeout(context.Background(), stateTimeout)
	defer cancel()
	if err := t.st.Set(ctx, "llm:"+key, trace+" "+span, trackerTTL); err != nil {
		t.fail(err)
	}
}

func (t *tracker) get(key string) (traceRef, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), stateTimeout)
	defer cancel()
	v, ok, err := t.st.Get(ctx, "llm:"+key)
	if err != nil {
		t.fail(err)
		return traceRef{}, false
	}
	trace, span, found := strings.Cut(v, " ")
	if !ok || !found {
		return traceRef{}, false
	}
	return traceRef{trace: trace, span: span}, true
}

func (t *tracker) fail(err error) {
	now := time.Now().UnixNano()
	last := t.lastErr.Load()
	if now-last > int64(time.Minute) && t.lastErr.CompareAndSwap(last, now) && t.logf != nil {
		t.logf("trace state store: %v (request paths may be split)", err)
	}
}
