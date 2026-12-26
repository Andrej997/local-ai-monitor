// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package pipeline moves spans off the hot path into storage.
package pipeline

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
)

// Inserter stores a batch of spans.
type Inserter interface {
	Insert(ctx context.Context, spans []*event.Span) error
}

const (
	batchSize     = 256
	flushInterval = 100 * time.Millisecond
	criticalWait  = time.Second
)

// AsyncWriter is an event.Sink that batches spans and writes them in the
// background. Ordinary spans are dropped when the buffer is full, so the
// traffic never waits for storage; critical spans wait up to a second.
type AsyncWriter struct {
	dst  Inserter
	logf func(string, ...any)

	mu      sync.RWMutex // guards closed against sends on a closed channel
	closed  bool
	ch      chan *event.Span
	done    chan struct{}
	dropped atomic.Int64

	lastErrLog time.Time
}

// NewAsyncWriter starts a writer with room for buf pending spans.
func NewAsyncWriter(dst Inserter, buf int, logf func(string, ...any)) *AsyncWriter {
	w := &AsyncWriter{dst: dst, logf: logf, ch: make(chan *event.Span, buf), done: make(chan struct{})}
	go w.loop()
	return w
}

// Emit implements event.Sink.
func (w *AsyncWriter) Emit(s *event.Span, critical bool) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed {
		w.dropped.Add(1)
		return
	}
	if critical {
		t := time.NewTimer(criticalWait)
		defer t.Stop()
		select {
		case w.ch <- s:
		case <-t.C:
			w.dropped.Add(1)
		}
		return
	}
	select {
	case w.ch <- s:
	default:
		w.dropped.Add(1)
	}
}

// Close flushes what is buffered, waiting at most timeout, and returns how
// many spans were dropped over the writer's lifetime.
func (w *AsyncWriter) Close(timeout time.Duration) int64 {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.ch)
	}
	w.mu.Unlock()
	select {
	case <-w.done:
	case <-time.After(timeout):
		w.logf("event writer did not finish in %s; some events may be lost", timeout)
	}
	return w.dropped.Load()
}

func (w *AsyncWriter) loop() {
	defer close(w.done)
	batch := make([]*event.Span, 0, batchSize)
	tick := time.NewTicker(flushInterval)
	defer tick.Stop()

	flush := func() {
		if len(batch) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := w.dst.Insert(ctx, batch)
		cancel()
		if err != nil {
			w.dropped.Add(int64(len(batch)))
			if time.Since(w.lastErrLog) > time.Minute {
				w.logf("cannot write events: %v", err)
				w.lastErrLog = time.Now()
			}
		}
		batch = batch[:0]
	}

	for {
		select {
		case s, ok := <-w.ch:
			if !ok {
				flush()
				return
			}
			batch = append(batch, s)
			if len(batch) >= batchSize {
				flush()
			}
		case <-tick.C:
			flush()
		}
	}
}
