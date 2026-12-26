// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package ext

import (
	"context"
	"sync"
	"time"
)

// MemoryState is the in-memory StateStore used by default. It
// holds at most max entries; when full, expired entries are dropped first,
// then everything (losing state only splits request paths).
type MemoryState struct {
	mu        sync.Mutex
	max       int
	m         map[string]memEntry
	lastSweep time.Time
	now       func() time.Time
}

type memEntry struct {
	v       string
	expires time.Time
}

// NewMemoryState returns an empty MemoryState.
func NewMemoryState(max int) *MemoryState {
	if max <= 0 {
		max = 100_000
	}
	return &MemoryState{max: max, m: map[string]memEntry{}, now: time.Now}
}

// Get implements StateStore.
func (s *MemoryState) Get(_ context.Context, key string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[key]
	if !ok || !s.now().Before(e.expires) {
		return "", false, nil
	}
	return e.v, true, nil
}

// Set implements StateStore.
func (s *MemoryState) Set(_ context.Context, key, value string, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if len(s.m) >= s.max || now.Sub(s.lastSweep) > 10*time.Minute {
		for k, e := range s.m {
			if !now.Before(e.expires) {
				delete(s.m, k)
			}
		}
		if len(s.m) >= s.max {
			s.m = map[string]memEntry{}
		}
		s.lastSweep = now
	}
	s.m[key] = memEntry{v: value, expires: now.Add(ttl)}
	return nil
}
