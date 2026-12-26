// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package exttest has conformance tests that implementations of the
// extension interfaces should pass.
package exttest

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Andrej997/local-ai-monitor/pkg/ext"
)

// StateStore checks the StateStore contract: values round-trip, overwrite,
// expire after their TTL, unknown keys miss, and concurrent use is safe.
func StateStore(t *testing.T, s ext.StateStore) {
	t.Helper()
	ctx := context.Background()
	if _, ok, err := s.Get(ctx, "exttest:missing"); ok || err != nil {
		t.Fatalf("missing key: ok=%v err=%v", ok, err)
	}
	if err := s.Set(ctx, "exttest:a", "1", time.Minute); err != nil {
		t.Fatal(err)
	}
	if v, ok, err := s.Get(ctx, "exttest:a"); v != "1" || !ok || err != nil {
		t.Fatalf("get: %q %v %v", v, ok, err)
	}
	s.Set(ctx, "exttest:a", "2 with\x00bytes", time.Minute)
	if v, _, _ := s.Get(ctx, "exttest:a"); v != "2 with\x00bytes" {
		t.Fatalf("overwrite: %q", v)
	}
	s.Set(ctx, "exttest:short", "x", 50*time.Millisecond)
	time.Sleep(1100 * time.Millisecond) // second-granularity stores round up
	if _, ok, _ := s.Get(ctx, "exttest:short"); ok {
		t.Fatal("value did not expire")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				k := fmt.Sprintf("exttest:c%d-%d", i, j)
				s.Set(ctx, k, k, time.Minute)
				if v, ok, _ := s.Get(ctx, k); !ok || v != k {
					t.Errorf("concurrent %s: %q %v", k, v, ok)
				}
			}
		}(i)
	}
	wg.Wait()
}
