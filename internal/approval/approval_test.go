// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package approval

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

func openStore(t *testing.T) (*sqlite.Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "m.db")
	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st, path
}

func beat(t *testing.T, st *sqlite.Store) {
	t.Helper()
	if err := st.SetMeta(context.Background(), HeartbeatKey, strconv.FormatInt(time.Now().UnixNano(), 10)); err != nil {
		t.Fatal(err)
	}
}

// pendingID waits until the waiter has written its request.
func pendingID(t *testing.T, st *sqlite.Store) sqlite.Approval {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		list, err := st.Approvals(context.Background(), 0)
		if err == nil && len(list) > 0 {
			return list[0]
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no pending approval appeared")
	return sqlite.Approval{}
}

func TestApproveAcrossProcesses(t *testing.T) {
	waiterDB, path := openStore(t)
	serveDB, err := sqlite.Open(path) // a second connection, as monitor serve has
	if err != nil {
		t.Fatal(err)
	}
	defer serveDB.Close()
	beat(t, serveDB)

	ap := &Store{St: waiterDB, Wait: 5 * time.Second}
	done := make(chan Outcome, 1)
	go func() {
		done <- ap.Ask(context.Background(), Request{Kind: "tool", Server: "fs", Tool: "move_file", Rule: "confirm",
			Args: map[string]any{"source": "/a", "password": "hunter2"}})
	}()
	a := pendingID(t, serveDB)
	if a.State != sqlite.ApprovalPending || a.Tool != "move_file" || !strings.Contains(a.ArgsPreview, `"source":"/a"`) || strings.Contains(a.ArgsPreview, "hunter2") {
		t.Fatalf("pending = %+v", a)
	}
	if ok, err := serveDB.SettleApproval(context.Background(), a.ID, sqlite.ApprovalApproved, time.Now()); !ok || err != nil {
		t.Fatalf("settle: %v %v", ok, err)
	}
	select {
	case o := <-done:
		if o != Approved {
			t.Fatalf("outcome %s", o)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiter did not see the decision")
	}
	// The decision cannot be changed, and the preview is gone.
	if ok, _ := serveDB.SettleApproval(context.Background(), a.ID, sqlite.ApprovalDenied, time.Now()); ok {
		t.Fatal("a settled request was changed")
	}
	list, _ := serveDB.Approvals(context.Background(), 5)
	if len(list) != 1 || list[0].State != sqlite.ApprovalApproved || list[0].ArgsPreview != "" {
		t.Fatalf("after decision: %+v", list)
	}
}

func TestDenyAndExpire(t *testing.T) {
	st, _ := openStore(t)
	beat(t, st)
	ap := &Store{St: st, Wait: 400 * time.Millisecond}

	done := make(chan Outcome, 1)
	go func() { done <- ap.Ask(context.Background(), Request{Kind: "tool", Tool: "x"}) }()
	a := pendingID(t, st)
	st.SettleApproval(context.Background(), a.ID, sqlite.ApprovalDenied, time.Now())
	if o := <-done; o != Denied {
		t.Fatalf("outcome %s", o)
	}

	start := time.Now()
	if o := ap.Ask(context.Background(), Request{Kind: "tool", Tool: "y"}); o != Expired {
		t.Fatalf("outcome %s", o)
	}
	if time.Since(start) < 350*time.Millisecond {
		t.Fatal("expired too early")
	}
	// A click after the deadline must not approve it.
	list, _ := st.Approvals(context.Background(), 5)
	last := list[len(list)-1]
	if last.State != sqlite.ApprovalExpired {
		t.Fatalf("state %s", last.State)
	}
	if ok, _ := st.SettleApproval(context.Background(), last.ID, sqlite.ApprovalApproved, time.Now()); ok {
		t.Fatal("late approval accepted")
	}
}

func TestUnavailableWithoutServe(t *testing.T) {
	st, _ := openStore(t)
	ap := &Store{St: st, Wait: time.Minute}
	start := time.Now()
	if o := ap.Ask(context.Background(), Request{Kind: "tool"}); o != Unavailable {
		t.Fatalf("outcome %s", o)
	}
	if time.Since(start) > time.Second {
		t.Fatal("must not wait when nobody can approve")
	}
	// A stale heartbeat (serve stopped) counts as not running.
	st.SetMeta(context.Background(), HeartbeatKey, strconv.FormatInt(time.Now().Add(-time.Minute).UnixNano(), 10))
	if o := ap.Ask(context.Background(), Request{Kind: "tool"}); o != Unavailable {
		t.Fatalf("stale heartbeat: %s", o)
	}
	if o := (*Store)(nil).Ask(context.Background(), Request{}); o != Unavailable {
		t.Fatal("nil store")
	}
}

func TestCanceledByContext(t *testing.T) {
	st, _ := openStore(t)
	beat(t, st)
	ap := &Store{St: st, Wait: time.Minute}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan Outcome, 1)
	go func() { done <- ap.Ask(ctx, Request{Kind: "llm", Provider: "anthropic", Model: "m"}) }()
	a := pendingID(t, st)
	cancel()
	if o := <-done; o != Canceled {
		t.Fatalf("outcome %s", o)
	}
	if s, _ := st.ApprovalState(context.Background(), a.ID); s != sqlite.ApprovalCanceled {
		t.Fatalf("state %s", s)
	}
}

func TestHostHeartbeat(t *testing.T) {
	st, _ := openStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { (&Host{St: st}).Run(ctx); close(done) }()
	deadline := time.Now().Add(2 * time.Second)
	for !ServeRunning(context.Background(), st, time.Now()) {
		if time.Now().After(deadline) {
			t.Fatal("no heartbeat")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if ServeRunning(context.Background(), st, time.Now()) {
		t.Fatal("heartbeat must be cleared on shutdown")
	}
}

func TestMessage(t *testing.T) {
	for o, want := range map[Outcome]string{Denied: "denied", Expired: "within 1m0s", Unavailable: "monitor serve", Canceled: "canceled"} {
		if m := Message(o, "r", time.Minute); !strings.Contains(m, want) || !strings.Contains(m, `"r"`) {
			t.Errorf("%s: %q", o, m)
		}
	}
}
