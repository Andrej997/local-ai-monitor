// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package approval

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/policy"
)

func TestNewGrantLimits(t *testing.T) {
	now := time.Now()
	call := GrantFor{Kind: "tool", Server: "claude-code", Tool: "Edit", Rule: "confirm-edits", SessionID: "s1"}
	for name, c := range map[string]struct {
		for_    GrantFor
		sc      Scope
		wantErr string
		wantDur time.Duration
	}{
		"one hour":          {call, Scope{For: time.Hour}, "", time.Hour},
		"session":           {call, Scope{Session: true}, "", SessionGrant},
		"session capped":    {call, Scope{Session: true, For: 48 * time.Hour}, "", SessionGrant},
		"too long":          {call, Scope{For: 25 * time.Hour}, "from 1m0s to 24h0m0s", 0},
		"too short":         {call, Scope{For: time.Second}, "from 1m0s", 0},
		"no scope":          {call, Scope{}, "from 1m0s", 0},
		"self-protection":   {GrantFor{Kind: "tool", Server: "claude-code", Tool: "Bash", Rule: policy.ProtectRule}, Scope{For: time.Hour}, "self-protection", 0},
		"no rule":           {GrantFor{Kind: "tool", Server: "claude-code", Tool: "Bash"}, Scope{For: time.Hour}, "ask rule", 0},
		"session needed":    {GrantFor{Kind: "tool", Server: "s", Tool: "t", Rule: "r"}, Scope{Session: true}, "no session", 0},
		"relative folder":   {call, Scope{For: time.Hour, Path: "src"}, "absolute", 0},
		"root folder":       {call, Scope{For: time.Hour, Path: "/"}, "root", 0},
		"llm with a folder": {GrantFor{Kind: "llm", Provider: "anthropic", Model: "m", Rule: "r"}, Scope{For: time.Hour, Path: "/x"}, "no paths", 0},
	} {
		g, err := NewGrant(c.for_, c.sc, "ana", "web", now)
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("%s: error %v, want %q", name, err, c.wantErr)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := g.Expires.Sub(g.Created); got != c.wantDur {
			t.Errorf("%s: lasts %s, want %s", name, got, c.wantDur)
		}
		if (g.SessionID != "") != c.sc.Session {
			t.Errorf("%s: session %q", name, g.SessionID)
		}
	}
}

func TestMatchGrant(t *testing.T) {
	st, _ := openStore(t)
	ctx := context.Background()
	now := time.Now()
	ap := &Store{St: st, Wait: time.Second, Now: func() time.Time { return now }}
	edit := func(session, path string) Request {
		return Request{Kind: "tool", Server: "claude-code", Tool: "Edit", Rule: "confirm-edits", SessionID: session,
			Args: map[string]any{"file_path": path, "old_string": "a", "new_string": "b"}}
	}
	if id := ap.Grant(ctx, edit("s1", "/work/app/main.go")); id != "" {
		t.Fatal("matched with no grants")
	}

	mk := func(c GrantFor, sc Scope) string {
		g, err := NewGrant(c, sc, "ana", "web", now)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.CreateGrant(ctx, g); err != nil {
			t.Fatal(err)
		}
		return g.ID
	}
	sessionGrant := mk(GrantFor{Kind: "tool", Server: "claude-code", Tool: "Edit", Rule: "confirm-edits", SessionID: "s1"},
		Scope{Session: true, Path: "/work/app"})

	for name, c := range map[string]struct {
		r    Request
		want bool
	}{
		"same session, under the folder":    {edit("s1", "/work/app/main.go"), true},
		"folder itself":                     {edit("s1", "/work/app"), true},
		"cleaned path escapes":              {edit("s1", "/work/app/../secrets/x"), false},
		"sibling with the same prefix":      {edit("s1", "/work/application/x"), false},
		"other session":                     {edit("s2", "/work/app/main.go"), false},
		"relative path":                     {edit("s1", "app/main.go"), false},
		"other tool":                        {Request{Kind: "tool", Server: "claude-code", Tool: "Write", Rule: "confirm-edits", SessionID: "s1", Args: map[string]any{"file_path": "/work/app/x"}}, false},
		"other rule":                        {Request{Kind: "tool", Server: "claude-code", Tool: "Edit", Rule: "other", SessionID: "s1", Args: map[string]any{"file_path": "/work/app/x"}}, false},
		"a command is never under a folder": {Request{Kind: "tool", Server: "claude-code", Tool: "Edit", Rule: "confirm-edits", SessionID: "s1", Args: map[string]any{"file_path": "/work/app/x", "command": "rm -rf /"}}, false},
		"no paths at all":                   {Request{Kind: "tool", Server: "claude-code", Tool: "Edit", Rule: "confirm-edits", SessionID: "s1", Args: map[string]any{"old_string": "a"}}, false},
	} {
		if got := ap.Grant(ctx, c.r) != ""; got != c.want {
			t.Errorf("%s: matched %v, want %v", name, got, c.want)
		}
	}

	// Asking goes through without monitor serve when a grant covers the call.
	if out := ap.Ask(ctx, edit("s1", "/work/app/a.go")); out != Granted {
		t.Fatalf("Ask with a grant: %s", out)
	}
	if out := ap.Ask(ctx, edit("s2", "/work/app/a.go")); out != Unavailable {
		t.Fatalf("Ask without a grant and without serve: %s", out)
	}
	g, _ := st.Grant(ctx, sessionGrant)
	if g.Uses < 2 || g.LastUsed.IsZero() {
		t.Fatalf("uses not counted: %+v", g)
	}

	// Revoked and expired grants do not match.
	if ok, err := st.RevokeGrant(ctx, sessionGrant, now); !ok || err != nil {
		t.Fatalf("revoke: %v %v", ok, err)
	}
	if ap.Grant(ctx, edit("s1", "/work/app/main.go")) != "" {
		t.Fatal("revoked grant matched")
	}
	mk(GrantFor{Kind: "llm", Provider: "anthropic", Model: "claude-opus-5-5", Rule: "no-opus"}, Scope{For: time.Hour})
	opus := Request{Kind: "llm", Provider: "anthropic", Model: "claude-opus-5-5", Rule: "no-opus", SessionID: "t9"}
	if ap.Grant(ctx, opus) == "" {
		t.Fatal("LLM grant for all sessions did not match")
	}
	later := &Store{St: st, Now: func() time.Time { return now.Add(61 * time.Minute) }}
	if later.Grant(ctx, opus) != "" {
		t.Fatal("expired grant matched")
	}

	// The self-protection rule never matches, even with a grant in the table.
	g2, _ := NewGrant(GrantFor{Kind: "tool", Server: "claude-code", Tool: "Bash", Rule: "x"}, Scope{For: time.Hour}, "", "", now)
	g2.Rule = policy.ProtectRule
	if err := st.CreateGrant(ctx, g2); err != nil {
		t.Fatal(err)
	}
	if ap.Grant(ctx, Request{Kind: "tool", Server: "claude-code", Tool: "Bash", Rule: policy.ProtectRule}) != "" {
		t.Fatal("a grant covered the self-protection")
	}
}

func TestArgsUnderURIs(t *testing.T) {
	if !ArgsUnder(map[string]any{"uri": "file:///work/app/a.txt"}, "/work/app") {
		t.Error("file URI under the folder")
	}
	if ArgsUnder(map[string]any{"uri": "https://example.com/work/app"}, "/work/app") {
		t.Error("web URI counted as a path")
	}
	if !ArgsUnder(map[string]any{"edits": []any{map[string]any{"file_path": "/work/app/a"}, map[string]any{"file_path": "/work/app/b"}}}, "/work/app") {
		t.Error("nested paths")
	}
	if ArgsUnder(map[string]any{"paths": []any{"/work/app/a", "/etc/passwd"}}, "/work/app") {
		t.Error("one path outside the folder")
	}
}
