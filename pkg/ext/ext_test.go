// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package ext_test

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/Andrej997/local-ai-monitor/pkg/ext"
	"github.com/Andrej997/local-ai-monitor/pkg/ext/exttest"
)

func TestMemoryState(t *testing.T) { exttest.StateStore(t, ext.NewMemoryState(1000)) }

func TestMemoryStateCap(t *testing.T) {
	s := ext.NewMemoryState(10)
	for i := 0; i < 25; i++ {
		s.Set(context.Background(), string(rune('a'+i)), "v", 3600e9)
	}
	if _, ok, _ := s.Get(context.Background(), "y"); !ok {
		t.Fatal("the newest entry must survive a full store")
	}
}

func TestDefaults(t *testing.T) {
	s := ext.Set{}.Defaults()
	p, err := s.Auth.Authenticate(httptest.NewRequest("GET", "/", nil))
	if err != nil || p.ID != "local" {
		t.Fatal("local auth")
	}
	if s.Authz.Authorize(context.Background(), p, ext.ActionDecideApproval, "x") != nil {
		t.Fatal("allow all")
	}
	local := ext.Decision{Action: ext.Deny, Rule: "r", Enforced: true}
	if d := s.Policy.Decide(context.Background(), ext.PolicyRequest{}, local); d != local {
		t.Fatal("local policy must return the local decision")
	}
	if s.Name != "local-ai-monitor" {
		t.Fatal("name")
	}
}
