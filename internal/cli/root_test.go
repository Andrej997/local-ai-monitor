// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"testing"

	"github.com/Andrej997/local-ai-monitor/pkg/ext"
)

func TestRunDispatchesExtensionCommands(t *testing.T) {
	var got []string
	code := Run([]string{"audit", "verify", "-x"}, ext.Set{Name: "my-monitor", Commands: []ext.Command{
		{Name: "audit", Usage: "audit verify", Summary: "check the audit log", Run: func(a []string) int { got = a; return 7 }},
	}})
	if code != 7 || len(got) != 2 || got[0] != "verify" {
		t.Fatalf("code %d args %v", code, got)
	}
	if u := fullUsage(); !contains(u, "Commands of my-monitor") || !contains(u, "check the audit log") {
		t.Fatalf("usage: %s", u)
	}
	Run([]string{"version"}, ext.Set{}) // back to the defaults
	if exts.Name != "local-ai-monitor" || len(exts.Commands) != 0 {
		t.Fatal("defaults not restored")
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
