// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"strings"
	"testing"

	"github.com/Andrej997/local-ai-monitor/internal/policy"
)

// The policy "monitor policy init" writes must load, commented-out
// examples included.
func TestExamplePolicyParses(t *testing.T) {
	if _, err := policy.Parse([]byte(examplePolicy)); err != nil {
		t.Fatalf("example policy: %v", err)
	}
	// Only the rule lines: "  # - name:" and "  #   match:".
	uncommented := strings.NewReplacer("\n  # - ", "\n  - ", "\n  #   ", "\n    ").Replace(examplePolicy)
	if _, err := policy.Parse([]byte(uncommented)); err != nil {
		t.Fatalf("example policy with every example on: %v", err)
	}
}
