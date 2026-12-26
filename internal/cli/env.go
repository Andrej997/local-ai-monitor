// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"flag"
	"fmt"
	"os"
)

// runEnv prints the variables that send an agent's LLM calls through
// `monitor serve`, for eval "$(monitor env)" in a shell.
func runEnv(args []string) int {
	fs := flag.NewFlagSet("env", flag.ContinueOnError)
	addr := fs.String("addr", DefaultAddr, "address of `monitor serve`")
	unset := fs.Bool("unset", false, "print commands that remove the variables")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *unset {
		fmt.Println("unset ANTHROPIC_BASE_URL OPENAI_BASE_URL")
		return 0
	}
	fmt.Printf("export ANTHROPIC_BASE_URL=http://%s/anthropic\n", *addr)
	fmt.Printf("export OPENAI_BASE_URL=http://%s/openai/v1\n", *addr)
	fmt.Fprintln(os.Stderr, "# LLM calls from this shell now go through the monitor; `monitor serve` must be running.")
	return 0
}
