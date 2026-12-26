// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/config"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

// runPrune deletes recorded requests older than a given age right away
// (`monitor serve` also does this every hour, with the configured retention).
func runPrune(args []string) int {
	fs := flag.NewFlagSet("prune", flag.ContinueOnError)
	older := fs.String("older-than", "", "delete requests older than this, e.g. 7d or 12h (default: the configured retention)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	keep := time.Duration(0)
	if *older != "" {
		d, err := config.ParseRetention(*older)
		if err != nil || d == 0 {
			fmt.Fprintf(os.Stderr, "--older-than: expected a duration such as 7d or 12h\n")
			return 2
		}
		keep = d
	} else {
		s, err := config.LoadSettings()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if s.Retention == 0 {
			fmt.Println("Retention is off (keep forever); give --older-than to delete anyway.")
			return 0
		}
		keep = s.Retention
	}
	st, err := sqlite.Open(config.DBPath())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer st.Close()
	n, err := st.Prune(context.Background(), time.Now().Add(-keep))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Printf("Deleted %d requests older than %s (with their captured content) from %s\n", n, config.FormatRetention(keep), config.DBPath())
	return 0
}
