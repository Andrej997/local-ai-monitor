// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package app is the public entry point of the monitor command line. The
// monitor binary (cmd/monitor) calls Main with no extensions; another
// module builds its own binary by calling Main with an ext.Set:
//
//	func main() {
//		os.Exit(app.Main(os.Args[1:], ext.Set{Name: "my-monitor", Audit: ...}))
//	}
package app

import (
	"github.com/Andrej997/local-ai-monitor/internal/cli"
	"github.com/Andrej997/local-ai-monitor/pkg/ext"
)

// Main runs the command line with the given extensions and returns the
// process exit code.
func Main(args []string, set ext.Set) int { return cli.Run(args, set) }

// Version is the version of this module's command line.
func Version() string { return cli.Version }
