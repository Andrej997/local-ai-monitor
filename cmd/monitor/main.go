// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Command monitor observes and enforces policy on AI agent traffic to MCP
// servers and LLM APIs.
package main

import (
	"os"

	"github.com/Andrej997/local-ai-monitor/pkg/app"
	"github.com/Andrej997/local-ai-monitor/pkg/ext"
)

func main() {
	os.Exit(app.Main(os.Args[1:], ext.Set{}))
}
