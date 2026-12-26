// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package config resolves where monitor keeps its files.
package config

import (
	"os"
	"path/filepath"
)

// Home is the data directory: $MONITOR_HOME, or ~/.monitor.
func Home() string {
	if h := os.Getenv("MONITOR_HOME"); h != "" {
		return h
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".monitor"
	}
	return filepath.Join(home, ".monitor")
}

// PolicyPath is the policy file: $MONITOR_POLICY, or $MONITOR_HOME/policy.yaml.
func PolicyPath() string {
	if p := os.Getenv("MONITOR_POLICY"); p != "" {
		return p
	}
	return filepath.Join(Home(), "policy.yaml")
}

// DBPath is the event database: $MONITOR_DB, or $MONITOR_HOME/monitor.db.
func DBPath() string {
	if p := os.Getenv("MONITOR_DB"); p != "" {
		return p
	}
	return filepath.Join(Home(), "monitor.db")
}
