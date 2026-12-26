// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package ext

import "github.com/Andrej997/local-ai-monitor/internal/config"

// Paths are the files of this installation, after MONITOR_* overrides.
type Paths struct {
	Home   string // data directory ($MONITOR_HOME, default ~/.monitor)
	DB     string // event database
	Policy string // policy file
	Config string // settings file
}

// DefaultPaths returns the paths in effect for this process.
func DefaultPaths() Paths {
	return Paths{Home: config.Home(), DB: config.DBPath(), Policy: config.PolicyPath(), Config: config.SettingsPath()}
}
