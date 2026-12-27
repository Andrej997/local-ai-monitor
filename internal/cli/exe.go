// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// stableExe is the path of this binary to write into client configs, the
// Claude Code hooks and the service unit. It is normally the symlink-free
// path, but a package manager that keeps each version in its own folder
// (Homebrew's Cellar and Caskroom) deletes that folder on upgrade, so for
// those the stable link that points into it is kept instead.
func stableExe() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if exe, err = filepath.Abs(exe); err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return "", err
	}
	return stablePath(exe, real, exec.LookPath), nil
}

// stablePath picks the path to keep for a binary started as exe that
// resolves to real. lookPath finds a command on PATH.
func stablePath(exe, real string, lookPath func(string) (string, error)) string {
	if !versioned(real) {
		return real
	}
	same := func(p string) bool {
		if p == "" || versioned(p) {
			return false
		}
		r, err := filepath.EvalSymlinks(p)
		return err == nil && r == real
	}
	var candidates []string
	candidates = append(candidates, exe)
	if p, err := lookPath(filepath.Base(real)); err == nil {
		if abs, err := filepath.Abs(p); err == nil {
			candidates = append(candidates, abs)
		}
	}
	// Formula: <prefix>/Cellar/<name>/<version>/bin/x → <prefix>/opt/<name>/bin/x
	sep := string(filepath.Separator)
	if i := strings.Index(real, sep+"Cellar"+sep); i >= 0 {
		rest := strings.SplitN(real[i+len(sep+"Cellar"+sep):], sep, 3)
		if len(rest) == 3 {
			candidates = append(candidates, filepath.Join(real[:i], "opt", rest[0], rest[2]))
		}
	}
	for _, c := range candidates {
		if same(c) {
			return c
		}
	}
	return real
}

// versioned reports whether p lies in a folder that a package manager
// replaces on every upgrade.
func versioned(p string) bool {
	sep := string(filepath.Separator)
	return strings.Contains(p, sep+"Cellar"+sep) || strings.Contains(p, sep+"Caskroom"+sep)
}
