// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestStablePath(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	file := func(p string) string {
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	link := func(target, p string) string {
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	noPath := func(string) (string, error) { return "", errors.New("not found") }

	cask := file("Caskroom/local-ai-monitor/0.3.0/monitor")
	brewBin := link(cask, "bin/monitor")
	cellar := file("Cellar/local-ai-monitor/0.3.0/bin/monitor")
	opt := link(filepath.Join(root, "Cellar/local-ai-monitor/0.3.0"), "opt/local-ai-monitor")
	plain := file("home/.local/bin/monitor")
	plainLink := link(plain, "home/go/bin/monitor")

	tests := []struct {
		name, exe, real string
		lookPath        func(string) (string, error)
		want            string
	}{
		{"plain binary", plain, plain, noPath, plain},
		{"plain symlink resolves", plainLink, plain, noPath, plain},
		// macOS reports the path the binary was started by.
		{"cask started by its link", brewBin, cask, noPath, brewBin},
		// Linux reports the resolved path: find the link on PATH.
		{"cask found on PATH", cask, cask, func(string) (string, error) { return brewBin, nil }, brewBin},
		{"formula via opt", cellar, cellar, noPath, filepath.Join(opt, "bin/monitor")},
		{"no stable link", cask, cask, noPath, cask},
		{"PATH has another binary", cask, cask, func(string) (string, error) { return plain, nil }, cask},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := stablePath(tt.exe, tt.real, tt.lookPath); got != tt.want {
				t.Errorf("stablePath(%s) = %s, want %s", tt.exe, got, tt.want)
			}
		})
	}
}
