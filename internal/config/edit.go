// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// SetSettings changes settings in config.yaml, each given as "section.key"
// (such as "hook.ask") with a plain value, and leaves the rest of the file
// as it was: comments, order and layout. A missing file or section is
// created. The result must still be valid settings, or nothing is written.
// The previous file is copied to $MONITOR_HOME/backups first.
func SetSettings(values [][2]string) error {
	path := SettingsPath()
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	text := string(old)
	for _, kv := range values {
		if text, err = setSetting(text, kv[0], kv[1]); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	s := DefaultSettings()
	if err := s.parse([]byte(text)); err != nil {
		return fmt.Errorf("the change would make %s invalid: %w", path, err)
	}
	if text == string(old) {
		return nil
	}
	mode := fs.FileMode(0o644)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
		backups := filepath.Join(Home(), "backups")
		if err := os.MkdirAll(backups, 0o700); err != nil {
			return err
		}
		name := "config-" + time.Now().Format("20060102-150405.000") + ".yaml"
		if err := os.WriteFile(filepath.Join(backups, name), old, 0o600); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*.yaml")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(text); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

var plainValue = regexp.MustCompile(`^[A-Za-z0-9_.\-]+$`)

// setSetting sets section.key to value in the YAML text, editing only the
// line it is on (or adding one).
func setSetting(text, dotted, value string) (string, error) {
	section, key, ok := strings.Cut(dotted, ".")
	if !ok || section == "" || key == "" || strings.Contains(key, ".") {
		return "", fmt.Errorf("setting %q: expected section.key", dotted)
	}
	if !plainValue.MatchString(value) {
		return "", fmt.Errorf("setting %s: value %q is not a plain word", dotted, value)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return "", err
	}
	lines := strings.Split(text, "\n")
	appendBlock := func() string {
		t := text
		if t != "" && !strings.HasSuffix(t, "\n") {
			t += "\n"
		}
		return t + section + ":\n  " + key + ": " + value + "\n"
	}
	if len(doc.Content) == 0 {
		return appendBlock(), nil
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return "", errors.New("the file is not a mapping of settings")
	}
	var sec *yaml.Node
	var secKey *yaml.Node
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == section {
			secKey, sec = root.Content[i], root.Content[i+1]
		}
	}
	if sec == nil {
		return appendBlock(), nil
	}
	switch {
	case sec.Kind == yaml.ScalarNode && sec.Tag == "!!null":
		// "section:" with nothing under it (maybe a comment after it).
		if sec.Line == secKey.Line && sec.Value != "" {
			return "", fmt.Errorf("%s: cannot edit a value of null here; edit the file by hand", section)
		}
		ln := secKey.Line - 1
		lines = insert(lines, ln+1, strings.Repeat(" ", secKey.Column-1+2)+key+": "+value)
		return strings.Join(lines, "\n"), nil
	case sec.Kind != yaml.MappingNode:
		return "", fmt.Errorf("%s is not a section", section)
	}
	for i := 0; i+1 < len(sec.Content); i += 2 {
		k, v := sec.Content[i], sec.Content[i+1]
		if k.Value != key {
			continue
		}
		if v.Kind != yaml.ScalarNode {
			return "", fmt.Errorf("%s is not a plain value", dotted)
		}
		ln, col := v.Line-1, v.Column-1
		if v.Tag == "!!null" && v.Line == k.Line && v.Value == "" {
			// "key:" with no value: put it after the colon.
			l := lines[k.Line-1]
			c := strings.Index(l[k.Column-1:], ":")
			if c < 0 {
				return "", fmt.Errorf("cannot find %s in the file", dotted)
			}
			at := k.Column - 1 + c + 1
			lines[k.Line-1] = l[:at] + " " + value + l[at:]
			return strings.Join(lines, "\n"), nil
		}
		l := lines[ln]
		end := scalarEnd(l, col)
		if end < 0 {
			return "", fmt.Errorf("cannot find the value of %s in the file", dotted)
		}
		lines[ln] = l[:col] + value + l[end:]
		return strings.Join(lines, "\n"), nil
	}
	// The section exists without the key.
	if sec.Style&yaml.FlowStyle != 0 {
		if sec.Line != secKey.Line {
			return "", fmt.Errorf("%s is written across lines in braces; add %s by hand", section, dotted)
		}
		l := lines[sec.Line-1]
		close := strings.LastIndex(l, "}")
		if close < 0 {
			return "", fmt.Errorf("cannot find the end of %s", section)
		}
		sep := ", "
		if strings.TrimSpace(l[sec.Column:close]) == "" {
			sep = " "
		}
		lines[sec.Line-1] = strings.TrimRight(l[:close], " ") + sep + key + ": " + value + " " + l[close:]
		return strings.Join(lines, "\n"), nil
	}
	first := sec.Content[0]
	lines = insert(lines, secKey.Line, strings.Repeat(" ", first.Column-1)+key+": "+value)
	return strings.Join(lines, "\n"), nil
}

// scalarEnd returns where the scalar that starts at col ends on the line.
func scalarEnd(l string, col int) int {
	if col >= len(l) {
		return -1
	}
	switch l[col] {
	case '"', '\'':
		q := l[col]
		for i := col + 1; i < len(l); i++ {
			if l[i] == '\\' && q == '"' {
				i++
				continue
			}
			if l[i] == q {
				if q == '\'' && i+1 < len(l) && l[i+1] == '\'' {
					i++
					continue
				}
				return i + 1
			}
		}
		return -1
	}
	i := col
	for i < len(l) && !strings.ContainsRune(",}]", rune(l[i])) {
		if l[i] == '#' && i > col && (l[i-1] == ' ' || l[i-1] == '\t') {
			break
		}
		i++
	}
	return len(strings.TrimRight(l[:i], " \t"))
}

func insert(lines []string, at int, line string) []string {
	if at > len(lines) {
		at = len(lines)
	}
	lines = append(lines, "")
	copy(lines[at+1:], lines[at:])
	lines[at] = line
	return lines
}
