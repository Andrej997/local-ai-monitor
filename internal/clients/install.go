// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package clients

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/upstream"
)

// Actions reported per server.
const (
	ActionWrapped   = "wrapped"
	ActionUnwrapped = "unwrapped"
	ActionAlready   = "already"
	ActionSkipped   = "skipped"
)

// Options control Install and Uninstall.
type Options struct {
	MonitorPath string // absolute path of the monitor binary
	Remote      bool   // also route remote (HTTP) servers through `monitor serve`
	ProxyAddr   string // where `monitor serve` listens, e.g. 127.0.0.1:8787
	DryRun      bool
	BackupDir   string

	// Servers is the remote-server registry (servers.yaml). Install adds
	// routes to it; SaveServers persists it before a client file is written.
	Servers     *upstream.File
	SaveServers func() error
}

// Change is what happened (or would happen) to one server entry.
type Change struct {
	Scope  string
	Server string
	Action string
	Note   string
}

// Result is the outcome for one client file.
type Result struct {
	Client  Client
	Missing bool // the file does not exist: client not installed
	Changes []Change
	Written bool
	Backup  string
}

type entryFunc func(scope, name string, e *object) (Change, bool)

// Install routes every MCP server in the client's file through the monitor.
func Install(c Client, opt Options) (Result, error) {
	return process(c, opt, func(scope, name string, e *object) (Change, bool) {
		return wrapEntry(opt, scope, name, e)
	})
}

// Uninstall restores the original server entries.
func Uninstall(c Client, opt Options) (Result, error) {
	return process(c, opt, func(scope, name string, e *object) (Change, bool) {
		return unwrapEntry(opt, scope, name, e)
	})
}

type kind int

const (
	kindUnknown kind = iota
	kindStdio
	kindHTTP
	kindSSE
	kindWrapped
	kindWrappedRemote
)

func classify(e *object, opt Options) kind {
	if cmd, ok := e.str("command"); ok {
		args, _ := e.strings("args")
		if isMonitor(cmd, opt.MonitorPath) && len(args) > 0 && args[0] == "wrap" {
			return kindWrapped
		}
		return kindStdio
	}
	raw, ok := e.str("url")
	if !ok {
		return kindUnknown
	}
	u, err := url.Parse(raw)
	if err != nil {
		return kindUnknown
	}
	if isLoopback(u.Hostname()) && strings.HasPrefix(u.Path, "/mcp/") {
		return kindWrappedRemote
	}
	typ, _ := e.str("type")
	switch {
	case typ == "sse", typ == "" && strings.HasSuffix(strings.TrimRight(u.Path, "/"), "/sse"):
		return kindSSE
	case typ == "" || typ == "http" || typ == "streamable-http":
		return kindHTTP
	}
	return kindUnknown
}

func isMonitor(cmd, self string) bool {
	return cmd == self || strings.TrimSuffix(filepath.Base(cmd), ".exe") == "monitor"
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func wrapEntry(opt Options, scope, name string, e *object) (Change, bool) {
	ch := Change{Scope: scope, Server: name}
	switch classify(e, opt) {
	case kindWrapped, kindWrappedRemote:
		ch.Action = ActionAlready
		return ch, false

	case kindStdio:
		cmd, _ := e.str("command")
		args, ok := e.strings("args")
		if !ok {
			ch.Action, ch.Note = ActionSkipped, "args is not a list of strings"
			return ch, false
		}
		e.setValue("command", opt.MonitorPath)
		e.setValue("args", append([]string{"wrap", "--name", name, "--", cmd}, args...))
		ch.Action = ActionWrapped
		return ch, true

	case kindHTTP:
		if !opt.Remote {
			ch.Action, ch.Note = ActionSkipped, "remote server; add --remote to route it through `monitor serve`"
			return ch, false
		}
		raw, _ := e.str("url")
		if _, err := upstream.ParseURL(raw); err != nil {
			ch.Action, ch.Note = ActionSkipped, err.Error()
			return ch, false
		}
		route := opt.Servers.Add(name, raw)
		e.setValue("url", "http://"+opt.ProxyAddr+"/mcp/"+route)
		ch.Action, ch.Note = ActionWrapped, "remote; needs `monitor serve` running"
		return ch, true

	case kindSSE:
		ch.Action, ch.Note = ActionSkipped, "legacy SSE transport is not supported"
		return ch, false
	}
	ch.Action, ch.Note = ActionSkipped, "unrecognized entry"
	return ch, false
}

func unwrapEntry(opt Options, scope, name string, e *object) (Change, bool) {
	ch := Change{Scope: scope, Server: name}
	switch classify(e, opt) {
	case kindWrapped:
		args, _ := e.strings("args")
		sep := -1
		for i, a := range args {
			if a == "--" {
				sep = i
				break
			}
		}
		if sep < 0 || sep+1 >= len(args) {
			ch.Action, ch.Note = ActionSkipped, "cannot find the original command; restore it from a backup"
			return ch, false
		}
		e.setValue("command", args[sep+1])
		if rest := args[sep+2:]; len(rest) > 0 {
			e.setValue("args", rest)
		} else {
			e.del("args")
		}
		ch.Action = ActionUnwrapped
		return ch, true

	case kindWrappedRemote:
		raw, _ := e.str("url")
		u, _ := url.Parse(raw)
		route := strings.TrimPrefix(u.Path, "/mcp/")
		s, ok := opt.Servers.Servers[route]
		if !ok {
			ch.Action, ch.Note = ActionSkipped, "original URL not in servers.yaml; restore it from a backup"
			return ch, false
		}
		e.setValue("url", s.URL)
		ch.Action = ActionUnwrapped
		return ch, true
	}
	return ch, false // not ours: nothing to report
}

// process applies fn to every server entry of the client's file and writes
// the file back if anything changed. If the file changes on disk while we
// work (the client saving its own state), it starts over.
func process(c Client, opt Options, fn entryFunc) (Result, error) {
	res := Result{Client: c}
	for attempt := 0; attempt < 3; attempt++ {
		data, err := os.ReadFile(c.Path)
		if errors.Is(err, fs.ErrNotExist) {
			res.Missing = true
			return res, nil
		}
		if err != nil {
			return res, err
		}
		before, err := os.Stat(c.Path)
		if err != nil {
			return res, err
		}
		root, err := parseObject(data)
		if err != nil {
			return res, fmt.Errorf("%s is not valid JSON (%v); left unchanged", c.Path, err)
		}

		res.Changes = nil
		changed := false
		for _, sp := range c.serverMaps(root) {
			ok := updateAt(root, sp.path, func(servers *object) bool {
				modified := false
				for _, name := range servers.keys {
					entry, isObj := servers.child(name)
					if !isObj {
						continue
					}
					ch, mod := fn(sp.scope, name, entry)
					if ch.Action != "" {
						res.Changes = append(res.Changes, ch)
					}
					if mod {
						servers.set(name, entry.marshal())
						modified = true
					}
				}
				return modified
			})
			changed = changed || ok
		}
		if !changed || opt.DryRun {
			return res, nil
		}

		out := pretty(root.marshal())
		if bytes.HasSuffix(data, []byte("\n")) {
			out = append(out, '\n')
		}
		if opt.SaveServers != nil {
			if err := opt.SaveServers(); err != nil {
				return res, fmt.Errorf("save servers.yaml: %w", err)
			}
		}
		// Did the client rewrite the file meanwhile? Then start over.
		if now, err := os.Stat(c.Path); err != nil || !now.ModTime().Equal(before.ModTime()) || now.Size() != before.Size() {
			continue
		}
		backup, err := writeBackup(opt.BackupDir, c, data)
		if err != nil {
			return res, fmt.Errorf("backup: %w", err)
		}
		res.Backup = backup
		if err := atomicWrite(c.Path, out, before.Mode().Perm()); err != nil {
			return res, err
		}
		res.Written = true
		return res, nil
	}
	return res, fmt.Errorf("%s kept changing while it was being updated; close %s and try again", c.Path, c.Name)
}

// updateAt runs f on the object at path (if every step exists and is an
// object) and writes changes back up the chain.
func updateAt(root *object, path []string, f func(*object) bool) bool {
	if len(path) == 0 {
		return f(root)
	}
	child, ok := root.child(path[0])
	if !ok {
		return false
	}
	changed := updateAt(child, path[1:], f)
	if changed {
		root.set(path[0], child.marshal())
	}
	return changed
}

func writeBackup(dir string, c Client, data []byte) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	name := fmt.Sprintf("%s-%s-%s", c.ID, time.Now().Format("20060102-150405.000"), filepath.Base(c.Path))
	path := filepath.Join(dir, name)
	// Configs can hold API keys in env blocks: keep backups private.
	return path, os.WriteFile(path, data, 0o600)
}

func atomicWrite(path string, data []byte, perm fs.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".monitor-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
