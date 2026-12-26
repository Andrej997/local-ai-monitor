// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package upstream keeps the list of remote (HTTP) MCP servers that
// `monitor serve` proxies: route name → real URL, in servers.yaml.
package upstream

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// Server is one remote MCP server.
type Server struct {
	URL string `yaml:"url"`
}

// File is the content of servers.yaml.
type File struct {
	Servers map[string]Server `yaml:"servers"`
}

var validName = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// ValidName reports whether name can be used as a route (/mcp/<name>).
func ValidName(name string) bool { return validName.MatchString(name) }

// SanitizeName turns any server name into a valid route name.
func SanitizeName(name string) string {
	s := regexp.MustCompile(`[^A-Za-z0-9._-]+`).ReplaceAllString(name, "-")
	if s == "" || s == "." || s == ".." {
		s = "server"
	}
	return s
}

// ParseURL validates an upstream URL.
func ParseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("%q: must be an http(s) URL", raw)
	}
	return u, nil
}

// Load reads servers.yaml. A missing file is an empty list.
func Load(path string) (*File, error) {
	f := &File{Servers: map[string]Server{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(f); err != nil && len(bytes.TrimSpace(data)) > 0 {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if f.Servers == nil {
		f.Servers = map[string]Server{}
	}
	for name, s := range f.Servers {
		if !ValidName(name) {
			return nil, fmt.Errorf("%s: server name %q may only contain letters, digits, '.', '_' and '-'", path, name)
		}
		if _, err := ParseURL(s.URL); err != nil {
			return nil, fmt.Errorf("%s: server %s: %w", path, name, err)
		}
	}
	return f, nil
}

// Save writes servers.yaml atomically.
func (f *File) Save(path string) error {
	var buf bytes.Buffer
	buf.WriteString("# Remote MCP servers proxied by `monitor serve` at http://<addr>/mcp/<name>.\n")
	buf.WriteString("# Written by `monitor install --remote`; safe to edit by hand.\n")
	buf.WriteString("servers:\n")
	names := make([]string, 0, len(f.Servers))
	for n := range f.Servers {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(&buf, "  %s:\n    url: %q\n", n, f.Servers[n].URL)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, buf.Bytes(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Add registers url under name, or under name-2, name-3… if name is taken
// by a different URL. It returns the route name used.
func (f *File) Add(name, rawURL string) string {
	base := SanitizeName(name)
	route := base
	for i := 2; ; i++ {
		s, taken := f.Servers[route]
		if !taken {
			f.Servers[route] = Server{URL: rawURL}
			return route
		}
		if s.URL == rawURL {
			return route
		}
		route = fmt.Sprintf("%s-%d", base, i)
	}
}

// Registry serves lookups from servers.yaml and reloads it when it changes.
type Registry struct {
	path string
	logf func(string, ...any)

	mu      sync.Mutex
	servers map[string]*url.URL
	modTime time.Time
	size    int64
	checked time.Time
}

// NewRegistry loads path. An invalid file is reported and treated as empty
// until it is fixed.
func NewRegistry(path string, logf func(string, ...any)) *Registry {
	r := &Registry{path: path, logf: logf, servers: map[string]*url.URL{}}
	r.reload()
	return r
}

// Lookup returns the upstream URL for a route name.
func (r *Registry) Lookup(name string) (*url.URL, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Since(r.checked) > time.Second {
		r.checked = time.Now()
		fi, err := os.Stat(r.path)
		if err != nil && len(r.servers) > 0 || err == nil && (!fi.ModTime().Equal(r.modTime) || fi.Size() != r.size) {
			r.reload()
		}
	}
	u, ok := r.servers[name]
	return u, ok
}

// Names lists the registered routes.
func (r *Registry) Names() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for n := range r.servers {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func (r *Registry) reload() {
	if fi, err := os.Stat(r.path); err == nil {
		r.modTime, r.size = fi.ModTime(), fi.Size()
	}
	f, err := Load(r.path)
	if err != nil {
		r.logf("cannot load remote servers: %v", err)
		return
	}
	servers := map[string]*url.URL{}
	for name, s := range f.Servers {
		u, _ := ParseURL(s.URL)
		servers[name] = u
	}
	r.servers = servers
}
