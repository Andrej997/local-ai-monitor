// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package destip resolves the hosts that tool calls sent data to (span
// attribute dest) into IP addresses, shortly after the call, and records
// them as dest_ip_dns.
//
// The monitor does not see the agent's own connection (a curl command, a
// web request): the address it records is what its own lookup returns a
// moment later, which for a CDN may differ from the one the agent used.
// LLM calls go through the monitor's proxy, which records the address of
// the actual connection (dest_ip) instead.
//
// Only calls that ran are looked up. A blocked or refused call never
// reached its destination, and looking up its name would itself send data
// out: a secret encoded in a subdomain reaches whoever runs that domain's
// DNS server.
package destip

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

const (
	// Window is how recent a call must be to be looked up: later, the
	// answer says less about where the call went.
	Window = 10 * time.Minute
	// maxIPs is how many addresses are kept per host.
	maxIPs = 4
	// lookupTimeout bounds one lookup.
	lookupTimeout = 2 * time.Second
	// cacheTTL is how long an answer is reused for other calls.
	cacheTTL = time.Minute
)

// Resolver looks up the destinations of recent calls.
type Resolver struct {
	Store *sqlite.Store
	// Lookup returns the addresses of a host; nil uses the system resolver.
	Lookup func(ctx context.Context, host string) ([]string, error)
	Logf   func(string, ...any)
	Now    func() time.Time

	cache map[string]cached
}

type cached struct {
	ips []string
	at  time.Time
}

func (r *Resolver) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Run resolves new destinations every interval until ctx ends.
func (r *Resolver) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := r.Once(ctx); err != nil && ctx.Err() == nil && r.Logf != nil {
			r.Logf("resolve destinations: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Once resolves the destinations of the calls waiting for it.
func (r *Resolver) Once(ctx context.Context) error {
	rows, err := r.Store.PendingDest(ctx, r.now().Add(-Window), 200)
	if err != nil {
		return err
	}
	for _, row := range rows {
		if err := r.Store.SetDestIP(ctx, row.SpanID, r.resolve(ctx, row.Dest)); err != nil {
			return err
		}
	}
	return nil
}

// resolve turns a dest attribute ("github.com,?") into the value of
// dest_ip_dns: "github.com=140.82.121.4 140.82.121.3;pypi.org=" (an empty
// list: the lookup failed). Unknown destinations and MCP services have no
// host and are left out.
func (r *Resolver) resolve(ctx context.Context, dest string) string {
	var parts []string
	for _, h := range strings.Split(dest, ",") {
		if !isHost(h) {
			continue
		}
		parts = append(parts, h+"="+strings.Join(r.lookup(ctx, h), " "))
	}
	return strings.Join(parts, ";")
}

// isHost reports whether a dest entry is a host name or address (not "?",
// "mcp:<server>" or "web-search").
func isHost(h string) bool {
	return h != "" && h != "?" && h != "web-search" && !strings.HasPrefix(h, "mcp:")
}

func (r *Resolver) lookup(ctx context.Context, host string) []string {
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return []string{a.String()}
	}
	if c, ok := r.cache[host]; ok && r.now().Sub(c.at) < cacheTTL {
		return c.ips
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	look := r.Lookup
	if look == nil {
		look = net.DefaultResolver.LookupHost
	}
	addrs, err := look(ctx, host)
	if err != nil && r.Logf != nil {
		r.Logf("look up %s: %v", host, err)
	}
	ips := order(addrs)
	if r.cache == nil {
		r.cache = map[string]cached{}
	}
	for h, c := range r.cache {
		if r.now().Sub(c.at) >= cacheTTL {
			delete(r.cache, h)
		}
	}
	r.cache[host] = cached{ips, r.now()}
	return ips
}

// order keeps valid addresses, IPv4 first, at most maxIPs.
func order(addrs []string) []string {
	var v4, v6 []string
	seen := map[string]bool{}
	for _, s := range addrs {
		a, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		a = a.Unmap() // ::ffff:1.2.3.4 is 1.2.3.4
		if seen[a.String()] {
			continue
		}
		seen[a.String()] = true
		if a.Is4() {
			v4 = append(v4, a.String())
		} else {
			v6 = append(v6, a.String())
		}
	}
	sort.Strings(v4)
	sort.Strings(v6)
	out := append(v4, v6...)
	if len(out) > maxIPs {
		out = out[:maxIPs]
	}
	return out
}
