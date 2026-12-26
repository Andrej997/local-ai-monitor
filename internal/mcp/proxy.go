// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package mcp

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
)

// Proxy relays one MCP session over the stdio transport
// (newline-delimited JSON-RPC).
type Proxy struct {
	sess *Session
	cfg  Config

	outMu     sync.Mutex // guards clientOut: both directions write to it
	clientOut io.Writer
	inMu      sync.Mutex // guards serverIn: calls approved later are written from other goroutines
	serverIn  io.Writer
	inClosed  bool
}

// NewProxy returns a stdio Proxy. Policy and Sink are required.
func NewProxy(cfg Config) *Proxy {
	s := NewSession(cfg)
	return &Proxy{sess: s, cfg: s.cfg}
}

// Run relays messages until the server closes its stdout. When the client
// closes its side, serverIn is closed so the server can shut down.
func (p *Proxy) Run(clientIn io.Reader, clientOut io.Writer, serverIn io.WriteCloser, serverOut io.Reader) error {
	p.clientOut, p.serverIn = clientOut, serverIn

	go func() {
		if err := readLines(clientIn, p.handleClient); err != nil {
			p.cfg.Logf("client stream: %v", err)
		}
		p.sess.Close() // calls still waiting for approval are dropped
		p.inMu.Lock()
		p.inClosed = true
		_ = serverIn.Close()
		p.inMu.Unlock()
		if p.cfg.OnClientClosed != nil {
			p.cfg.OnClientClosed()
		}
	}()
	return readLines(serverOut, func(line []byte) error {
		return p.toClient(p.sess.HandleServer(line))
	})
}

func (p *Proxy) handleClient(line []byte) error {
	// The callback runs either before HandleClientAsync returns (its error
	// stops the read loop) or later from another goroutine (logged).
	var mu sync.Mutex
	returned := false
	var syncErr error
	p.sess.HandleClientAsync(context.Background(), line, func(forward, reply []byte) {
		var err error
		if reply != nil {
			err = p.toClient(reply)
		}
		if err == nil && forward != nil {
			err = p.toServer(forward)
		}
		mu.Lock()
		defer mu.Unlock()
		if !returned {
			syncErr = err
		} else if err != nil {
			p.cfg.Logf("relaying an approved call: %v", err)
		}
	})
	mu.Lock()
	defer mu.Unlock()
	returned = true
	return syncErr
}

func (p *Proxy) toServer(b []byte) error {
	p.inMu.Lock()
	defer p.inMu.Unlock()
	if p.inClosed {
		return errors.New("server input is closed")
	}
	_, err := p.serverIn.Write(append(b, '\n'))
	return err
}

func (p *Proxy) toClient(b []byte) error {
	p.outMu.Lock()
	defer p.outMu.Unlock()
	_, err := p.clientOut.Write(append(b, '\n'))
	return err
}

// readLines calls handle for each non-blank line of r.
func readLines(r io.Reader, handle func([]byte) error) error {
	br := bufio.NewReaderSize(r, 64*1024)
	for {
		line, err := br.ReadBytes('\n')
		if t := bytes.TrimSpace(line); len(t) > 0 {
			if herr := handle(t); herr != nil {
				return herr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}
