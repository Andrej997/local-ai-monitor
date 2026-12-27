// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package mcp

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/policy"
)

func TestHistoryInSession(t *testing.T) {
	pol, err := policy.Parse([]byte(`
rules:
  - name: read-then-send
    after: [ { match: { tool: read_inbox } } ]
    within: 3
    match: { tool: send_mail }
    action: deny
  - name: stop-loops
    match: { server: mail }
    when: { repeats: 2 }
    action: deny
  - name: budget
    match: { tool: search }
    when: { tokens_today_over: 10k }
    action: deny
`))
	if err != nil {
		t.Fatal(err)
	}
	sink := &memSink{}
	used := int64(0)
	s := NewSession(Config{ServerName: "mail", SessionID: "sess", Policy: func() *policy.Policy { return pol }, Sink: sink,
		Usage: func(context.Context, time.Time) ([]policy.ModelTokens, error) {
			return []policy.ModelTokens{{Provider: "anthropic", Model: "m", Tokens: used}}, nil
		}})
	id := 0
	call := func(name, args string, isError bool) []byte {
		id++
		n := strconv.Itoa(id)
		_, reply := s.HandleClient([]byte(`{"jsonrpc":"2.0","id":` + n + `,"method":"tools/call","params":{"name":"` + name + `","arguments":` + args + `}}`))
		if reply == nil {
			s.HandleServer([]byte(`{"jsonrpc":"2.0","id":` + n + `,"result":{"content":[],"isError":` + strconv.FormatBool(isError) + `}}`))
		}
		return reply
	}

	if reply := call("send_mail", `{"to":"a@example.com"}`, false); reply != nil {
		t.Fatalf("send without reading: %s", reply)
	}
	call("read_inbox", `{}`, false)
	if reply := call("send_mail", `{"to":"b@example.com"}`, false); reply == nil || !strings.Contains(string(reply), "read-then-send") {
		t.Fatalf("send after reading: %s", reply)
	}
	// The blocked send did not run, so it is not a repeat; two that ran are.
	call("list", `{"page":1}`, true)
	call("list", `{"page":1}`, true)
	if reply := call("list", `{"page":1}`, false); reply == nil || !strings.Contains(string(reply), "already ran 2 times") {
		t.Fatalf("third identical call: %s", reply)
	}
	if reply := call("search", `{"q":"x"}`, false); reply != nil {
		t.Fatalf("under the budget: %s", reply)
	}
	used = 20_000
	if reply := call("search", `{"q":"y"}`, false); reply == nil || !strings.Contains(string(reply), "20,000 tokens today") {
		t.Fatalf("over the budget: %s", reply)
	}
	for _, sp := range sink.all() {
		if sp.Tool == "read_inbox" && sp.Attrs["steps"] != "read-then-send#0" {
			t.Errorf("read_inbox steps: %v", sp.Attrs)
		}
	}
}
