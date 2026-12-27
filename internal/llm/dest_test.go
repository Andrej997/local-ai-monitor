// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package llm

import (
	"io"
	"net/http"
	"testing"
)

func TestDestIP(t *testing.T) {
	up, _ := fakeUpstream(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"m","model":"claude-x","stop_reason":"end_turn","content":[],"usage":{"input_tokens":1,"output_tokens":1}}`)
	})
	px, sink := newTestProxy(t, "anthropic", up.URL, nil)
	post(t, px.URL+"/anthropic/v1/messages", `{"model":"claude-x","max_tokens":5,"messages":[{"role":"user","content":"hi"}]}`, nil)
	sp := sink.wait(t, 1)
	if sp.Attrs["dest_ip"] != "127.0.0.1" || sp.Attrs["dest_ip_via"] != "" {
		t.Fatalf("attrs: %v", sp.Attrs)
	}
}
