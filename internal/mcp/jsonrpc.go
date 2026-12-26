// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package mcp

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
)

// message is any JSON-RPC 2.0 message: request, notification or response.
type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (m *message) hasID() bool      { return len(m.ID) > 0 }
func (m *message) isRequest() bool  { return m.Method != "" && m.hasID() }
func (m *message) isResponse() bool { return m.Method == "" && m.hasID() }

func idKey(id json.RawMessage) string { return string(bytes.TrimSpace(id)) }

// codeBlocked is the JSON-RPC error code for requests the policy blocks
// (implementation-defined server error range).
const codeBlocked = -32001

func errorResponse(id json.RawMessage, code int, msg string) []byte {
	return mustMarshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   rpcError{Code: code, Message: msg},
	})
}

// toolErrorResponse answers a tools/call with a tool-level error. Unlike a
// JSON-RPC error, the model sees this text and can adapt instead of retrying.
func toolErrorResponse(id json.RawMessage, text string) []byte {
	return mustMarshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result": map[string]any{
			"content": []map[string]string{{"type": "text", "text": text}},
			"isError": true,
		},
	})
}

// mustMarshal encodes v without HTML escaping. Only used on values built
// here or already-valid raw JSON, so it cannot fail.
func mustMarshal(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		panic(err)
	}
	return bytes.TrimRight(buf.Bytes(), "\n")
}

// NewID returns a random 64-bit hex id.
func NewID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
