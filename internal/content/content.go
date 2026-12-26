// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package content turns request and response payloads into the text that is
// stored when content capture is on (capture.tools, capture.prompts). Everything passes
// through redaction and a size limit; nothing here runs when capture is off.
package content

import (
	"bytes"
	"encoding/json"
	"strconv"
	"unicode/utf8"

	"github.com/Andrej997/local-ai-monitor/internal/redact"
)

// Capturer prepares content for storage. A nil *Capturer means capture is
// off: every method returns "" and does no work.
type Capturer struct {
	MaxBytes int
}

// New returns a Capturer, or nil when capture is disabled.
func New(enabled bool, maxBytes int) *Capturer {
	if !enabled {
		return nil
	}
	if maxBytes <= 0 {
		maxBytes = 64 << 10
	}
	return &Capturer{MaxBytes: maxBytes}
}

// Enabled reports whether content is captured.
func (c *Capturer) Enabled() bool { return c != nil }

// Value redacts and encodes a value (decoded JSON, or any marshalable value).
// The value is modified in place, so pass a copy you own.
func (c *Capturer) Value(v any) string {
	if c == nil || v == nil {
		return ""
	}
	v = redact.Value(normalize(v))
	b, err := marshal(v)
	if err != nil {
		return ""
	}
	return c.limit(string(b))
}

// JSON redacts raw JSON. Text that is not JSON is redacted as plain text.
func (c *Capturer) JSON(raw []byte) string {
	if c == nil || len(bytes.TrimSpace(raw)) == 0 {
		return ""
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return c.Text(string(raw))
	}
	return c.Value(v)
}

// Text redacts plain text.
func (c *Capturer) Text(s string) string {
	if c == nil || s == "" {
		return ""
	}
	return c.limit(redact.String(s))
}

// limit cuts s to MaxBytes on a rune boundary and says how much was cut.
func (c *Capturer) limit(s string) string {
	if len(s) <= c.MaxBytes {
		return s
	}
	cut := c.MaxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "\n…[truncated " + strconv.Itoa(len(s)-cut) + " bytes]"
}

// normalize turns typed values (structs, typed maps) into the generic form
// redact.Value walks, by a JSON round trip.
func normalize(v any) any {
	switch v.(type) {
	case map[string]any, []any, string:
		return v
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var out any
	if json.Unmarshal(b, &out) != nil {
		return nil
	}
	return out
}

func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
