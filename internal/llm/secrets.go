// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package llm

import (
	"bytes"
	"encoding/json"
	"sort"
	"sync"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/policy"
	"github.com/Andrej997/local-ai-monitor/internal/redact"
)

// Secrets on their way to a model: a key in a pasted log, a .env file a
// tool read. The proxy records them (attribute "secrets"), lets a rule
// stop them (`contains_secret: true` on a provider rule) and, with
// llm_proxy.mask_secrets, replaces them before the request leaves.

// skipKeys hold data that must reach the provider unchanged: base64
// images and files, and signatures over the model's own reasoning.
var skipKeys = map[string]bool{"data": true, "file_data": true, "image_url": true, "signature": true, "encrypted_content": true}

// skipTypes are content blocks the provider checks against a signature.
var skipTypes = map[string]bool{"thinking": true, "redacted_thinking": true, "reasoning": true}

// maxMaskString: longer strings (a whole file pasted in) are still
// masked; this only bounds the work on a pathological request.
const maxMaskString = 4 << 20

// maskBody replaces the credentials in every text of a request and
// returns the new body and the kinds replaced; ok is false when there was
// nothing to replace (the body is then sent byte for byte).
func maskBody(body []byte) ([]byte, []string, bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber() // keep numbers exactly as sent
	var v any
	if dec.Decode(&v) != nil {
		return body, nil, false
	}
	found := map[string]bool{}
	v = maskValue(v, found)
	if len(found) == 0 {
		return body, nil, false
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if enc.Encode(v) != nil {
		return body, nil, false
	}
	kinds := make([]string, 0, len(found))
	for k := range found {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	return bytes.TrimRight(b.Bytes(), "\n"), kinds, true
}

func maskValue(v any, found map[string]bool) any {
	switch t := v.(type) {
	case string:
		if len(t) > maxMaskString {
			return t
		}
		out, kinds := redact.MaskSecrets(t)
		for _, k := range kinds {
			found[k] = true
		}
		return out
	case []any:
		for i := range t {
			t[i] = maskValue(t[i], found)
		}
	case map[string]any:
		if typ, _ := t["type"].(string); skipTypes[typ] {
			return t
		}
		for k, e := range t {
			if !skipKeys[k] {
				t[k] = maskValue(e, found)
			}
		}
	}
	return v
}

// taints remembers, per trace, when secrets were last sent to the model
// and where they came from, for tainted_by on provider rules.
type taints struct {
	mu   sync.Mutex
	last map[string]taintMark
}

type taintMark struct {
	at     time.Time
	source string
}

func (s *taints) mark(trace string, at time.Time, source string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		s.last = map[string]taintMark{}
	}
	if len(s.last) > 10000 {
		for k, m := range s.last {
			if at.Sub(m.at) > policy.TaintWindow {
				delete(s.last, k)
			}
		}
	}
	s.last[trace] = taintMark{at, source}
}

func (s *taints) since(trace string, at time.Time) (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.last[trace]
	if !ok || at.Sub(m.at) > policy.TaintWindow {
		return false, ""
	}
	return true, m.source
}
