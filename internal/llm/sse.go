// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package llm

import "bytes"

// sseParser splits a server-sent event stream that arrives in arbitrary
// chunks into events. It copies nothing it does not need: the bytes the
// client receives are forwarded separately and are never changed.
type sseParser struct {
	buf     []byte
	name    string
	data    []byte
	onEvent func(name string, data []byte)
	// maxLine bounds one line; a longer line is dropped (it cannot be one of
	// the small control events this package reads).
	maxLine int
	skip    bool
}

func newSSEParser(onEvent func(name string, data []byte)) *sseParser {
	return &sseParser{onEvent: onEvent, maxLine: 4 << 20}
}

func (p *sseParser) write(chunk []byte) {
	for len(chunk) > 0 {
		i := bytes.IndexByte(chunk, '\n')
		if i < 0 {
			if !p.skip {
				p.buf = append(p.buf, chunk...)
				if len(p.buf) > p.maxLine {
					p.buf, p.skip = p.buf[:0], true
				}
			}
			return
		}
		if p.skip {
			p.skip = false
		} else {
			p.buf = append(p.buf, chunk[:i]...)
			p.line(bytes.TrimSuffix(p.buf, []byte("\r")))
		}
		p.buf = p.buf[:0]
		chunk = chunk[i+1:]
	}
}

// close dispatches a final event that was not followed by a blank line.
func (p *sseParser) close() {
	if len(p.buf) > 0 && !p.skip {
		p.line(bytes.TrimSuffix(p.buf, []byte("\r")))
	}
	p.line(nil)
}

func (p *sseParser) line(l []byte) {
	if len(l) == 0 {
		if p.data != nil {
			p.onEvent(p.name, p.data)
		}
		p.name, p.data = "", nil
		return
	}
	if l[0] == ':' {
		return
	}
	field, value, _ := bytes.Cut(l, []byte(":"))
	value = bytes.TrimPrefix(value, []byte(" "))
	switch string(field) {
	case "event":
		p.name = string(value)
	case "data":
		if p.data != nil {
			p.data = append(p.data, '\n')
		} else {
			p.data = []byte{}
		}
		p.data = append(p.data, value...)
	}
}
