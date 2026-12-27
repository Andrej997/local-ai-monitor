// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package changes turns the recorded file-editing tool calls of an agent
// task into diffs: what the agent changed while nobody watched.
//
// It reads the captured (redacted, possibly truncated) arguments and result
// of a call. Claude Code reports the exact hunks of an edit in its result
// (structuredPatch); without them the diff is rebuilt from the arguments,
// which gives the changed text but not its line numbers.
package changes

import (
	"encoding/json"
	"strings"
)

// Hunk is one changed region. Lines start with ' ', '-' or '+'. OldStart
// is 0 when the line numbers are not known.
type Hunk struct {
	OldStart int      `json:"old_start"`
	OldLines int      `json:"old_lines"`
	NewStart int      `json:"new_start"`
	NewLines int      `json:"new_lines"`
	Lines    []string `json:"lines"`
}

// Change is what one call did to one file.
type Change struct {
	File string `json:"file"`
	// Kind: edit, create (a new file), write (a whole file replaced, its
	// earlier content unknown) or notebook.
	Kind  string `json:"kind"`
	Hunks []Hunk `json:"hunks"`
	// Exact: the hunks come from the tool's own report, with line numbers.
	Exact bool `json:"exact"`
	// Truncated: the captured text was cut at capture.max_bytes, so the
	// diff is incomplete.
	Truncated bool   `json:"truncated,omitempty"`
	Note      string `json:"note,omitempty"`
	Added     int    `json:"added"`
	Removed   int    `json:"removed"`
}

// truncMark is what content.Capturer appends to a cut value.
const truncMark = "…[truncated "

// Edits reports whether a call can change files, so callers fetch its
// content only when it may.
func Edits(server, tool string) bool {
	if server == "claude-code" {
		switch tool {
		case "Write", "Edit", "MultiEdit", "NotebookEdit":
			return true
		}
		return false
	}
	switch strings.ToLower(tool) {
	case "write_file", "edit_file", "create_file", "str_replace", "insert", "apply_patch":
		return true
	}
	return false
}

// FromCall returns the changes of one call from its captured input and
// output (JSON text, either may be "" or cut short).
func FromCall(server, tool, input, output string) []Change {
	in := object(input)
	out := object(output)
	truncated := strings.Contains(input, truncMark) || strings.Contains(output, truncMark)
	var cs []Change
	if server == "claude-code" {
		cs = claudeCode(tool, in, out)
	} else {
		cs = mcp(strings.ToLower(tool), in)
	}
	for i := range cs {
		cs[i].Truncated = cs[i].Truncated || truncated
		for _, h := range cs[i].Hunks {
			for _, l := range h.Lines {
				switch {
				case strings.HasPrefix(l, "+"):
					cs[i].Added++
				case strings.HasPrefix(l, "-"):
					cs[i].Removed++
				}
			}
		}
	}
	return cs
}

func claudeCode(tool string, in, out map[string]any) []Change {
	file := str(out, "filePath")
	if file == "" {
		file = str(in, "file_path")
	}
	if tool == "NotebookEdit" {
		file = str(in, "notebook_path")
	}
	if file == "" {
		return nil
	}
	// The tool's own report: exact hunks with line numbers.
	if hs := patch(out["structuredPatch"]); len(hs) > 0 {
		kind := "edit"
		if str(out, "type") == "create" {
			kind = "create"
		}
		return []Change{{File: file, Kind: kind, Hunks: hs, Exact: true}}
	}
	switch tool {
	case "Write":
		content := str(in, "content")
		if content == "" {
			content = str(out, "content")
		}
		kind, note := "write", "the whole file was written; its earlier content was not recorded"
		if str(out, "type") == "create" {
			kind, note = "create", ""
		} else if orig, ok := out["originalFile"].(string); ok {
			return []Change{{File: file, Kind: "edit", Hunks: lineDiff(orig, content), Exact: true}}
		}
		return []Change{{File: file, Kind: kind, Hunks: []Hunk{added(content)}, Exact: kind == "create", Note: note}}
	case "Edit":
		return []Change{replacement(file, str(in, "old_string"), str(in, "new_string"), in["replace_all"] == true)}
	case "MultiEdit":
		edits, _ := in["edits"].([]any)
		c := Change{File: file, Kind: "edit"}
		for _, e := range edits {
			m, _ := e.(map[string]any)
			r := replacement(file, str(m, "old_string"), str(m, "new_string"), m["replace_all"] == true)
			c.Hunks = append(c.Hunks, r.Hunks...)
			if r.Note != "" {
				c.Note = r.Note
			}
		}
		if len(c.Hunks) == 0 {
			return nil
		}
		return []Change{c}
	case "NotebookEdit":
		c := Change{File: file, Kind: "notebook", Hunks: []Hunk{added(str(in, "new_source"))}}
		mode := str(in, "edit_mode")
		if mode == "" {
			mode = "replace"
		}
		c.Note = "cell " + orDash(str(in, "cell_id")) + ", " + mode
		if mode == "delete" {
			c.Hunks = nil
		}
		return []Change{c}
	}
	return nil
}

// mcp reads the common file-server tools: write_file {path, content},
// edit_file {path, edits: [{oldText, newText}]}, str_replace {path,
// old_str, new_str}.
func mcp(tool string, in map[string]any) []Change {
	file := str(in, "path")
	if file == "" {
		file = str(in, "file_path")
	}
	if file == "" {
		return nil
	}
	switch tool {
	case "write_file", "create_file":
		return []Change{{File: file, Kind: "write", Hunks: []Hunk{added(firstStr(in, "content", "file_text", "text"))},
			Note: "the whole file was written; its earlier content was not recorded"}}
	case "edit_file":
		edits, _ := in["edits"].([]any)
		c := Change{File: file, Kind: "edit"}
		for _, e := range edits {
			m, _ := e.(map[string]any)
			c.Hunks = append(c.Hunks, replacement(file, firstStr(m, "oldText", "old_text"), firstStr(m, "newText", "new_text"), false).Hunks...)
		}
		if len(c.Hunks) == 0 {
			return nil
		}
		return []Change{c}
	case "str_replace":
		return []Change{replacement(file, firstStr(in, "old_str", "old_string"), firstStr(in, "new_str", "new_string"), false)}
	}
	return nil
}

func replacement(file, old, new string, all bool) Change {
	c := Change{File: file, Kind: "edit", Hunks: []Hunk{lineHunk(old, new)}}
	if all {
		c.Note = "every occurrence was replaced"
	}
	return c
}

// lineHunk is the change from old to new text without line numbers: the
// common leading and trailing lines as context, the rest removed and added.
func lineHunk(old, new string) Hunk {
	return trimmed(splitLines(old), splitLines(new), 0, 0)
}

// lineDiff diffs two whole files (Write over a known file).
func lineDiff(old, new string) []Hunk {
	h := trimmed(splitLines(old), splitLines(new), 1, 1)
	if len(h.Lines) == 0 {
		return nil
	}
	return []Hunk{h}
}

// trimmed keeps up to 3 common lines on each side as context. With
// numbered, line numbers start at oldBase/newBase (0: unknown).
func trimmed(a, b []string, oldBase, newBase int) Hunk {
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		pre++
	}
	suf := 0
	for suf < len(a)-pre && suf < len(b)-pre && a[len(a)-1-suf] == b[len(b)-1-suf] {
		suf++
	}
	if pre == len(a) && pre == len(b) {
		return Hunk{}
	}
	ctxPre, ctxSuf := min(pre, 3), min(suf, 3)
	var h Hunk
	for _, l := range a[pre-ctxPre : pre] {
		h.Lines = append(h.Lines, " "+l)
	}
	for _, l := range a[pre : len(a)-suf] {
		h.Lines = append(h.Lines, "-"+l)
	}
	for _, l := range b[pre : len(b)-suf] {
		h.Lines = append(h.Lines, "+"+l)
	}
	for _, l := range a[len(a)-suf : len(a)-suf+ctxSuf] {
		h.Lines = append(h.Lines, " "+l)
	}
	h.OldLines = len(a) - pre - suf + ctxPre + ctxSuf
	h.NewLines = len(b) - pre - suf + ctxPre + ctxSuf
	if oldBase > 0 {
		h.OldStart = oldBase + pre - ctxPre
		h.NewStart = newBase + pre - ctxPre
	}
	return h
}

func added(content string) Hunk {
	lines := splitLines(content)
	h := Hunk{NewStart: 1, NewLines: len(lines)}
	for _, l := range lines {
		h.Lines = append(h.Lines, "+"+l)
	}
	return h
}

// patch reads Claude Code's structuredPatch: [{oldStart, oldLines,
// newStart, newLines, lines}].
func patch(v any) []Hunk {
	items, _ := v.([]any)
	var out []Hunk
	for _, it := range items {
		m, _ := it.(map[string]any)
		if m == nil {
			continue
		}
		h := Hunk{OldStart: num(m["oldStart"]), OldLines: num(m["oldLines"]), NewStart: num(m["newStart"]), NewLines: num(m["newLines"])}
		lines, _ := m["lines"].([]any)
		for _, l := range lines {
			if s, ok := l.(string); ok {
				h.Lines = append(h.Lines, s)
			}
		}
		if len(h.Lines) > 0 {
			out = append(out, h)
		}
	}
	return out
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}

func object(s string) map[string]any {
	var m map[string]any
	if s == "" || json.Unmarshal([]byte(s), &m) != nil {
		return map[string]any{}
	}
	return m
}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

func firstStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s := str(m, k); s != "" {
			return s
		}
	}
	return ""
}

func num(v any) int {
	f, _ := v.(float64)
	return int(f)
}

func orDash(s string) string {
	if s == "" {
		return "–"
	}
	return s
}
