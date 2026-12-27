// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package changes

import (
	"reflect"
	"testing"
)

func TestStructuredPatch(t *testing.T) {
	out := `{"filePath":"/w/a.go","structuredPatch":[{"oldStart":10,"oldLines":3,"newStart":10,"newLines":3,"lines":[" a","-b","+B"," c"]}]}`
	cs := FromCall("claude-code", "Edit", `{"file_path":"/w/a.go","old_string":"b","new_string":"B"}`, out)
	if len(cs) != 1 || !cs[0].Exact || cs[0].Hunks[0].OldStart != 10 || cs[0].Added != 1 || cs[0].Removed != 1 || cs[0].File != "/w/a.go" {
		t.Fatalf("%+v", cs)
	}
}

func TestEditFromArguments(t *testing.T) {
	in := `{"file_path":"/w/a.go","old_string":"func a() {\n\treturn 1\n}","new_string":"func a() {\n\treturn 2\n}","replace_all":true}`
	cs := FromCall("claude-code", "Edit", in, "")
	want := []string{" func a() {", "-\treturn 1", "+\treturn 2", " }"}
	if len(cs) != 1 || cs[0].Exact || !reflect.DeepEqual(cs[0].Hunks[0].Lines, want) || cs[0].Hunks[0].OldStart != 0 || cs[0].Note == "" {
		t.Fatalf("%+v", cs)
	}
}

func TestWrite(t *testing.T) {
	created := FromCall("claude-code", "Write", `{"file_path":"/w/n.txt","content":"x\ny\n"}`, `{"type":"create","filePath":"/w/n.txt","structuredPatch":[],"originalFile":null}`)
	if len(created) != 1 || created[0].Kind != "create" || created[0].Added != 2 {
		t.Fatalf("create: %+v", created)
	}
	over := FromCall("claude-code", "Write", `{"file_path":"/w/n.txt","content":"a\nB\nc\n"}`, `{"type":"update","filePath":"/w/n.txt","originalFile":"a\nb\nc\n"}`)
	if len(over) != 1 || over[0].Kind != "edit" || !reflect.DeepEqual(over[0].Hunks[0].Lines, []string{" a", "-b", "+B", " c"}) || over[0].Hunks[0].OldStart != 1 {
		t.Fatalf("overwrite: %+v", over)
	}
	unknown := FromCall("claude-code", "Write", `{"file_path":"/w/n.txt","content":"a"}`, "")
	if len(unknown) != 1 || unknown[0].Kind != "write" || unknown[0].Note == "" {
		t.Fatalf("unknown earlier content: %+v", unknown)
	}
}

func TestMultiEditAndMCP(t *testing.T) {
	cs := FromCall("claude-code", "MultiEdit", `{"file_path":"/w/a","edits":[{"old_string":"a","new_string":"b"},{"old_string":"c","new_string":"d"}]}`, "")
	if len(cs) != 1 || len(cs[0].Hunks) != 2 || cs[0].Added != 2 {
		t.Fatalf("multi: %+v", cs)
	}
	m := FromCall("filesystem", "edit_file", `{"path":"/w/b","edits":[{"oldText":"x","newText":"y"}]}`, "")
	if len(m) != 1 || m[0].File != "/w/b" || m[0].Removed != 1 {
		t.Fatalf("mcp: %+v", m)
	}
	if !Edits("claude-code", "Edit") || Edits("claude-code", "Read") || !Edits("fs", "write_file") || Edits("fs", "read_file") {
		t.Fatal("Edits")
	}
}

func TestTruncated(t *testing.T) {
	cs := FromCall("claude-code", "Edit", `{"file_path":"/w/a","old_string":"a","new_string":"b"}`, `{"filePath":"/w/a","originalFile":"…[truncated 100 bytes]`)
	if len(cs) != 1 || !cs[0].Truncated {
		t.Fatalf("%+v", cs)
	}
	if cs := FromCall("claude-code", "Write", `{"file_path":"/w/a","content":"abc`+"\n…[truncated 5 bytes]", ""); cs != nil {
		t.Fatalf("unreadable input gave %+v", cs)
	}
}
