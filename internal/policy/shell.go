// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package policy

import (
	"path/filepath"
	"regexp"
	"strings"
)

// shellCode returns a shell command with the text that is data, not
// commands, blanked out, so a word like "curl" in it is not read as a
// network command:
//   - the body of a here-document fed to anything but a shell
//     (`python3 - <<'EOF'`, `cat > notes.md <<EOF`);
//   - quoted arguments of commands that only print or search text (grep,
//     echo, sed, git commit -m, ...).
//
// A here-document fed to sh, bash, zsh, ssh or eval is code and is kept,
// and so are quoted arguments of every other command (`bash -c "curl …"`).
func shellCode(cmd string) string {
	return blankTextArgs(dropHeredocs(cmd))
}

var heredocRe = regexp.MustCompile(`<<(-?)\s*(?:'([^']+)'|"([^"]+)"|\\?([A-Za-z_][A-Za-z0-9_]*))`)

// shells read a here-document as commands.
var shells = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "fish": true,
	"ssh": true, "eval": true, "source": true, ".": true, "sudo": true, "xargs": true, "exec": true}

func dropHeredocs(cmd string) string {
	if !strings.Contains(cmd, "<<") {
		return cmd
	}
	lines := strings.Split(cmd, "\n")
	var out []string
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		out = append(out, line)
		var docs [][]string
		for _, m := range heredocRe.FindAllStringSubmatchIndex(line, -1) {
			if m[0] > 0 && line[m[0]-1] == '<' { // <<< here-string
				continue
			}
			sub := func(k int) string {
				if m[2*k] < 0 {
					return ""
				}
				return line[m[2*k]:m[2*k+1]]
			}
			delim := sub(2) + sub(3) + sub(4)
			docs = append(docs, []string{delim, sub(1), commandWord(line[:m[0]])})
		}
		for _, d := range docs {
			delim, dash, word := d[0], d[1] == "-", d[2]
			keep := shells[word]
			for i+1 < len(lines) {
				i++
				body := lines[i]
				end := body
				if dash {
					end = strings.TrimLeft(body, "\t")
				}
				if end == delim {
					out = append(out, body)
					break
				}
				if keep {
					out = append(out, body)
				} else {
					out = append(out, "")
				}
			}
		}
	}
	return strings.Join(out, "\n")
}

// commandWord is the command of the last simple command in s: the first
// word after the last unquoted ; | & ( or newline, skipping VAR=value
// assignments, as a base name.
func commandWord(s string) string {
	start := 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else if c == '\\' && quote == '"' {
				i++
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '\\':
			i++
		case c == ';' || c == '|' || c == '&' || c == '(' || c == '\n':
			start = i + 1
		}
	}
	for _, w := range strings.Fields(s[start:]) {
		if strings.Contains(w, "=") && !strings.HasPrefix(w, "=") && !strings.ContainsAny(w[:strings.Index(w, "=")], "/'\"") {
			continue
		}
		return filepath.Base(strings.Trim(w, `'"`))
	}
	return ""
}

// textCommands only print, search or record text: what they are given in
// quotes is not run.
var textCommands = map[string]bool{"grep": true, "egrep": true, "fgrep": true, "rg": true, "ag": true, "ack": true,
	"echo": true, "printf": true, "sed": true, "awk": true, "gawk": true, "jq": true, "yq": true}

// gitTextCommands are git subcommands whose quoted arguments are text.
var gitTextCommands = map[string]bool{"commit": true, "grep": true, "log": true, "tag": true, "notes": true, "show": true}

// blankTextArgs replaces what is inside the quotes of text commands'
// arguments with spaces (quotes and length are kept).
func blankTextArgs(cmd string) string {
	b := []byte(cmd)
	segStart := 0
	text := false // the current simple command is a text command
	decided := false
	var quote byte
	qStart := 0
	decide := func(i int) {
		if decided {
			return
		}
		words := strings.Fields(cmd[segStart:i])
		if len(words) == 0 {
			return
		}
		w := commandWord(cmd[segStart:i])
		if w == "" {
			return
		}
		decided = true
		text = textCommands[w]
		if w == "git" {
			for _, x := range words[1:] {
				if strings.HasPrefix(x, "-") {
					continue
				}
				text = gitTextCommands[x]
				break
			}
		}
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch {
		case quote != 0:
			if c == '\\' && quote == '"' {
				i++
				continue
			}
			if c == quote {
				// "$(…)" and backquotes run commands even inside quotes.
				code := quote == '"' && (strings.Contains(cmd[qStart:i], "$(") || strings.Contains(cmd[qStart:i], "`"))
				if text && !code {
					for k := qStart + 1; k < i; k++ {
						if b[k] != '\n' {
							b[k] = ' '
						}
					}
				}
				quote = 0
			}
		case c == '\'' || c == '"':
			decide(i) // the command and, for git, its subcommand come before the first quote
			decided = true
			quote, qStart = c, i
		case c == '\\':
			i++
		case c == ';' || c == '|' || c == '&' || c == '(' || c == ')' || c == '\n':
			segStart, decided, text = i+1, false, false
		}
	}
	return string(b)
}
