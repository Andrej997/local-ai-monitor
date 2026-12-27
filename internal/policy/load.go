// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type rawPolicy struct {
	Version int       `yaml:"version"`
	Mode    string    `yaml:"mode"`
	Default string    `yaml:"default"`
	Rules   []rawRule `yaml:"rules"`
}

type rawRule struct {
	Name   string    `yaml:"name"`
	Match  rawMatch  `yaml:"match"`
	When   yaml.Node `yaml:"when"`
	Action string    `yaml:"action"`
	After  []rawStep `yaml:"after"`
	Within yaml.Node `yaml:"within"`
}

type rawStep struct {
	Match rawMatch  `yaml:"match"`
	When  yaml.Node `yaml:"when"`
}

type rawMatch struct {
	Server   string `yaml:"server"`
	Tool     string `yaml:"tool"`
	Resource string `yaml:"resource"`
	Provider string `yaml:"provider"`
	Model    string `yaml:"model"`
}

// Load reads a policy file. A missing file is not an error: it yields
// AllowAll with an empty Source.
func Load(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return AllowAll(), nil
		}
		return nil, err
	}
	p, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	p.Source = path
	return p, nil
}

// Parse parses and validates policy YAML. Unknown keys are errors, so a typo
// cannot silently disable a rule.
func Parse(data []byte) (*Policy, error) {
	var raw rawPolicy
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil {
		if errors.Is(err, io.EOF) {
			return AllowAll(), nil
		}
		return nil, err
	}

	p := &Policy{Version: raw.Version}
	switch p.Version {
	case 0, 1:
		p.Version = 1
	default:
		return nil, fmt.Errorf("unsupported policy version %d (this build supports 1)", raw.Version)
	}

	switch Mode(raw.Mode) {
	case "", ModeEnforce:
		p.Mode = ModeEnforce
	case ModeDryRun:
		p.Mode = ModeDryRun
	default:
		return nil, fmt.Errorf("mode %q: must be enforce or dry-run", raw.Mode)
	}

	def, err := parseAction(raw.Default, ActionAllow)
	if err != nil {
		return nil, fmt.Errorf("default: %w", err)
	}
	p.Default = def

	for i, rr := range raw.Rules {
		r, err := parseRule(rr)
		label := rr.Name
		if label == "" {
			label = fmt.Sprintf("#%d", i+1)
		}
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", label, err)
		}
		if r.Name == "" {
			r.Name = fmt.Sprintf("rule-%d", i+1)
		}
		p.Rules = append(p.Rules, r)
	}
	return p, nil
}

// ParseRule parses one rule, written as an item of the rules list (with or
// without the leading "- "). The simulation uses it to try a new rule.
func ParseRule(data []byte) (Rule, error) {
	var rr rawRule
	var list []rawRule
	trimmed := bytes.TrimSpace(data)
	if bytes.HasPrefix(trimmed, []byte("-")) {
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(&list); err != nil {
			return Rule{}, err
		}
		if len(list) != 1 {
			return Rule{}, fmt.Errorf("expected one rule, got %d", len(list))
		}
		rr = list[0]
	} else {
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(&rr); err != nil {
			if errors.Is(err, io.EOF) {
				return Rule{}, errors.New("the rule is empty")
			}
			return Rule{}, err
		}
	}
	r, err := parseRule(rr)
	if err != nil {
		return r, err
	}
	if r.Name == "" {
		r.Name = "new-rule"
	}
	return r, nil
}

func parseAction(s string, def Action) (Action, error) {
	switch s {
	case "":
		return def, nil
	case "allow":
		return ActionAllow, nil
	case "deny":
		return ActionDeny, nil
	case "ask":
		return ActionAsk, nil
	}
	return "", fmt.Errorf("action %q: must be allow, deny or ask", s)
}

func parseRule(rr rawRule) (Rule, error) {
	r := Rule{Name: rr.Name, Match: Match(rr.Match)}
	if rr.Action == "" {
		return r, errors.New("action is required")
	}
	a, err := parseAction(rr.Action, "")
	if err != nil {
		return r, err
	}
	r.Action = a

	m := r.Match
	if m == (Match{}) {
		return r, errors.New("match needs at least one of server, tool, resource, provider, model (use `default:` to cover everything)")
	}
	if m.Tool != "" && m.Resource != "" {
		return r, errors.New("match cannot have both tool and resource; write two rules")
	}
	if (m.Provider != "" || m.Model != "") && (m.Server != "" || m.Tool != "" || m.Resource != "") {
		return r, errors.New("provider/model rules (LLM calls) cannot also match server, tool or resource")
	}

	conds, err := parseWhen(rr.When)
	if err != nil {
		return r, fmt.Errorf("when: %w", err)
	}
	// An LLM rule may test the new turn of a request for secrets
	// (contains_secret without arg) and the session; every other condition
	// tests tool arguments.
	llm := m.Provider != "" || m.Model != ""
	argConds := false
	for _, c := range conds {
		if historyOps[c.Op] && (llm || m.Resource != "") {
			return r, fmt.Errorf("when: %s counts earlier tool calls of the session, so it needs a tool or server match", c.Op)
		}
		if c.sessionOnly() || (llm && c.Op == "contains_secret" && c.Arg == "") || (llm && c.Op == "not_contains_secret" && c.Arg == "") {
			continue
		}
		argConds = true
	}
	if argConds && m.Tool == "" && m.Server == "" {
		if llm {
			return r, errors.New("when: an LLM rule can test contains_secret (without arg), after_injection, tainted_by and tokens_today_over; the other conditions test tool arguments")
		}
		return r, errors.New("when: conditions test tool arguments, so the rule needs a tool or server match")
	}
	r.When = conds
	if err := parseSequence(&r, rr); err != nil {
		return r, err
	}
	return r, nil
}

// parseSequence reads `after:` and `within:` (history.go).
func parseSequence(r *Rule, rr rawRule) error {
	if len(rr.After) == 0 {
		if rr.Within.Kind != 0 {
			return errors.New("within: only a rule with `after:` has a window")
		}
		return nil
	}
	m := r.Match
	if m.Provider != "" || m.Model != "" || m.Resource != "" {
		return errors.New("after: a sequence ends with a tool call, so the rule needs a tool or server match")
	}
	if strings.Contains(r.Name, ",") {
		return errors.New("name: a rule with `after:` cannot have a comma in its name")
	}
	for i, rs := range rr.After {
		st := Step{Match: Match(rs.Match)}
		if st.Match.Tool == "" && st.Match.Server == "" {
			return fmt.Errorf("after step %d: match needs a tool or server", i+1)
		}
		if st.Match.Resource != "" || st.Match.Provider != "" || st.Match.Model != "" {
			return fmt.Errorf("after step %d: a step matches tool calls only (tool, server)", i+1)
		}
		conds, err := parseWhen(rs.When)
		if err != nil {
			return fmt.Errorf("after step %d: when: %w", i+1, err)
		}
		for _, c := range conds {
			if historyOps[c.Op] || tokenOps[c.Op] {
				return fmt.Errorf("after step %d: when: %s cannot be used in a step", i+1, c.Op)
			}
		}
		st.When = conds
		r.After = append(r.After, st)
	}
	r.Within = Window{Calls: DefaultWithin}
	switch w := rr.Within; w.Kind {
	case 0:
	case yaml.ScalarNode:
		if n, err := parseCount(w.Value); err == nil {
			if n > MaxWithinCalls {
				return fmt.Errorf("within: at most %d calls (or give a time, e.g. 30m)", MaxWithinCalls)
			}
			r.Within = Window{Calls: int(n)}
			break
		}
		d, err := time.ParseDuration(w.Value)
		if err != nil || d <= 0 {
			return fmt.Errorf("within: %q must be a number of calls (e.g. 5) or a time (e.g. 30m)", w.Value)
		}
		if d > HistoryWindow {
			return fmt.Errorf("within: at most %s", HistoryWindow)
		}
		r.Within = Window{Dur: d}
	default:
		return fmt.Errorf("line %d: within: expected a number of calls or a time", w.Line)
	}
	return nil
}

func parseWhen(n yaml.Node) ([]Condition, error) {
	var items []*yaml.Node
	switch n.Kind {
	case 0:
		return nil, nil
	case yaml.MappingNode:
		items = []*yaml.Node{&n}
	case yaml.SequenceNode:
		items = n.Content
	default:
		return nil, fmt.Errorf("line %d: expected a condition or a list of conditions", n.Line)
	}
	var out []Condition
	for _, item := range items {
		var raw map[string]any
		if err := item.Decode(&raw); err != nil {
			return nil, fmt.Errorf("line %d: %w", item.Line, err)
		}
		kv, err := flatValues(raw)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", item.Line, err)
		}
		c, err := parseCondition(kv)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", item.Line, err)
		}
		out = append(out, c)
	}
	return out, nil
}

// flatValues turns condition values into strings; a list (host_in) is
// joined with commas.
func flatValues(raw map[string]any) (map[string]string, error) {
	kv := make(map[string]string, len(raw))
	for k, v := range raw {
		switch t := v.(type) {
		case []any:
			parts := make([]string, 0, len(t))
			for _, e := range t {
				s := fmt.Sprint(e)
				if strings.Contains(s, ",") {
					return nil, fmt.Errorf("%s: %q: a list item cannot contain a comma", k, s)
				}
				parts = append(parts, s)
			}
			kv[k] = strings.Join(parts, ",")
		case nil:
			kv[k] = ""
		default:
			kv[k] = fmt.Sprint(t)
		}
	}
	return kv, nil
}

func parseCondition(kv map[string]string) (Condition, error) {
	c := Condition{Arg: kv["arg"]}
	var ops []string
	for k := range kv {
		if k == "arg" {
			continue
		}
		if !knownOps[k] {
			return c, fmt.Errorf("unknown operator %q (known: %s)", k, strings.Join(sortedOps(), ", "))
		}
		ops = append(ops, k)
	}
	if len(ops) != 1 {
		return c, errors.New("condition needs exactly one operator besides `arg`")
	}
	c.Op, c.Value = ops[0], kv[ops[0]]
	base := strings.TrimPrefix(c.Op, "not_")
	if flagOps[base] && c.Value != "true" {
		return c, fmt.Errorf("%s: the only value is true (use not_%s for the opposite)", c.Op, base)
	}
	switch {
	case noArgOps[base] && c.Arg != "":
		return c, fmt.Errorf("%s tests the whole call or session, not one argument: leave out `arg`", c.Op)
	case !noArgOps[base] && base != "contains_secret" && c.Arg == "":
		return c, errors.New("condition needs `arg` (contains_secret and the operators that test the whole call, the session or the day leave it out)")
	case base == "tainted_by" && !taintKinds[c.Value]:
		return c, fmt.Errorf("%s: unknown kind %q (known: %s)", c.Op, c.Value, TaintSecrets)
	case base == "host_in" && len(hostList(c.Value)) == 0:
		return c, fmt.Errorf("%s: give a host or a list of hosts, e.g. [github.com, \"*.npmjs.org\"]", c.Op)
	}
	if countOps[c.Op] {
		if _, err := parseCount(c.Value); err != nil {
			return c, fmt.Errorf("%s: %w", c.Op, err)
		}
	}

	switch strings.TrimPrefix(c.Op, "not_") {
	case "regex":
		re, err := regexp.Compile(c.Value)
		if err != nil {
			return c, fmt.Errorf("regex: %w", err)
		}
		c.re = re
	case "path_under":
		v, err := expandHome(c.Value)
		if err != nil {
			return c, err
		}
		if !filepath.IsAbs(v) {
			return c, fmt.Errorf("%s: %q must be an absolute path or start with ~/", c.Op, c.Value)
		}
		c.Value = filepath.Clean(v)
	}
	return c, nil
}

func expandHome(p string) (string, error) {
	if p != "~" && !strings.HasPrefix(p, "~/") {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot expand ~: %w", err)
	}
	return filepath.Join(home, strings.TrimPrefix(p, "~")), nil
}

func sortedOps() []string {
	var s []string
	for k := range knownOps {
		s = append(s, k)
	}
	sort.Strings(s)
	return s
}
