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
	argConds := false
	for _, c := range conds {
		argConds = argConds || !c.sessionOnly()
	}
	if argConds && m.Tool == "" && m.Server == "" {
		return r, errors.New("when: conditions test tool arguments, so the rule needs a tool or server match")
	}
	r.When = conds
	return r, nil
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
		var kv map[string]string
		if err := item.Decode(&kv); err != nil {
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
	if base := strings.TrimPrefix(c.Op, "not_"); flagOps[base] {
		if c.Value != "true" {
			return c, fmt.Errorf("%s: the only value is true (use not_%s for the opposite)", c.Op, base)
		}
		if base == "after_injection" && c.Arg != "" {
			return c, fmt.Errorf("%s tests the session, not an argument: leave out `arg`", c.Op)
		}
	} else if c.Arg == "" {
		return c, errors.New("condition needs `arg` (only contains_secret and after_injection may leave it out)")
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
