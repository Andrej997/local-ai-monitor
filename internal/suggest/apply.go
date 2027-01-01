// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package suggest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Andrej997/local-ai-monitor/internal/policy"
	"github.com/Andrej997/local-ai-monitor/internal/simulate"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

// Rules parses learned rules: items of a rules list (Report.YAML).
func Rules(fragment string) ([]policy.Rule, error) {
	p, err := policy.Parse([]byte("version: 1\nrules:\n" + fragment))
	if err != nil {
		return nil, err
	}
	return p.Rules, nil
}

// Check replays the calls since since through p (nil: no policy) with the
// learned rules after its rules, and sets each suggestion's Asks and the
// report's. The replay's examples are the calls the learned rules change.
func Check(ctx context.Context, st *sqlite.Store, p *policy.Policy, rep *Report, since time.Time, examples int) (*simulate.Report, error) {
	if p == nil {
		p = policy.AllowAll()
	}
	rules, err := Rules(rep.YAML())
	if err != nil {
		return nil, fmt.Errorf("learned rules: %w", err)
	}
	cp := *p
	cp.Rules = append(append([]policy.Rule{}, p.Rules...), rules...)
	sim, err := simulate.Run(ctx, st, &cp, simulate.Options{Since: since, Examples: examples, FocusPrefix: Prefix})
	if err != nil {
		return nil, err
	}
	// Learned allow rules only cover what was seen: what changes is asked.
	kept := sim.Examples[:0]
	for _, e := range sim.Examples {
		if e.Now.Action == string(policy.ActionAsk) {
			kept = append(kept, e)
		}
	}
	sim.Examples = kept
	asks := map[string]int{}
	for _, rc := range sim.Rules {
		if rc.Action == string(policy.ActionAsk) {
			asks[rc.Name] = rc.Hits
		}
	}
	rep.Asks = 0
	for i := range rep.Suggestions {
		rep.Suggestions[i].Asks = 0
		for _, n := range rep.Suggestions[i].Rules {
			rep.Suggestions[i].Asks += asks[n]
		}
		rep.Asks += rep.Suggestions[i].Asks
	}
	return sim, nil
}

// newPolicy starts a policy file that holds only learned rules. It is a
// dry run, so nothing changes until the developer switches it to enforce.
const newPolicy = `# local-ai-monitor policy, started from learned rules ("monitor policy suggest").
# dry-run: nothing is blocked or asked yet; "monitor tail" shows what would be.
# Switch to "enforce" once the rules look right.
version: 1
mode: dry-run        # enforce | dry-run
default: allow       # allow | deny | ask

rules:
`

// ErrLayout means the rules list is written in a way Append does not edit
// (a flow list, like "rules: [ ... ]"): add the rules by hand.
var ErrLayout = errors.New("the rules list is not a block list; add the rules by hand")

// Append returns the policy text with the learned rules (Report.YAML) at
// the end of its rules list, keeping everything else, comments included,
// as it was. An empty text starts a new dry-run policy. The result is
// checked to be a valid policy.
func Append(text, fragment string) (string, error) {
	if strings.TrimSpace(fragment) == "" {
		return text, errors.New("no rules to add")
	}
	if strings.TrimSpace(text) == "" {
		out := newPolicy + fragment
		_, err := policy.Parse([]byte(out))
		return out, err
	}
	if _, err := policy.Parse([]byte(text)); err != nil {
		return text, fmt.Errorf("the policy file is invalid; fix it first: %w", err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return text, err
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return text, ErrLayout
	}
	root := doc.Content[0]
	lines := strings.SplitAfter(text, "\n")
	if !strings.HasSuffix(text, "\n") {
		lines[len(lines)-1] += "\n"
	}
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	keyAt := -1
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "rules" {
			keyAt = i
		}
	}
	var dash int // column of the list's dashes
	var at int   // line index to insert before
	switch {
	case keyAt < 0:
		lines = append(lines, "\nrules:\n")
		dash, at = 2, len(lines)
	default:
		val := root.Content[keyAt+1]
		switch {
		case val.Kind == yaml.ScalarNode && val.Tag == "!!null":
			dash = 2
		case val.Kind == yaml.SequenceNode && val.Style&yaml.FlowStyle == 0 && len(val.Content) > 0:
			first := val.Content[0]
			line := lines[first.Line-1]
			d := strings.LastIndexByte(line[:min(first.Column-1, len(line))], '-')
			if d < 0 {
				return text, ErrLayout
			}
			dash = d
		default:
			return text, ErrLayout
		}
		at = len(lines)
		if keyAt+2 < len(root.Content) { // another key follows the rules
			at = root.Content[keyAt+2].Line - 1
			// Comments and blank lines just above that key belong to it.
			for at > 0 && (strings.TrimSpace(lines[at-1]) == "" || strings.HasPrefix(lines[at-1], "#")) {
				at--
			}
		}
	}

	var add bytes.Buffer
	if at > 0 && strings.TrimSpace(lines[at-1]) != "" && !strings.HasSuffix(strings.TrimSpace(lines[at-1]), "rules:") {
		add.WriteString("\n")
	}
	indent := strings.Repeat(" ", dash)
	for _, l := range strings.SplitAfter(fragment, "\n") {
		switch {
		case strings.TrimSpace(l) == "":
			add.WriteString(l)
		case strings.HasPrefix(l, "  "):
			add.WriteString(indent + l[2:])
		default:
			add.WriteString(l)
		}
	}
	out := strings.Join(lines[:at], "") + add.String() + strings.Join(lines[at:], "")
	if _, err := policy.Parse([]byte(out)); err != nil {
		return text, fmt.Errorf("the policy with the learned rules would be invalid: %w", err)
	}
	return out, nil
}
