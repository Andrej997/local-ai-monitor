// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package simulate replays recorded calls through a policy: what a new
// rule, or a whole draft policy, would have done with the calls of the
// last days, before it is put in effect.
//
// The recorded calls carry their arguments only when content capture
// (capture.tools) was on, and then redacted. A rule that tests arguments
// cannot be decided for a call without them: such calls are counted as
// unknown, never guessed. Redacted secrets still count for contains_secret
// through their redaction marks.
package simulate

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
	"github.com/Andrej997/local-ai-monitor/internal/redact"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

// Options select the calls to replay.
type Options struct {
	Since    time.Time
	Limit    int    // most calls replayed; default 20000
	Examples int    // most examples returned; default 50
	Focus    string // a rule name: examples are the calls it decides, not the changes
	// FocusPrefix: examples are the calls changed by rules whose name
	// starts with it (learned rules), not every change.
	FocusPrefix string
}

// Outcome is what a policy did, or would do, with one call.
type Outcome struct {
	Action  string `json:"action"`         // allow | deny | ask
	Rule    string `json:"rule,omitempty"` // "" for the default
	Detail  string `json:"detail,omitempty"`
	Unknown bool   `json:"unknown,omitempty"` // the rule tests arguments that were not stored
}

// Change values.
const (
	NewlyDenied    = "newly-denied"
	NewlyAsked     = "newly-asked"
	NoLongerDenied = "no-longer-denied"
	NoLongerAsked  = "no-longer-asked"
	Same           = "same"
	Unknown        = "unknown"
)

// Example is one replayed call.
type Example struct {
	Call   sqlite.Row `json:"-"`
	Was    Outcome    `json:"was"`
	Now    Outcome    `json:"now"`
	Change string     `json:"change"`
}

// RuleCount is how many calls a rule decided in the replay.
type RuleCount struct {
	Name    string `json:"name"`
	Action  string `json:"action"`
	Hits    int    `json:"hits"`
	Unknown int    `json:"unknown"` // calls it might decide, if their arguments were known
	Builtin bool   `json:"builtin,omitempty"`
}

// Report is the result of a replay.
type Report struct {
	Since  time.Time `json:"since"`
	Calls  int       `json:"calls"`
	More   bool      `json:"more"`    // there were more calls than Options.Limit
	NoArgs int       `json:"no_args"` // tool calls replayed without their arguments
	Mode   string    `json:"mode"`    // of the replayed policy

	Allow   int `json:"allow"`
	Deny    int `json:"deny"`
	Ask     int `json:"ask"`
	Unknown int `json:"unknown"`

	NewlyDenied    int `json:"newly_denied"`
	NewlyAsked     int `json:"newly_asked"`
	NoLongerDenied int `json:"no_longer_denied"`
	NoLongerAsked  int `json:"no_longer_asked"`

	Rules       []RuleCount `json:"rules"`
	DefaultHits int         `json:"default_hits"`
	Examples    []Example   `json:"-"`
}

// Run replays the recorded calls since o.Since through p (and the built-in
// self-protection, when it is on). Extensions are not consulted.
func Run(ctx context.Context, st *sqlite.Store, p *policy.Policy, o Options) (*Report, error) {
	if o.Limit <= 0 {
		o.Limit = 20000
	}
	if o.Examples <= 0 {
		o.Examples = 50
	}
	calls, more, err := st.CallsSince(ctx, o.Since, o.Limit)
	if err != nil {
		return nil, err
	}
	rep := &Report{Since: o.Since, Calls: len(calls), More: more, Mode: string(p.Mode), Examples: []Example{}}
	counts := map[string]*RuleCount{}
	var order []string
	if policy.ProtectionOn() {
		counts[policy.ProtectRule] = &RuleCount{Name: policy.ProtectRule, Action: string(policy.ActionAsk), Builtin: true}
		order = append(order, policy.ProtectRule)
	}
	for _, r := range p.Rules {
		if _, ok := counts[r.Name]; !ok {
			counts[r.Name] = &RuleCount{Name: r.Name, Action: string(r.Action)}
			order = append(order, r.Name)
		}
	}
	lastInjection := map[string]time.Time{}
	type taint struct {
		at     time.Time
		source string
	}
	lastTaint := map[string]taint{}
	// The session histories and the day's tokens, rebuilt from the replayed
	// calls for sequence, loop, rate and budget rules. Tokens used earlier
	// that day, before o.Since, are not counted.
	history := map[string][]policy.Call{}
	tokens := map[[2]string]int64{}
	var day time.Time
	var examples []Example // ring of the newest
	for _, c := range calls {
		req, noArgs := request(c)
		if noArgs {
			rep.NoArgs++
		}
		if t, ok := lastInjection[c.SessionID]; ok && c.SessionID != "" && c.Start.Sub(t) <= policy.InjectionWindow {
			req.InjectionSeen = true
		}
		if c.Attrs["injection"] != "" {
			lastInjection[c.SessionID] = c.Start
			// An LLM request carries the flagged tool result itself, so the
			// proxy decided it with the injection already seen.
			if strings.HasPrefix(c.Kind, "llm.") {
				req.InjectionSeen = true
			}
		}

		if t, ok := lastTaint[c.SessionID]; ok && c.SessionID != "" && c.Start.Sub(t.at) <= policy.TaintWindow {
			req.TaintSeen, req.TaintSource = true, t.source
		}
		if c.Attrs["taint"] != "" {
			lastTaint[c.SessionID] = taint{c.Start, c.Attrs["taint_source"]}
			// The proxy marks a request with a secret before deciding it; a
			// tool call is marked when its result arrives, after its own decision.
			if strings.HasPrefix(c.Kind, "llm.") {
				req.TaintSeen, req.TaintSource = true, c.Attrs["taint_source"]
			}
		}

		req.ArgsHash, req.Time = c.ArgsHash, c.Start
		if c.SessionID != "" && req.Kind == policy.KindTool {
			req.History = history[c.SessionID]
		}
		if ds := policy.DayStart(c.Start); !ds.Equal(day) {
			day, tokens = ds, map[[2]string]int64{}
		}
		for k, n := range tokens {
			req.TokensToday = append(req.TokensToday, policy.ModelTokens{Provider: k[0], Model: k[1], Tokens: n})
		}

		d := policy.Decide(p, nil, req)

		if c.Provider != "" {
			tokens[[2]string{c.Provider, c.Model}] += c.InputTokens + c.CacheReadTokens + c.CacheWriteTokens + c.OutputTokens
		}
		if c.SessionID != "" && req.Kind == policy.KindTool && ran(c) {
			h := append(history[c.SessionID], policy.Call{Server: c.Server, Tool: c.Tool, ArgsHash: c.ArgsHash,
				Failed: c.Status == event.StatusError, Time: c.Start, Steps: steps(p, req, c)})
			if len(h) > policy.HistoryLimit {
				h = h[len(h)-policy.HistoryLimit:]
			}
			history[c.SessionID] = h
		}

		now := Outcome{Action: string(d.Action), Rule: d.Rule, Detail: d.Detail, Unknown: d.Unknown}
		was := Outcome{Action: c.PolicyAction, Rule: c.PolicyRule}
		if was.Action == "" {
			was.Action = string(policy.ActionAllow)
		}
		rc := counts[d.Rule]
		switch {
		case d.Unknown:
			rep.Unknown++
			if rc != nil {
				rc.Unknown++
			}
		default:
			switch d.Action {
			case policy.ActionDeny:
				rep.Deny++
			case policy.ActionAsk:
				rep.Ask++
			default:
				rep.Allow++
			}
			if rc != nil {
				rc.Hits++
			} else if d.Rule == "" {
				rep.DefaultHits++
			}
		}
		change := compare(was, now)
		switch change {
		case NewlyDenied:
			rep.NewlyDenied++
		case NewlyAsked:
			rep.NewlyAsked++
		case NoLongerDenied:
			rep.NoLongerDenied++
		case NoLongerAsked:
			rep.NoLongerAsked++
		}
		keep := change != Same && change != Unknown
		if o.Focus != "" {
			keep = d.Rule == o.Focus
		} else if o.FocusPrefix != "" {
			keep = keep && strings.HasPrefix(d.Rule, o.FocusPrefix)
		}
		if keep {
			examples = append(examples, Example{Call: c.Row, Was: was, Now: now, Change: change})
			if len(examples) > o.Examples {
				examples = examples[1:]
			}
		}
	}
	for i := len(examples) - 1; i >= 0; i-- { // newest first
		rep.Examples = append(rep.Examples, examples[i])
	}
	for _, n := range order {
		rep.Rules = append(rep.Rules, *counts[n])
	}
	if rep.Rules == nil {
		rep.Rules = []RuleCount{}
	}
	return rep, nil
}

// ran reports whether a recorded call ran: it was not blocked, and was not
// left waiting for an answer in the client.
func ran(c sqlite.CallRow) bool {
	return c.Status != event.StatusBlocked && c.Attrs["approval"] != "asked_in_claude"
}

// steps are the sequence steps of p a recorded call matches. Without its
// arguments, the steps that test them are taken from what was recorded
// when the call was made.
func steps(p *policy.Policy, req policy.Request, c sqlite.CallRow) []string {
	out := p.StepsOf(req)
	if !req.ArgsUnknown {
		return out
	}
	seen := map[string]bool{}
	for _, s := range out {
		seen[s] = true
	}
	for _, s := range policy.SplitSteps(c.Attrs["steps"]) {
		if !seen[s] {
			out = append(out, s)
		}
	}
	return out
}

// request rebuilds the policy request of a recorded call. noArgs reports a
// tool call whose arguments were not stored (or were cut by the size limit).
func request(c sqlite.CallRow) (req policy.Request, noArgs bool) {
	req = policy.Request{Server: c.Server, Tool: c.Tool, Resource: c.Resource, Provider: c.Provider,
		Model: c.Model, Client: c.ClientName, Session: c.SessionID}
	switch {
	case strings.HasPrefix(c.Kind, "llm."):
		req.Kind = policy.KindLLM
		// The secrets the request carried, as marks, for contains_secret.
		if kinds := c.Attrs["secrets"]; kinds != "" {
			var marks []string
			for _, k := range strings.Split(kinds, ",") {
				marks = append(marks, redact.Mark(k))
			}
			req.Args, req.Redacted = map[string]any{"turn": strings.Join(marks, " ")}, true
		}
	case c.Kind == "mcp.resource":
		req.Kind = policy.KindResource
	default:
		req.Kind = policy.KindTool
		var args map[string]any
		if c.Input != "" && json.Unmarshal([]byte(c.Input), &args) == nil {
			req.Args, req.Redacted = args, true
		} else {
			req.ArgsUnknown, noArgs = true, true
		}
	}
	return req, noArgs
}

func compare(was, now Outcome) string {
	if now.Unknown {
		return Unknown
	}
	if was.Action == now.Action {
		return Same
	}
	switch now.Action {
	case string(policy.ActionDeny):
		return NewlyDenied
	case string(policy.ActionAsk):
		if was.Action == string(policy.ActionDeny) {
			return NoLongerDenied
		}
		return NewlyAsked
	}
	if was.Action == string(policy.ActionDeny) {
		return NoLongerDenied
	}
	return NoLongerAsked
}
