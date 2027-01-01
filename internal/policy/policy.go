// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package policy decides whether an MCP (and later LLM) request may proceed.
//
// Evaluation is pure and in-memory: it runs on the hot path of every request.
package policy

import (
	"fmt"
	"strings"
	"time"
)

// Action is what a rule does with a matching request.
type Action string

const (
	ActionAllow Action = "allow"
	ActionDeny  Action = "deny"
	// ActionAsk holds the call until the developer approves or denies it
	// (in the web UI). No decision in time, or nobody to ask, means deny.
	ActionAsk Action = "ask"
)

// Mode says whether denies are enforced or only recorded.
type Mode string

const (
	ModeEnforce Mode = "enforce"
	ModeDryRun  Mode = "dry-run"
)

// Kind is the kind of request being evaluated.
type Kind int

const (
	KindTool     Kind = iota + 1 // MCP tools/call
	KindResource                 // MCP resources/read
	KindLLM                      // LLM API call (milestone M4)
)

// Policy is a parsed policy file.
type Policy struct {
	Version int
	Mode    Mode
	Default Action
	Rules   []Rule
	Source  string // file it was loaded from; "" when no file exists

	// Invalid is set when the policy file cannot be loaded and there is no
	// earlier valid version to fall back to. An invalid policy blocks every
	// tool call and resource read (fail-closed) and says why.
	Invalid string
}

// Rule is one entry of the rules list. The first rule that matches wins.
type Rule struct {
	Name   string
	Match  Match
	When   []Condition
	Action Action
	// After makes the rule a sequence: it applies only when these earlier
	// calls happened in the session, in order, within Within (history.go).
	After  []Step
	Within Window
}

// Match selects requests by glob patterns; an empty field matches anything.
type Match struct {
	Server   string
	Tool     string
	Resource string
	Provider string
	Model    string
}

// Request describes what is about to happen.
type Request struct {
	Kind     Kind
	Server   string
	Tool     string
	Resource string
	Provider string
	Model    string
	Args     map[string]any
	// Who is calling; not used by the YAML rules, passed to extensions.
	Client  string
	Session string

	// InjectionSeen: a tool result in the same session, at most
	// InjectionWindow ago, looked like a prompt injection (condition
	// after_injection). Callers set it only when the policy uses it.
	InjectionSeen bool
	// TaintSeen: secrets were read earlier in the same session, at most
	// TaintWindow ago (SensitiveSource, or a secret in a tool result);
	// TaintSource says where, for the reason. For tainted_by conditions.
	TaintSeen   bool
	TaintSource string

	// For a simulation over recorded calls (internal/simulate):
	// ArgsUnknown means the arguments were not stored, so a rule that tests
	// them cannot be decided (Decision.Unknown). Redacted means Args were
	// redacted before they were stored, so a redaction mark of a credential
	// kind ("[REDACTED:github-token]") counts as a secret.
	ArgsUnknown bool
	Redacted    bool

	// For sequences, loops, rates and budgets (history.go), set by callers
	// only when the policy uses them (UsesHistory, UsesTokens):
	// ArgsHash identifies the arguments (event.HashArgs); Time is when the
	// call is made (zero: now); History is the session's earlier calls that
	// ran, oldest first; TokensToday is the tokens each model used since
	// DayStart.
	ArgsHash    string
	Time        time.Time
	History     []Call
	TokensToday []ModelTokens
}

// InjectionWindow is how long after a suspicious tool result the condition
// after_injection holds for later calls in the same session.
const InjectionWindow = 15 * time.Minute

// Hook lets an extension make the final decision after the local policy
// (see pkg/ext.PolicyEngine). Nil keeps the local decision.
type Hook func(r Request, local Decision) Decision

// Decide evaluates r and applies the hook, if any. The built-in
// self-protection (see SetProtection) comes first and the hook cannot
// override it.
func Decide(p *Policy, hook Hook, r Request) Decision {
	if p.Invalid == "" {
		if d, ok := protect(r); ok {
			return d
		}
	}
	d := p.Evaluate(r)
	if hook != nil {
		d = hook(r, d)
	}
	return d
}

// Decision is the outcome of evaluating a request.
type Decision struct {
	Action   Action
	Rule     string // "" when the default applied
	Enforced bool   // false in dry-run mode
	Reason   string
	// Detail is what the rule's conditions found, e.g. "the arguments
	// contain a secret (github-token)"; also appended to Reason.
	Detail string
	// Unknown (simulation only, Request.ArgsUnknown): Rule tests the
	// arguments, which were not stored, so the outcome cannot be known.
	// Action is what that rule would do if its conditions held.
	Unknown bool
}

// Blocked reports whether the request must not proceed.
func (d Decision) Blocked() bool { return d.Action == ActionDeny && d.Enforced }

// NeedsApproval reports whether the request must wait for the developer.
// In dry-run mode an ask rule is only recorded.
func (d Decision) NeedsApproval() bool { return d.Action == ActionAsk && d.Enforced }

// AllowAll is the policy in effect when no policy file exists.
func AllowAll() *Policy {
	return &Policy{Version: 1, Mode: ModeEnforce, Default: ActionAllow}
}

func invalidPolicy(source string, err error) *Policy {
	return &Policy{Version: 1, Mode: ModeEnforce, Default: ActionDeny, Source: source, Invalid: err.Error()}
}

// Evaluate returns the decision for r.
func (p *Policy) Evaluate(r Request) Decision {
	if p.Invalid != "" {
		return Decision{
			Action: ActionDeny, Rule: "invalid-policy", Enforced: true,
			Reason: "the policy file is invalid, so every call is blocked until it is fixed (" + p.Invalid + ")",
		}
	}
	for _, rule := range p.Rules {
		if !rule.appliesTo(r.Kind) || !rule.Match.matches(r) {
			continue
		}
		var chain string
		if len(rule.After) > 0 {
			ok, note := rule.chainHolds(r)
			if !ok {
				continue
			}
			chain = note
		}
		if r.ArgsUnknown && rule.testsArgs() {
			d := p.decide(rule.Action, rule.Name)
			d.Unknown = true
			return d
		}
		holds, note := rule.conditionsHoldNote(r)
		if !holds {
			continue
		}
		if chain != "" {
			if note != "" {
				note = chain + "; " + note
			} else {
				note = chain
			}
		}
		d := p.decide(rule.Action, rule.Name)
		d.Detail = note
		if note != "" && d.Reason != "" {
			d.Reason += " (" + note + ")"
		}
		return d
	}
	return p.decide(p.Default, "")
}

func (p *Policy) decide(a Action, rule string) Decision {
	d := Decision{Action: a, Rule: rule, Enforced: p.Mode == ModeEnforce}
	switch a {
	case ActionDeny:
		if rule != "" {
			d.Reason = fmt.Sprintf("denied by rule %q", rule)
		} else {
			d.Reason = "denied by the default policy"
		}
	case ActionAsk:
		if rule != "" {
			d.Reason = fmt.Sprintf("rule %q requires approval", rule)
		} else {
			d.Reason = "the default policy requires approval"
		}
	}
	return d
}

// HideTool reports whether a tool should be removed from tools/list because
// every call to it would be blocked, whatever the arguments.
func (p *Policy) HideTool(server, tool string) bool {
	if p.Invalid != "" || p.Mode != ModeEnforce {
		// Keep tools visible so calls reach us and the agent sees why they fail.
		return false
	}
	denied, _ := p.alwaysDenied(server, tool)
	return denied
}

// Tool states reported by ToolStatus.
const (
	StateAllowed     = "allowed"     // no call is denied
	StateConditional = "conditional" // depends on the arguments
	StateDenied      = "denied"      // every call is blocked (and the tool is hidden)
	StateWouldDeny   = "would-deny"  // every call would be blocked, but the mode is dry-run
	StateAsk         = "ask"         // every call waits for the developer's approval
)

// ToolStatus summarizes what the policy does with calls to a tool, and the
// rules responsible (none when the default applies). For a conditional tool
// it lists every rule whose conditions can decide a call.
func (p *Policy) ToolStatus(server, tool string) (state string, rules []string) {
	if p.Invalid != "" {
		return StateDenied, []string{"invalid-policy"}
	}
	if denied, r := p.alwaysDenied(server, tool); denied {
		if r != "" {
			rules = []string{r}
		}
		if p.Mode == ModeDryRun {
			return StateWouldDeny, rules
		}
		return StateDenied, rules
	}
	req := Request{Kind: KindTool, Server: server, Tool: tool}
	for _, rule := range p.Rules {
		if !rule.appliesTo(req.Kind) || !rule.Match.matches(req) {
			continue
		}
		if rule.conditional() {
			rules = append(rules, rule.Name)
			continue
		}
		if len(rules) == 0 {
			if rule.Action == ActionAsk && p.Mode == ModeEnforce {
				return StateAsk, []string{rule.Name}
			}
			return StateAllowed, []string{rule.Name}
		}
		return StateConditional, rules // later rules are never reached
	}
	if len(rules) > 0 {
		return StateConditional, rules
	}
	if p.Default == ActionAsk && p.Mode == ModeEnforce {
		return StateAsk, nil
	}
	return StateAllowed, nil
}

// alwaysDenied reports whether every call to the tool is denied, and by which rule.
func (p *Policy) alwaysDenied(server, tool string) (bool, string) {
	req := Request{Kind: KindTool, Server: server, Tool: tool}
	for _, rule := range p.Rules {
		if !rule.appliesTo(req.Kind) || !rule.Match.matches(req) {
			continue
		}
		if rule.conditional() {
			if rule.Action != ActionDeny {
				return false, "" // some calls may be allowed (or approved)
			}
			continue // a conditional deny may not fire; later rules decide the rest
		}
		return rule.Action == ActionDeny, rule.Name
	}
	return p.Default == ActionDeny, ""
}

// conditional reports whether the rule depends on more than the tool name.
func (r Rule) conditional() bool { return len(r.When) > 0 || len(r.After) > 0 }

func (r Rule) appliesTo(k Kind) bool {
	m := r.Match
	switch {
	case m.Provider != "" || m.Model != "":
		return k == KindLLM
	case m.Tool != "":
		return k == KindTool
	case m.Resource != "":
		return k == KindResource
	default: // server-only rule: the whole MCP server
		return k == KindTool || k == KindResource
	}
}

func (m Match) matches(r Request) bool {
	return globMatch(m.Server, r.Server) &&
		globMatch(m.Tool, r.Tool) &&
		globMatch(m.Resource, r.Resource) &&
		globMatch(m.Provider, r.Provider) &&
		globMatch(m.Model, r.Model)
}

// conditionsHold reports whether all conditions hold for a call with these
// arguments. A condition whose answer cannot be known (an ambiguous path)
// resolves toward deny: it holds for a deny rule and fails for an allow rule.
func (r Rule) conditionsHold(args map[string]any) bool {
	holds, _ := r.conditionsHoldNote(Request{Args: args})
	return holds
}

// testsArgs reports whether a condition of the rule reads the arguments.
func (r Rule) testsArgs() bool {
	for _, c := range r.When {
		if !c.sessionOnly() {
			return true
		}
	}
	return false
}

// UsesInjection reports whether a rule tests after_injection, so callers
// look up Request.InjectionSeen only when it matters.
func (p *Policy) UsesInjection() bool { return p.usesOp("after_injection") }

// UsesTaint reports whether a rule tests tainted_by, so callers look up
// Request.TaintSeen only when it matters.
func (p *Policy) UsesTaint() bool { return p.usesOp("tainted_by") }

func (p *Policy) usesOp(op string) bool {
	for _, r := range p.Rules {
		for _, c := range r.When {
			if strings.TrimPrefix(c.Op, "not_") == op {
				return true
			}
		}
	}
	return false
}

// conditionsHoldNote is conditionsHold, plus what the conditions found
// (e.g. the kinds of secrets), for the decision's reason.
func (r Rule) conditionsHoldNote(req Request) (bool, string) {
	var notes []string
	for _, c := range r.When {
		if tokenOps[c.Op] {
			holds, note := r.tokensOver(c, req)
			if !holds {
				return false, ""
			}
			notes = append(notes, note)
			continue
		}
		holds, known, note := c.evalNote(req)
		if !known {
			holds = r.Action == ActionDeny
		}
		if !holds {
			return false, ""
		}
		if note != "" {
			notes = append(notes, note)
		}
	}
	return true, strings.Join(notes, "; ")
}

// globMatch reports whether s matches pattern. '*' matches any run of
// characters (including '/'), '?' exactly one. An empty pattern matches all.
func globMatch(pattern, s string) bool {
	if pattern == "" {
		return true
	}
	p, str := []rune(pattern), []rune(s)
	pi, si := 0, 0
	star, mark := -1, 0
	for si < len(str) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == str[si]):
			pi++
			si++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case star != -1:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}
