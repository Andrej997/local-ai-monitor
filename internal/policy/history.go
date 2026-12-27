// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package policy

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// This file holds the rules that look at what the session did before the
// current call, and at the day's usage:
//
//   - sequences (kill chains): `after:` lists earlier calls that must have
//     happened, in order, within `within:` calls or a time;
//   - loops: `repeats: N` and `repeats_failed: N` count earlier identical
//     calls (same tool, same arguments);
//   - rate and budget: `calls_per_minute_over: N` and `tokens_today_over: N`.
//
// The policy stays pure: callers pass the session's recent calls in
// Request.History and the day's tokens in Request.TokensToday.

// Call is an earlier tool call of the same session that ran (was not
// blocked, and was not left waiting for an answer in the client).
type Call struct {
	Server   string
	Tool     string
	ArgsHash string
	Failed   bool
	Time     time.Time
	// Steps are the sequence steps the call matched when it was made
	// (Policy.StepsOf), as "rule#index".
	Steps []string
}

// ModelTokens is how many tokens a model used today: input (with cached
// input, as the UI counts it) plus output.
type ModelTokens struct {
	Provider string
	Model    string
	Tokens   int64
}

// Step is one earlier call of a sequence rule.
type Step struct {
	Match Match
	When  []Condition
}

// Window bounds how far back the steps of a sequence may be: within the
// last Calls calls of the session, or within Dur before the current call.
type Window struct {
	Calls int
	Dur   time.Duration
}

func (w Window) String() string {
	switch {
	case w.Dur > 0 && w.Dur%time.Hour == 0:
		return strconv.Itoa(int(w.Dur/time.Hour)) + "h"
	case w.Dur > 0 && w.Dur%time.Minute == 0:
		return strconv.Itoa(int(w.Dur/time.Minute)) + "m"
	case w.Dur > 0:
		return w.Dur.String()
	}
	if w.Calls == 1 {
		return "1 call"
	}
	return strconv.Itoa(w.Calls) + " calls"
}

// Limits of the history callers keep and of the windows rules may use.
const (
	// HistoryLimit is how many recent calls of a session callers pass.
	HistoryLimit = 200
	// HistoryWindow is how far back callers look for them.
	HistoryWindow = 24 * time.Hour
	// MaxWithinCalls bounds `within:` given as a number of calls.
	MaxWithinCalls = 100
	// DefaultWithin is the window of a sequence without `within:`.
	DefaultWithin = 10
	// LoopWindow is how far back repeats and repeats_failed count.
	LoopWindow = 10 * time.Minute
)

// historyOps read Request.History; tokenOps read Request.TokensToday.
var (
	historyOps = map[string]bool{"repeats": true, "repeats_failed": true, "calls_per_minute_over": true}
	tokenOps   = map[string]bool{"tokens_today_over": true}
)

// countOps take a positive whole number (with an optional k or M suffix).
var countOps = map[string]bool{"repeats": true, "repeats_failed": true, "calls_per_minute_over": true, "tokens_today_over": true}

// parseCount reads "5", "2_000_000", "500k" or "2M".
func parseCount(s string) (int64, error) {
	t := strings.ReplaceAll(strings.TrimSpace(s), "_", "")
	mult := int64(1)
	switch {
	case strings.HasSuffix(t, "k"), strings.HasSuffix(t, "K"):
		mult, t = 1_000, t[:len(t)-1]
	case strings.HasSuffix(t, "M"): // not "m", which reads as minutes in `within:`
		mult, t = 1_000_000, t[:len(t)-1]
	}
	n, err := strconv.ParseInt(t, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%q is not a positive whole number", s)
	}
	return n * mult, nil
}

// DayStart is the local midnight that starts t's day: tokens_today_over
// counts from there.
func DayStart(t time.Time) time.Time {
	y, m, d := t.Date()
	return time.Date(y, m, d, 0, 0, 0, 0, t.Location())
}

func (r Request) now() time.Time {
	if r.Time.IsZero() {
		return time.Now()
	}
	return r.Time
}

// evalHistory decides a history op (historyOps).
func (c Condition) evalHistory(r Request) (bool, string) {
	n, _ := parseCount(c.Value)
	now := r.now()
	switch c.Op {
	case "repeats", "repeats_failed":
		failed := c.Op == "repeats_failed"
		var count int64
		for _, h := range r.History {
			if now.Sub(h.Time) > LoopWindow || h.Server != r.Server || h.Tool != r.Tool || h.ArgsHash != r.ArgsHash {
				continue
			}
			if !failed || h.Failed {
				count++
			}
		}
		if count < n {
			return false, ""
		}
		what := "ran"
		if failed {
			what = "failed"
		}
		return true, fmt.Sprintf("the same call with the same arguments already %s %s in the last %d minutes; try a different approach instead of repeating it",
			what, times(count), int(LoopWindow.Minutes()))
	case "calls_per_minute_over":
		count := int64(1) // this call
		for _, h := range r.History {
			if now.Sub(h.Time) <= time.Minute {
				count++
			}
		}
		if count <= n {
			return false, ""
		}
		return true, fmt.Sprintf("this is the %d. tool call of the session in the last minute (limit %d)", count, n)
	}
	return false, ""
}

func times(n int64) string {
	if n == 1 {
		return "once"
	}
	return fmt.Sprintf("%d times", n)
}

// tokensOver decides tokens_today_over. An LLM rule counts the models its
// match selects; any other rule counts every model.
func (r Rule) tokensOver(c Condition, req Request) (bool, string) {
	n, _ := parseCount(c.Value)
	var sum int64
	for _, t := range req.TokensToday {
		if globMatch(r.Match.Provider, t.Provider) && globMatch(r.Match.Model, t.Model) {
			sum += t.Tokens
		}
	}
	if sum <= n {
		return false, ""
	}
	scope := "all models"
	if r.Match.Provider != "" || r.Match.Model != "" {
		scope = "the models this rule matches"
	}
	return true, fmt.Sprintf("%s used %s tokens today (limit %s)", scope, fmtCount(sum), fmtCount(n))
}

func fmtCount(n int64) string {
	s := strconv.FormatInt(n, 10)
	var b strings.Builder
	for i, ch := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(ch)
	}
	return b.String()
}

// StepsOf returns the sequence steps r matches, as "rule#index", for the
// caller to record with the call: later calls of the session see them in
// Request.History. Steps whose conditions test arguments are skipped when
// the arguments are unknown.
func (p *Policy) StepsOf(r Request) []string {
	if r.Kind != KindTool || p.Invalid != "" {
		return nil
	}
	var out []string
	for _, rule := range p.Rules {
		for i, st := range rule.After {
			if !st.Match.matches(r) {
				continue
			}
			if r.ArgsUnknown && conditionsTestArgs(st.When) {
				continue
			}
			ok := true
			for _, c := range st.When {
				holds, known, _ := c.evalNote(r)
				if !known {
					// Like a rule's own conditions: resolve toward the
					// stricter outcome.
					holds = rule.Action != ActionAllow
				}
				ok = ok && holds
			}
			if ok {
				out = append(out, stepMark(rule.Name, i))
			}
		}
	}
	return out
}

func stepMark(rule string, i int) string { return rule + "#" + strconv.Itoa(i) }

// SplitSteps parses a recorded list of steps (StepsAttr).
func SplitSteps(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// StepsAttr is how callers record StepsOf in a span attribute ("steps").
func StepsAttr(steps []string) string { return strings.Join(steps, ",") }

// chainHolds reports whether the steps of a sequence rule happened, in
// order, within its window before the current call, and says which.
func (r Rule) chainHolds(req Request) (bool, string) {
	hist := req.History
	if r.Within.Calls > 0 && len(hist) > r.Within.Calls {
		hist = hist[len(hist)-r.Within.Calls:]
	}
	now := req.now()
	next := 0
	var names []string
	for _, h := range hist {
		if next == len(r.After) {
			break
		}
		if r.Within.Dur > 0 && now.Sub(h.Time) > r.Within.Dur {
			continue
		}
		mark := stepMark(r.Name, next)
		for _, s := range h.Steps {
			if s == mark {
				names = append(names, h.Tool)
				next++
				break
			}
		}
	}
	if next < len(r.After) {
		return false, ""
	}
	return true, fmt.Sprintf("it follows %s in this session, within %s", strings.Join(names, ", then "), r.Within)
}

func conditionsTestArgs(conds []Condition) bool {
	for _, c := range conds {
		if !c.sessionOnly() {
			return true
		}
	}
	return false
}

// UsesHistory reports whether a rule needs Request.History, so callers
// look it up only when it matters.
func (p *Policy) UsesHistory() bool {
	for _, r := range p.Rules {
		if len(r.After) > 0 {
			return true
		}
	}
	for op := range historyOps {
		if p.usesOp(op) {
			return true
		}
	}
	return false
}

// UsesSteps reports whether a rule is a sequence, so callers record
// StepsOf with each call.
func (p *Policy) UsesSteps() bool {
	for _, r := range p.Rules {
		if len(r.After) > 0 {
			return true
		}
	}
	return false
}

// UsesTokens reports whether a rule tests tokens_today_over, so callers
// look up Request.TokensToday only when it matters.
func (p *Policy) UsesTokens() bool { return p.usesOp("tokens_today_over") }
