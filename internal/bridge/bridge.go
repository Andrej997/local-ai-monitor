// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package bridge connects the internal packages to the public extension
// API in pkg/ext: it converts types and wraps extensions so that their
// failures cannot weaken the core (a panicking policy engine means deny).
package bridge

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/pipeline"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
	"github.com/Andrej997/local-ai-monitor/pkg/ext"
)

// PolicyHook adapts an ext.PolicyEngine. It returns nil for the default
// default, so the hot path does no extra work.
func PolicyHook(e ext.PolicyEngine, logf func(string, ...any)) policy.Hook {
	if e == nil {
		return nil
	}
	if _, local := e.(ext.LocalPolicy); local {
		return nil
	}
	return func(r policy.Request, local policy.Decision) (d policy.Decision) {
		defer func() {
			if v := recover(); v != nil {
				if logf != nil {
					logf("policy extension panicked: %v; the call is denied", v)
				}
				d = policy.Decision{Action: policy.ActionDeny, Rule: "policy-extension-error", Enforced: true,
					Reason: "the policy extension failed, so the call is denied"}
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		out := e.Decide(ctx, toRequest(r), toDecision(local))
		return fromDecision(out)
	}
}

func toRequest(r policy.Request) ext.PolicyRequest {
	k := map[policy.Kind]string{policy.KindTool: ext.KindTool, policy.KindResource: ext.KindResource, policy.KindLLM: ext.KindLLM}[r.Kind]
	return ext.PolicyRequest{Kind: k, Server: r.Server, Tool: r.Tool, Resource: r.Resource, Provider: r.Provider,
		Model: r.Model, Args: r.Args, Client: r.Client, Session: r.Session}
}

func toDecision(d policy.Decision) ext.Decision {
	return ext.Decision{Action: string(d.Action), Rule: d.Rule, Enforced: d.Enforced, Reason: d.Reason}
}

// fromDecision validates what an extension returned: an unknown action is
// a deny, so a bug cannot open everything up.
func fromDecision(d ext.Decision) policy.Decision {
	out := policy.Decision{Rule: d.Rule, Enforced: d.Enforced, Reason: d.Reason}
	switch d.Action {
	case ext.Allow:
		out.Action = policy.ActionAllow
	case ext.Deny:
		out.Action = policy.ActionDeny
	case ext.Ask:
		out.Action = policy.ActionAsk
	default:
		return policy.Decision{Action: policy.ActionDeny, Rule: "policy-extension-error", Enforced: true,
			Reason: fmt.Sprintf("the policy extension returned an unknown action %q, so the call is denied", d.Action)}
	}
	if out.Action == policy.ActionDeny && out.Reason == "" {
		out.Reason = "denied by rule " + fmt.Sprintf("%q", d.Rule)
	}
	if out.Action == policy.ActionAsk && out.Reason == "" {
		out.Reason = "rule " + fmt.Sprintf("%q", d.Rule) + " requires approval"
	}
	return out
}

// Span converts a recorded span to its public form (without content).
func Span(s *event.Span) *ext.Span {
	var attrs map[string]string
	if len(s.Attrs) > 0 {
		attrs = make(map[string]string, len(s.Attrs))
		for k, v := range s.Attrs {
			attrs[k] = v
		}
	}
	return &ext.Span{
		TraceID: s.TraceID, SpanID: s.SpanID, ParentID: s.ParentID, LinkKind: s.LinkKind,
		Kind: s.Kind, Method: s.Method, Start: s.Start, Duration: s.Duration, Status: s.Status,
		Server: s.Server, Tool: s.Tool, Resource: s.Resource, Client: s.ClientName, SessionID: s.SessionID,
		ArgsHash: s.ArgsHash, PolicyRule: s.PolicyRule, PolicyAction: s.PolicyAction, PolicyEnforced: s.PolicyEnforced,
		Provider: s.Provider, Model: s.Model, InputTokens: s.InputTokens, OutputTokens: s.OutputTokens,
		CacheReadTokens: s.CacheReadTokens, CacheWriteTokens: s.CacheWriteTokens, Error: s.Error, Attrs: attrs,
	}
}

// Inserter stores spans locally (Store, may be nil) and then hands them to
// the audit sinks. A failing sink is logged and does not stop the others or
// the local store.
type Inserter struct {
	Store pipeline.Inserter
	Sinks []ext.AuditSink
	Logf  func(string, ...any)
}

// Insert implements pipeline.Inserter.
func (in *Inserter) Insert(ctx context.Context, spans []*event.Span) error {
	var err error
	if in.Store != nil {
		err = in.Store.Insert(ctx, spans)
	}
	if len(in.Sinks) == 0 {
		return err
	}
	events := make([]ext.AuditEvent, len(spans))
	for i, s := range spans {
		events[i] = ext.AuditEvent{Time: s.Start.Add(s.Duration), Kind: ext.AuditSpan, Span: Span(s)}
	}
	Record(ctx, in.Sinks, events, in.Logf)
	return err
}

// Record gives events to every sink, logging failures.
func Record(ctx context.Context, sinks []ext.AuditSink, events []ext.AuditEvent, logf func(string, ...any)) {
	for _, s := range sinks {
		func() {
			defer func() {
				if v := recover(); v != nil && logf != nil {
					logf("audit sink panicked: %v", v)
				}
			}()
			if e := s.Record(ctx, events); e != nil && logf != nil {
				logf("audit sink: %v", e)
			}
		}()
	}
}

// Close closes the sinks that hold resources.
func Close(sinks []ext.AuditSink) {
	for _, s := range sinks {
		if c, ok := s.(io.Closer); ok {
			_ = c.Close()
		}
	}
}
