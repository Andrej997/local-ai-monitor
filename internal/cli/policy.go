// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Andrej997/local-ai-monitor/internal/config"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
)

const examplePolicy = `# local-ai-monitor policy. Changes apply within a second; no restart needed.
#
# Start in dry-run: nothing is blocked, but "monitor tail --blocked" shows
# what WOULD be blocked. Switch to "enforce" once the rules look right.
version: 1
mode: dry-run        # enforce | dry-run
default: allow       # what happens when no rule matches: allow | deny | ask

# Rules are checked top to bottom; the first match wins.
# match: server / tool / resource take glob patterns (* and ?).
#        Server names are shown by "monitor tail".
# when:  conditions on tool arguments (all must hold). Operators:
#        equals, prefix, contains, regex, path_under, each also as not_*.
#        path_under cleans ".." first; relative paths count as suspicious.
#        contains_secret: true finds credentials (API keys, tokens, private
#        keys, passwords in URLs, "password=..."); without arg it checks
#        every argument.
# LLM calls (through the LLM proxy, see "monitor env") match on provider
# and model instead, e.g.  match: { provider: openai, model: "gpt-4*" }
# Note: "default" applies to LLM calls too.
# action: allow | deny | ask. "ask" holds the call until you approve or deny
#        it in the web UI ("monitor serve" must be running); no answer within
#        60s (ask.timeout in config.yaml) means deny. In dry-run it is only
#        recorded.
rules:
  - name: no-shell
    match: { tool: "*shell*" }
    action: deny

  # A credential in a tool call is about to leave the machine (a curl
  # command, a web request, an e-mail) or to be written somewhere.
  - name: secrets-in-tool-calls
    match: { tool: "*" }
    when: { contains_secret: true }
    action: ask

  - name: no-secret-files
    match: { tool: "*" }
    when: { arg: path, regex: '(^|/)(\.env|\.ssh|\.aws|\.gnupg)(/|$)' }
    action: deny

  - name: fs-writes-only-in-projects
    match: { server: "server-filesystem", tool: "write_file" }
    when: { arg: path, not_path_under: "~/projects" }
    action: deny

  # - name: confirm-moves
  #   match: { tool: "move_file" }
  #   action: ask
`

func runPolicy(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: monitor policy init | check | test")
		return 2
	}
	switch args[0] {
	case "init":
		return policyInit(args[1:])
	case "check":
		return policyCheck(args[1:])
	case "test":
		return policyTest(args[1:])
	}
	fmt.Fprintf(os.Stderr, "unknown policy command %q (init, check, test)\n", args[0])
	return 2
}

func policyInit(args []string) int {
	fs := flag.NewFlagSet("policy init", flag.ContinueOnError)
	path := fs.String("policy", config.PolicyPath(), "policy file to create")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if _, err := os.Stat(*path); err == nil {
		fmt.Fprintf(os.Stderr, "%s already exists; not overwriting\n", *path)
		return 1
	}
	if err := os.MkdirAll(filepath.Dir(*path), 0o700); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := os.WriteFile(*path, []byte(examplePolicy), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Printf("Created %s (mode: dry-run)\n", *path)
	return 0
}

func policyCheck(args []string) int {
	fs := flag.NewFlagSet("policy check", flag.ContinueOnError)
	path := fs.String("policy", config.PolicyPath(), "policy file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	p, err := policy.Load(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "INVALID:", err)
		return 1
	}
	if p.Source == "" {
		fmt.Printf("No policy file at %s: everything is allowed. Create one with \"monitor policy init\".\n", *path)
		return 0
	}
	fmt.Printf("OK: %s\n  mode: %s, default: %s, %d rules\n", p.Source, p.Mode, p.Default, len(p.Rules))
	for i, r := range p.Rules {
		fmt.Printf("  %2d. %-30s %s\n", i+1, r.Name, r.Action)
	}
	return 0
}

func policyTest(args []string) int {
	fs := flag.NewFlagSet("policy test", flag.ContinueOnError)
	path := fs.String("policy", config.PolicyPath(), "policy file")
	server := fs.String("server", "", "server name")
	tool := fs.String("tool", "", "tool name (tests a tools/call)")
	resource := fs.String("resource", "", "resource URI (tests a resources/read)")
	argsJSON := fs.String("args", "{}", "tool arguments as JSON")
	provider := fs.String("provider", "", "LLM provider (tests an LLM call): anthropic | openai")
	model := fs.String("model", "", "LLM model, with --provider")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	n := 0
	for _, v := range []string{*tool, *resource, *provider} {
		if v != "" {
			n++
		}
	}
	if n != 1 {
		fmt.Fprintln(os.Stderr, "give exactly one of --tool, --resource or --provider (with --model)")
		return 2
	}
	p, err := policy.Load(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "INVALID:", err)
		return 1
	}
	req := policy.Request{Server: *server, Tool: *tool, Resource: *resource, Provider: *provider, Model: *model}
	if *provider != "" {
		req.Kind = policy.KindLLM
	} else if *tool != "" {
		req.Kind = policy.KindTool
		if err := json.Unmarshal([]byte(*argsJSON), &req.Args); err != nil {
			fmt.Fprintln(os.Stderr, "--args must be a JSON object:", err)
			return 2
		}
	} else {
		req.Kind = policy.KindResource
	}
	d := p.Evaluate(req)
	rule := d.Rule
	if rule == "" {
		rule = "(default)"
	}
	verdict := "ALLOW"
	switch {
	case d.Blocked():
		verdict = "BLOCK"
	case d.Action == policy.ActionDeny:
		verdict = "WOULD-BLOCK (dry-run)"
	case d.NeedsApproval():
		verdict = "ASK (waits for approval in the web UI)"
	case d.Action == policy.ActionAsk:
		verdict = "ALLOW (dry-run; would ask for approval)"
	}
	fmt.Printf("%s  rule: %s\n", verdict, rule)
	if d.Detail != "" {
		fmt.Printf("  %s\n", d.Detail)
	}
	if p.HideTool(*server, *tool) && *tool != "" {
		fmt.Println("  (this tool is also hidden from tools/list)")
	}
	return 0
}
