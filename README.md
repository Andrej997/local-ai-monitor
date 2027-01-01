<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg">
    <img src="docs/brand/logo.svg" alt="local-ai-monitor" height="48">
  </picture>
</h1>

**See and control what your AI agents do: every tool call and every LLM request, on your own machine.**

[![License: AGPL v3](https://img.shields.io/badge/license-AGPL--3.0--only-blue.svg)](LICENSE)
[![CI](https://github.com/Andrej997/local-ai-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/Andrej997/local-ai-monitor/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/go-1.26%2B-00ADD8.svg)](go.mod)
[![M8ven Score](https://m8ven.ai/badge/mcp/andrej997-local-ai-monitor-mjf8c2?v=237a9bdc57a7c8abac9fb3f23deb8ffd)](https://m8ven.ai/mcp/andrej997-local-ai-monitor-mjf8c2?s=readme)

**Website:** [local-ai-monitor.pages.dev](https://local-ai-monitor.pages.dev/)

`local-ai-monitor` sits between your AI tools (Claude Code, Claude Desktop, Cursor, your own agents) and the MCP servers and LLM APIs they call. It records every request, blocks what your policy forbids before it runs, can hold a risky call until you approve it, and shows one agent task as one request path, from the prompt through each model call to each tool it ran.

It is a single Go binary with a local web UI. No account, no cloud, no telemetry: nothing leaves your machine except the requests your tools were already sending (and, only if you turn it on, an export to your own OpenTelemetry collector).

> **Status: early development.** It works day to day and is released on [GitHub](https://github.com/Andrej997/local-ai-monitor/releases), but commands, settings and the extension API may still change before 1.0.

## Features

- **Every tool call, in one place:** MCP servers over stdio and Streamable HTTP, and with the Claude Code hook also Claude Code's built-in tools (Bash, Write, Edit…), claude.ai connectors and plugins.
- **Policy in YAML:** `allow`, `deny` or `ask` by server, tool, arguments (`path_under`, `regex`, …), LLM provider or model.
- **Stops secrets from leaving:** a rule with `contains_secret` asks or blocks when an API key, token, private key or password is about to go out in a tool call, such as a `curl` command or a web request. Dry-run mode to see what would be blocked. Changes apply within a second; an invalid policy blocks everything (fail-closed).
- **Read a secret, then send it out:** the monitor notes when a session reads credentials (`.env`, `~/.ssh`, `~/.aws`, `printenv`, a key in a tool result) and which calls send data off the machine, and to where. A rule can ask before anything leaves a session that read secrets, or allow web requests only to the hosts you list. Secrets on their way to a model are recorded too, and can be blocked or masked.
- **Sequences, loops and budgets:** rules over what a session did before the current call: a download followed by running the script, the same failing call retried again and again, too many calls a minute, or more tokens today than you allow.
- **Approve risky calls:** `ask` rules hold a call until you click Allow or Deny in the web UI, with a desktop notification. Approve from the terminal or from your phone (a Telegram bot with Allow / Deny buttons), and remember an approval for a session, a few hours or one folder, so the same call does not ask again.
- **Flags prompt injection:** tool results (web pages, files, e-mails) are scanned for text written to steer the model: "ignore previous instructions", "do not tell the user", hidden Unicode, instructions in HTML comments or base64. The call is marked, the model gets a warning, and an `after_injection` rule can ask before what comes next.
- **Rules from real calls:** open a call and get the YAML of a rule that matches it, with how many recorded calls it would have caught. Replay the recorded calls through a draft policy before you enforce it, in the UI or with `monitor policy simulate`.
- **Learn rules from what agents do:** after a few days of work, the monitor proposes a least-privilege policy from the recorded calls: the hosts that got data, the folders that got files, the tools of each MCP server and connector and the models that were used. Anything else asks first. Each proposal shows how many past calls it would have asked about.
- **Guards itself:** a built-in rule asks before an agent edits the policy, removes the Claude Code hook, stops the service or calls the monitor's local API.
- **LLM proxy** for the Anthropic and OpenAI APIs (and OpenAI-compatible ones such as Ollama or vLLM): model, tokens and the tools each response asked for, streamed through without delay.
- **Request paths:** LLM calls and the tool calls they caused, linked into one trace per agent task, with a waterfall view.
- **Why a call happened:** open a tool call to see the model response that asked for it (and what the model wrote), the results it had just read, and whether one of them looked like a prompt injection or secrets were read earlier.
- **What a task changed:** the edits an agent made to files during a task (Write, Edit, MultiEdit, NotebookEdit and MCP file servers), as one diff per file, each change linked to its call.
- **Private by default:** only metadata is stored. Content capture is opt-in, and then always redacted: API keys, passwords, e-mail addresses, card numbers, IBANs, and special categories of personal data (health, religion, …) through language packs you can extend.
- **Local web UI:** live feed with a time range for going back through history, request paths, tools inventory, policy hit counts, a built-in guide, light and dark theme. `monitor tail` for the terminal.
- **OpenTelemetry export** (OTLP/HTTP, GenAI conventions) to Jaeger, Grafana Tempo, Langfuse and others. Captured content is never exported.

## Install

macOS and Linux are tested; Windows builds but is not tested yet. The web UI is embedded in the binary.

**With Homebrew** (macOS and Linux):

```sh
brew install Andrej997/tap/local-ai-monitor
```

**Debian, Ubuntu, Fedora, RHEL:** download the `.deb` or `.rpm` for your architecture from [Releases](https://github.com/Andrej997/local-ai-monitor/releases) and install it, for example `sudo apt install ./local-ai-monitor_*_amd64.deb` or `sudo dnf install ./local-ai-monitor-*.x86_64.rpm`. It puts `monitor` in `/usr/bin`.

After an upgrade (`brew upgrade`, a new package), run `monitor service restart` if you use the background service, so it runs the new version. The hooks and client configs keep working: they point at the stable path (such as `/opt/homebrew/bin/monitor` or `/usr/bin/monitor`), not at a folder of one version.

**Or download a binary** from [Releases](https://github.com/Andrej997/local-ai-monitor/releases): pick the archive for your system (`darwin` is macOS, `arm64` is Apple Silicon), unpack it and put `monitor` somewhere on your `PATH`, for example:

```sh
tar xzf local-ai-monitor_*_darwin_arm64.tar.gz monitor
mkdir -p ~/.local/bin && mv monitor ~/.local/bin/
```

The macOS binaries are not notarized by Apple yet (Homebrew removes the quarantine flag for you). If macOS refuses to open one that you downloaded with a browser, run `xattr -d com.apple.quarantine ~/.local/bin/monitor` once. `checksums.txt` in each release has the SHA-256 of every archive.

**Or with Go** (1.26 or newer):

```sh
go install github.com/Andrej997/local-ai-monitor/cmd/monitor@latest
```

This puts `monitor` in `$(go env GOPATH)/bin`. `monitor version` shows what you have. `@latest` is the latest release; `@main` builds the newest commit on `main`, with the features that are not released yet.

From source:

```sh
git clone https://github.com/Andrej997/local-ai-monitor.git
cd local-ai-monitor
make build      # bin/monitor, UI already embedded
make test
make ui         # only if you change the UI in web/ (needs Node)
```

## Quick start

**1. Start the monitor** and open the UI:

```sh
monitor policy init       # creates ~/.monitor/policy.yaml in dry-run mode (records, blocks nothing)
monitor service install   # runs "monitor serve" in the background, also after a restart
```

Then open http://127.0.0.1:8787/. To run it in a terminal instead: `monitor serve --open` (or just `monitor`), and use another terminal for the next steps.

**2. Connect your tools.** Pick what you use:

```sh
# Claude Code: every tool call (built-in tools, connectors, plugins, MCP); start a new session afterwards
monitor hook install

# Claude Code or your own agents: the LLM calls too, for full request paths
eval "$(monitor env)"   # then start claude (or your agent) from this shell

# Claude Desktop, Cursor and other MCP clients: wrap the MCP servers in their config
monitor install --dry-run   # shows what would change
monitor install             # then restart the client
```

**3. Use your agent as usual** and watch the calls appear in the UI. When you know what you want to stop, add rules to `~/.monitor/policy.yaml` and switch `mode: dry-run` to `mode: enforce` (see [Policy](#policy)).

Everything is undone with `monitor hook uninstall` and `monitor uninstall`.

## Contents

- [Policy](#policy) · [Secrets leaving the machine](#secrets-leaving-the-machine) · [Ask before running](#ask-before-running) · [Remember an approval](#remember-an-approval) · [From your phone](#approve-from-your-phone-telegram) · [Try rules on recorded calls](#try-rules-on-recorded-calls) · [Prompt injection](#prompt-injection) · [Self-protection](#self-protection)
- [Claude Code hook](#every-claude-code-tool-call-hook)
- [MCP servers from config files](#mcp-servers-from-config-files-claude-desktop-cursor-claude-code) · [by hand](#use-with-an-mcp-client-by-hand)
- [LLM calls and request paths](#llm-calls-and-request-paths)
- [Run in the background](#run-in-the-background) · [Web UI](#web-ui) · [Terminal](#watch-from-the-terminal)
- [What is stored](#what-is-stored-and-for-how-long) · [OpenTelemetry](#export-to-opentelemetry)
- [Settings](#settings-file) · [Environment](#environment)
- [How it works](#how-it-works) · [Known limitations](#known-limitations) · [Extending](#extending)

## Policy

```sh
monitor policy init      # writes ~/.monitor/policy.yaml in dry-run mode
monitor policy check     # validates it
monitor policy test --server filesystem --tool write_file --args '{"path":"/etc/hosts"}'
monitor policy simulate  # replays the recorded calls through it
monitor policy suggest   # proposes rules from what the agents did (--write adds them)
```

```yaml
version: 1
mode: enforce          # or dry-run: record what would be blocked, block nothing
default: allow
rules:                 # first match wins
  - name: no-shell
    match: { tool: "*shell*" }
    action: deny
  - name: writes-only-in-projects
    match: { server: filesystem, tool: write_file }
    when: { arg: path, not_path_under: "~/projects" }
    action: deny
```

The policy works like this:

- **Changes apply within a second.** No restart is needed.
- **An edit that breaks the file is ignored** and the previous policy stays in effect. If the file is invalid at startup, every call is blocked until you fix it (fail-closed).
- **Blocked tool calls are not sent to the server.** The agent gets a tool error that names the rule, so the model can adapt.
- **Tools that are always denied are hidden** from `tools/list`.
- **`path_under` / `not_path_under` clean `..` before comparing.** On macOS and Windows they also ignore case. Relative paths count as suspicious: deny rules apply to them, allow rules don't.
- **Condition operators:** `equals`, `prefix`, `contains`, `regex`, `path_under`, `contains_secret`, `after_injection`, `tainted_by`, `sends_out`, `host_in`, plus a `not_` form of each; and `repeats`, `repeats_failed`, `calls_per_minute_over`, `tokens_today_over`, which take a number. A rule with `after:` applies only after earlier calls (see below).

### Secrets leaving the machine

`contains_secret: true` holds when a tool call's arguments carry a credential: API keys and tokens of known formats, private keys, JWTs, `Bearer` values, passwords in URLs (`postgres://app:…@db`) and `password=…` / `api_key: …` values, including values under keys such as `password` or `x-api-key`. Without `arg` it checks every argument. Placeholders (`$API_KEY`, `<your-key>`, `changeme`) and plain words do not count, nor do e-mail addresses and other personal data.

```yaml
  - name: secrets-in-tool-calls      # in the policy that `monitor policy init` writes
    match: { tool: "*" }
    when: { contains_secret: true }
    action: ask                      # or deny
```

The reason names what was found, e.g. `rule "secrets-in-tool-calls" requires approval (the arguments contain a secret (github-token))`. It catches a key pasted into a `curl` command, sent in a web request or an e-mail, or written to a file; to let your project's own `.env` be written, put an `allow` rule for that path above it.

### Read a secret, then send it out

A key that is copied by hand into a `curl` command is caught by `contains_secret`. An agent that reads `.env` and then uploads a file, or sends an e-mail that sums it up, is not: what goes out no longer looks like a key. So the monitor follows the session instead:

- **Where secrets come in.** A call reads credentials when it reads a credential file (`.env` and `.env.*` except `.env.example` and the like, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.config/gcloud`, `~/.docker`, `.netrc`, `.npmrc`, `*.pem`, `*.key`, `id_rsa`, `credentials.json`…), runs a command that prints secrets (`printenv`, `env`, `security find-generic-password`, `gh auth token`, `gcloud auth print-access-token`…), or gets a result with a credential in it. The call is marked *secret read*.
- **Where data goes out.** `WebFetch` and `WebSearch`; shell commands with `curl`, `wget`, `nc`, `ssh`, `scp`, `rsync`, `git push`/`clone`/`fetch`, `gh`, `npm publish`, `docker push`, cloud CLIs; MCP tools with a `url` argument or a name that starts with `send`, `post`, `reply`, `forward`, `upload`, `publish`, `share`, `comment`…. The destination (host, `mcp:<server>`, or `?` when the arguments do not show it) is stored with the call. Requests to `localhost` do not count.

```yaml
  - name: no-exfil-after-secrets            # in the policy that `monitor policy init` writes
    match: { tool: "*" }
    when: [ { tainted_by: secrets }, { sends_out: true } ]   # read secrets in the last 24 hours, now sends data out
    action: ask
  - name: known-hosts-only
    match: { server: claude-code, tool: WebFetch }
    when: { not_host_in: [github.com, "*.python.org"] }     # "*.x.com" covers x.com and every name under it
    action: ask
```

The reason says both halves, e.g. `secrets were read earlier in this session (~/.aws/credentials); it sends data out of the machine: paste.example`. A destination the arguments do not show (`git push origin`, `curl $URL`) counts as not in the list. A session stays marked for 24 hours, because what the model read stays in its context; local work (`go test`, editing files) goes on as before. Through the hook the session is the Claude Code session; through `monitor wrap` it is the server process.

Text that is data, not a command, does not count: the body of a here-document fed to a program (`python3 - <<'EOF'`, `cat > notes.md <<EOF`) and the quoted arguments of `grep`, `echo`, `sed`, `git commit -m` and the like. A here-document fed to a shell, `bash -c "…"` and `"$(…)"` are still read. Each network command is judged on its own, so `curl localhost:8080 && curl $URL` still counts as sending out.

These are heuristics over ordinary commands: a script that reads the key and uploads it in one step, or a destination built at run time, can get past them. Like the self-protection, they catch mistakes and the plain cases.

**Secrets sent to a model.** The LLM proxy checks what each request adds to the conversation (the new messages, not the resent history). A credential there marks the request (*secret sent*) and the agent task, so `tainted_by: secrets` works on LLM rules too, and a provider rule with `contains_secret: true` can ask or block before the request leaves:

```yaml
  - name: no-secrets-to-models
    match: { provider: "*" }
    when: { contains_secret: true }
    action: ask
```

With `llm_proxy.mask_secrets: true` in `config.yaml` the proxy replaces every credential in a request (history included, since clients resend it) with a `[REDACTED:<kind>]` mark before it goes upstream; the policy then sees the masked request. E-mail addresses and other personal data are left alone, and so are images, files and the model's signed reasoning blocks. Off by default: the model cannot use a masked key either.

### Sequences, loops and budgets

Some risks show only in the order of calls. A rule with `after:` applies only when earlier calls of the same session happened, in order, within a window: `within: 5` calls (the default is 10, at most 100) or a time such as `within: 30m` (at most 24h). Each step is a `match` with optional `when` conditions, like a rule of its own.

```yaml
  - name: download-then-run
    after:
      - match: { server: claude-code, tool: Bash }
        when: { arg: command, regex: '\b(curl|wget)\b' }
    within: 5
    match: { server: claude-code, tool: Bash }
    when: { arg: command, regex: '^(sh|bash|zsh) ' }
    action: ask
  - name: stop-failing-loops        # in the policy that `monitor policy init` writes
    match: { tool: "*" }
    when: { repeats_failed: 3 }      # this exact call already failed 3 times in the last 10 minutes
    action: ask
  - name: slow-down
    match: { tool: "*" }
    when: { calls_per_minute_over: 30 }
    action: ask
  - name: opus-budget
    match: { model: "claude-opus*" }
    when: { tokens_today_over: 20M } # also 500k or 2_000_000
    action: deny
```

- **Steps are recorded when their call is made**, with the rule in effect then: a new sequence rule sees only the calls made after it was added. Only calls that ran count; blocked calls, and calls handed to Claude Code's own prompt and never answered, do not.
- **`repeats: N`** holds when the same call, with the same arguments, already ran N times in the session in the last 10 minutes; **`repeats_failed: N`** counts only the runs that failed. The reason asks the agent to try something else instead of repeating it.
- **`calls_per_minute_over: N`** counts this call and the session's other tool calls of the last minute.
- **`tokens_today_over: N`** sums today's tokens (since local midnight; input with cached input, as the UI shows it, plus output) of the LLM calls the proxy recorded. On a `provider`/`model` rule it counts only the models the rule matches; on a tool rule, every model.
- The session is the Claude Code session through the hook, and the server process through `monitor wrap`. The simulation replays all of these over the recorded calls.

### Ask before running

`action: ask` holds a call until you allow or deny it in the web UI:

```yaml
  - name: confirm-moves
    match: { server: filesystem, tool: move_file }
    action: ask
  - name: confirm-opus
    match: { provider: anthropic, model: "claude-opus*" }
    action: ask
```

- The request appears at the top of every view of the web UI, with what the rule found, the command or arguments (secrets redacted) and a countdown; a bar points to it when you have scrolled away, and a call that expired or was answered elsewhere says so until you dismiss it. **Allow once** sends it on; **Deny** answers the agent with a tool error (MCP) or HTTP 403 (LLM). A desktop notification announces it (macOS, Linux with `notify-send`; `ask.notify: false` turns it off).
- **It fails closed.** No answer within 60 s (`ask.timeout`), no `monitor serve` running, or no database means deny, with a message that says why.
- Other calls keep flowing while one waits. If the client cancels the request, the wait ends and nothing is sent.
- The arguments shown for a decision are deleted once it is made; with capture off, nothing of them is kept.
- In `dry-run` mode an ask rule is only recorded.
- Limitation: ask protects against an agent's mistakes, not against an agent that sets out to get around it. An agent with a shell runs as your user and could edit the policy or call the local API itself (the [self-protection](#self-protection) catches the plain attempts). The decision endpoint needs a per-process token, a JSON body and a local `Origin`, which stops web pages, not local programs.

### Remember an approval

When the same call asks again and again, remember the approval for a while instead of clicking each time:

- **In the web UI:** a call waiting for approval offers **Allow for this session** and **Allow for** 15 min, 1 hour or 8 hours, optionally **only under** the folder of the paths in its arguments. A call that asked in Claude Code's own prompt has **Don't ask again…** in its details.
- **In the terminal:** `monitor approve` lists the calls waiting in the web UI; `monitor approve ID --session` (or `--for 1h`, `--path DIR`) allows one and remembers it, `monitor deny ID` denies it. `monitor grant add --from-span SPAN_ID --for 1h` remembers a recorded call.
- **What it covers:** the same ask rule and the same server and tool (or provider and model), in the same session or in all of them. With a folder, every path in the arguments must be under it; a call whose arguments carry a command (`Bash`) never matches a folder.
- **Limits:** a remembered approval lasts at most 24 hours; for longer, write an `allow` rule. It never overrides a `deny`, and the [self-protection](#self-protection) cannot be remembered.
- The Policy screen lists them with their scope, end and how often they were used, and revokes them; so does `monitor grant list` / `monitor grant revoke ID`. A call that went through this way is marked *remembered approval*.

### Approve from your phone (Telegram)

A call that waits for approval can also be answered in Telegram, so an agent does not stand still while you are away from the computer:

1. In Telegram, make a bot with [@BotFather](https://t.me/BotFather) (`/newbot`) and copy its token.
2. Run `monitor telegram setup` and paste the token (or set `MONITOR_TELEGRAM_TOKEN`). It shows a one-time code and a link: open the link on the phone and press **Start**. That pairs your private chat with the bot.
3. For Claude Code calls, let the monitor ask instead of Claude Code's own prompt: `monitor hook ask web`. It sets `hook.ask: web` in `config.yaml` (keeping the rest of the file), raises a wait under 2 minutes to 10 (`--timeout` picks another) and applies from the next call, without a restart. `monitor hook ask claude` goes back to Claude Code's prompt. Once a bot is paired, the switch in the web UI's header does the same with one click (terminal icon: Claude Code; phone icon: phone & web).

Each waiting call then arrives in the chat: who wants to run what, the rule, the arguments (secrets redacted) and until when it waits, with **Allow**, **Allow 1h** (remembered, as above) and **Deny**. The web UI and the terminal can still answer it; the first answer counts, and the message then shows how the call ended. `/pending` sends the waiting calls again.

- **Nothing listens for Telegram:** `monitor serve` polls the Bot API, so the monitor stays on `127.0.0.1` and needs no tunnel.
- **Only you:** a button counts only from the paired user in the paired chat, and each button carries a signature made with a secret that stays in `~/.monitor/telegram.json` (mode 600, with the token). Messages from anyone else get no answer.
- **The self-protection is denied-only on the phone by default:** a call that would change the monitor itself (its policy, settings, hooks or service) gets only **Deny** there, so that a slip of the thumb or someone else in your Telegram account cannot turn the monitor off. `monitor telegram self-protection on` adds **Allow once** for those calls too, as in the web UI, with a warning in the message; they are never remembered. `off` goes back to deny only.
- **Privacy:** messages pass through Telegram's servers (bot chats are not end-to-end encrypted). `monitor telegram setup --hide-args` leaves the arguments out.
- `monitor telegram status` shows the pairing, `test` sends a test message, `off` forgets the bot. Serve notices a new or removed pairing within a few seconds.

### Try rules on recorded calls

- **From a call:** open a call in the web UI and choose *Create a rule from this call*. Pick deny, ask or allow, how wide the match is (this tool, any server's tool of that name, the whole server; for LLM calls the model or the provider) and, with `capture.tools` on, a condition on one argument. You get the YAML to paste into the policy, and how many calls of the last 7 days it would have decided.
- **A whole draft:** the Policy screen replays the recorded calls through an edited copy of the policy and lists every call it would handle differently: newly denied, newly asked, no longer denied. From the terminal, `monitor policy simulate --policy draft.yaml --days 30`.
- **Learned from what the agents did:** the Policy screen's *Suggest rules from what the agents did*, or `monitor policy suggest`, reads the recorded calls of the last days (7 by default) and proposes rules in four groups:
  - **hosts:** calls that send data out (`sends_out`) may go only to the hosts seen (`not_host_in`); three or more names under one domain become `*.domain`. Stand-in names (`*.example`, `example.com`, `.test`) and what only looked like a host are left out. A call whose destination its arguments do not show (`git push origin`, `curl $URL`) will ask.
  - **writes:** `Write`, `Edit`, `MultiEdit`, `NotebookEdit` and MCP `write_file`/`edit_file` only under the folders seen (needs `capture.tools`; shell commands that write are not covered).
  - **tools:** for each MCP server and connector, the tools seen are allowed and any other tool of that server asks. A new server is not affected.
  - **models:** for each LLM provider, the models seen are allowed and any other model asks.

  The rules go **after** your rules, so an existing rule always wins, and they are proposed only when the policy's `default` is `allow`. Each group shows what it learned from and how many recorded calls it would have asked about. `monitor policy suggest --write` (or `--only hosts,writes --days 14`) adds them to the end of the `rules:` list and keeps a backup in `~/.monitor/backups/`; with no policy file it starts one in dry-run mode. Run it again after removing the `learned-…` rules of a group to learn it again. An agent running `--write` is asked about by the self-protection.
- Nothing is saved from the UI: rules are changed in the file.
- Arguments are stored only with `capture.tools` on, and then redacted. A rule that tests arguments cannot be decided for a call without them; such calls are counted as *unknown*, not guessed. Redacted credentials still count for `contains_secret`, through their `[REDACTED:<kind>]` marks.

### Prompt injection

A web page, file, issue or e-mail can carry text written for the AI that reads it. Every tool result the monitor sees is scanned: Claude Code tools through the hook, MCP servers through `monitor wrap` and the HTTP proxy, and, through the LLM proxy, the tool results an agent built on an SDK sends back to the model (only those of the newest turn, never the user's prompt or the system prompt). It looks for:

- phrases from the language packs (key `injection`, English and Serbian built in): instructions to drop earlier instructions, text addressed to an AI, requests to keep something from the user, requests to send keys or files somewhere;
- invisible Unicode that can carry text (tag characters, runs of zero-width characters, bidirectional overrides), instructions inside HTML comments or base64 blocks, and chat-format markers such as `<|im_start|>` or `[INST]`.

A hit marks the call (*injection?* in the UI, filter `status=injection`), and the model gets a warning next to the result to treat it as data: `additionalContext` in Claude Code, an extra text item in an MCP result, a text block after the tool results in an LLM request (besides masking secrets when you turn that on, the only change the LLM proxy makes to a request). Results that only echo what the agent itself wrote (Write, Edit, the edit diff of a Bash command) are not scanned. To hold what comes next for your answer:

```yaml
  - name: confirm-after-injection
    match: { tool: "*" }
    when: { after_injection: true }    # a result in this session was flagged in the last 15 minutes
    action: ask
```

With `match: { provider: "*" }` the same condition holds an LLM request that carries a flagged tool result, and the next requests of that agent task, until you answer.

These are signals, not a classifier: a paraphrase slips through, and a page that explains prompt injection is flagged too. Only the kinds found are stored, plus the matched text when `capture.tools` is on. `injection.scan: false` turns the scan off, `injection.warn: false` keeps the marks but stops the warning. Through the LLM proxy the matched text is stored only when `capture.prompts` is on.

### Self-protection

A built-in rule, `monitor-self-protection`, asks before a tool call that would change the monitor itself:

- writing to `~/.monitor` (policy, settings, database), the monitor binary, the MCP client configs, Claude Code's settings (`~/.claude/settings.json`, and any project's `.claude/settings.json` or `settings.local.json`, where hooks can be turned off), or the service file;
- `monitor hook uninstall`, `monitor uninstall`, `monitor service uninstall`, stopping the service with `launchctl` or `systemctl`, killing the monitor;
- `monitor approve` and `monitor grant add`, which would approve calls on your behalf, and `monitor telegram setup` / `off`, which decide where approvals are answered;
- any request to the local API (`http://127.0.0.1:<port>/api/v1/…`).

Reading these files is fine (`Read`, `cat`, MCP `read_*` tools), except `~/.monitor/telegram.json`, which holds the Telegram bot token and the key that signs its buttons. It runs before the policy file and ahead of extensions, in `dry-run` mode too, because a policy the agent can rewrite protects nothing. `self_protection: false` in `config.yaml` turns it off. It catches mistakes and plain attempts, not an agent that works around it on purpose (an obfuscated command, a script written elsewhere and run).

## Every Claude Code tool call (hook)

`monitor install` routes MCP servers listed in config files. Claude Code also gets tools from claude.ai connectors, plugins and itself (Bash, Write, Edit, WebFetch…), which no config file lists. The hook covers all of them:

```sh
monitor hook install      # adds PreToolUse / PostToolUse / PostToolUseFailure to ~/.claude/settings.json
monitor hook uninstall
```

- Claude Code runs `monitor hook pre` before each tool call. A `deny` rule blocks it, and Claude sees the reason. An `ask` rule shows Claude Code's own confirmation prompt; with `hook: { ask: web }` in `config.yaml` it waits in the web UI instead.
- Built-in tools are on server `claude-code`, connectors on `claude_ai_<Name>`, plugin servers on `plugin_<plugin>_<server>`:

  ```yaml
    - name: no-force-push
      match: { server: claude-code, tool: Bash }
      when: { arg: command, contains: "push --force" }
      action: deny
    - name: confirm-mail
      match: { server: claude_ai_Gmail, tool: "send*" }
      action: ask
  ```
- An allowed call prints nothing, so Claude Code's own permission prompts still apply. The hook never says "allow".
- Each call is recorded, and with content capture its arguments and result too (redacted). When the LLM calls also go through `monitor serve`, each tool call joins the LLM call that asked for it exactly, by its `tool_use` id.
- No `monitor serve` is needed for deny rules.
- Limitations:
  - A hook that crashes lets the call through, because Claude Code treats hook errors as non-blocking. An invalid policy is still answered with an explicit deny.
  - In `claude -p`, an `ask` has nobody to answer, so Claude Code refuses the call.
  - A stdio MCP server that is also wrapped (`monitor install`) is recorded twice.

## MCP servers from config files (Claude Desktop, Cursor, Claude Code)

```sh
monitor install --dry-run   # show what would change
monitor install             # wrap every stdio MCP server
monitor uninstall           # put everything back
```

`install` finds the configs of Claude Desktop, Claude Code (user and per-project servers in `~/.claude.json`) and Cursor (`~/.cursor/mcp.json`). For any other `mcp.json`-style file, such as a project's `.mcp.json`, use `--file PATH`. Only the server entries change: other keys, their order and their values stay as they were. Before each write, the original file is copied to `~/.monitor/backups/`. Running `install` twice changes nothing the second time. Restart the client afterwards.

### Remote (HTTP) servers

```sh
monitor install --remote    # also route remote servers through the proxy
monitor serve               # must keep running: http://127.0.0.1:8787/mcp/<name>
```

With `--remote`, a remote entry's `url` is pointed at the local proxy, and the real URL goes into `~/.monitor/servers.yaml`. Headers such as `Authorization` stay in the client config, and the client keeps sending them; the proxy passes them through.

The proxy has these limits:
- **Loopback only.** It listens only on a loopback address. Requests whose `Host` or `Origin` is not local are rejected, which blocks DNS rebinding from web pages.
- **Streamable HTTP only.** It speaks the Streamable HTTP transport, with JSON and SSE responses. Legacy SSE servers are skipped.
- **No OAuth sign-in through the proxy yet.** Remote servers that need it may not work: the client's OAuth discovery would hit the proxy instead of the real server. That is why `--remote` is opt-in.

## Use with an MCP client by hand

Put `monitor wrap --` in front of the server's command. For example, in Claude Desktop's `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "/absolute/path/to/monitor",
      "args": ["wrap", "--name", "filesystem", "--",
               "npx", "-y", "@modelcontextprotocol/server-filesystem", "/Users/me/projects"]
    }
  }
}
```

`--name` is the server name that policy rules match on. Without it, the name is derived from the command (`server-filesystem` here).

## LLM calls and request paths

`monitor serve` is also a proxy for the Anthropic and OpenAI APIs. Point the agent at it:

```sh
eval "$(monitor env)"   # sets ANTHROPIC_BASE_URL and OPENAI_BASE_URL for this shell
claude                  # or any agent/SDK started from this shell
```

- Calls are forwarded unchanged (except for the prompt injection warning, see [Prompt injection](#prompt-injection)) and streamed chunk by chunk. API keys pass through and are never stored, only a short hash of the key.
- Each call is recorded with provider, model, token counts (input / cached / output), stop reason and the tool calls the model asked for. Prompts and responses are stored only with content capture on (see below).
- **Policy:** rules with `match: { provider: …, model: … }` block LLM calls. A blocked call gets HTTP 403 in the provider's own error format, so the SDK shows the message. `default:` applies to LLM calls too. Try a rule with `monitor policy test --provider anthropic --model claude-opus-4-1`.
- **Request paths:** a request that answers a model's tool calls (`tool_result`, `role: tool`, `function_call_output`, `previous_response_id`) continues the trace of the call that asked for them; a new prompt starts a new trace. MCP `tools/call` requests are attached to the LLM call that asked for them by tool name (also `mcp__<server>__<tool>`) and argument hash. An `X-Monitor-Trace` or W3C `traceparent` header (or `_meta.traceparent` in an MCP call) sets the trace explicitly.
- Other OpenAI-compatible APIs (Ollama, vLLM…): `monitor serve --openai-upstream http://localhost:11434`.
- Claude Desktop does not let you change its LLM endpoint, so only its MCP layer is visible: its sessions appear as MCP-only paths.

## Run in the background

```sh
monitor service install [-- serve flags]   # e.g. -- --retention 7d
monitor service status
monitor service restart                    # after updating or rebuilding the binary
monitor service uninstall
```

It runs `monitor serve` at login and restarts it if it stops: a launchd agent on macOS (`~/Library/LaunchAgents/io.github.andrej997.local-ai-monitor.plist`), a systemd user unit on Linux (`~/.config/systemd/user/local-ai-monitor.service`). The log is `~/.monitor/serve.log`. `--dry-run` shows the file and the commands without changing anything.

- Settings come from `~/.monitor/config.yaml`: a service does not see your shell's variables (except `MONITOR_HOME` and the other path variables, which are copied into the service).
- macOS does not let background services read the Desktop, Documents or Downloads folders: a binary there would start and hang. If `monitor` lives there (say, a clone on your Desktop), the service runs a copy in `~/.monitor/bin/`, and `monitor service restart` refreshes it.
- Linux: user services stop when you log out unless you run `loginctl enable-linger $USER`.
- `install` refuses to start while something else listens on the port, such as a `monitor serve` you started by hand.

## Web UI

```sh
monitor serve --open    # http://127.0.0.1:8787/
```

The UI is embedded in the binary. It has four views and a built-in **Guide** (what the tool is for, how to connect an agent, what each status means):
- **Live:** requests as they happen (MCP and LLM), streamed over SSE, with search and filters for layer, server and status. Click a row for details. Scrolled down, new rows wait behind a **Show new** button. In dry-run, a call an ask rule matched shows as **Would ask**. Tiles show the totals for the last 24 h. The **Destination IP** column shows where a call went (see below).
- **Request paths:** one agent task per entry, named after the folder Claude Code worked in when the hook reported it. A waterfall shows each LLM call, the MCP calls it led to (blocked ones marked), and tools the client ran itself, with timing and tokens. Below it, **Changes** shows what the task did to files: one diff per file, with every change linked to the call that made it. Changes that were blocked or never ran are shown greyed out, as what the agent tried to do.

In the details of a tool call, **Why this call** names the LLM call whose response asked for it (with what the model wrote, when prompts are stored, or the prompt it answered) and the tool results the model had just read. When the agent's LLM calls do not go through the monitor (a Claude Code session seen only through the hook), it lists the calls that finished just before in the same session instead. On top it flags a result that looked like a prompt injection (right before the call, or earlier in the session) and secrets read earlier. A file-editing call shows its own diff.

**Destination IP.** For an LLM call it is the address of the connection the proxy made to the provider (or of the HTTP proxy it went through, which the UI then says). A tool call that sends data out (`curl`, `WebFetch`, an MCP tool with a URL) runs in the agent, not in the monitor, so the monitor looks the host up itself, a moment after the call ran; behind a CDN the agent may have reached another address of the same host. Blocked calls, and calls that were refused or never reported a result, are never looked up: they did not reach their destination, and looking up the name could itself leak data, for example a secret written into a subdomain. Lookups run in `monitor serve`, for calls of the last 10 minutes; `resolve_dest_ip: false` in `config.yaml` turns them off. Rows already on screen update in place when a call completes or its address arrives. A destination the command does not show (`git push origin`, `curl $URL`) has no address.

Diffs need `capture.tools` (they are built from the stored, redacted arguments and results). Claude Code reports the exact hunks of an edit, with line numbers; for other tools the diff is rebuilt from the arguments, without line numbers. A value cut short at `capture.max_bytes` gives an incomplete diff, and the UI says so.
- **Tools:** every MCP server and its tools, with what the policy does to each one (allowed / depends on arguments / blocked and hidden / would block) and the rules involved. It also shows call, block and error counts.
- **Policy:** the active rules in order, with how many calls each one decided (blocked, asked, would ask, allowed), plus a warning when there is no policy file, the mode is dry-run or the file is invalid. The page only reads the policy; it refreshes as you edit the file. If an edit is invalid while `monitor serve` runs, the header shows **Policy error** and the previous rules stay in effect, except that calls through the Claude Code hook, which reads the file on every call, are blocked until it is fixed.

Calls waiting for approval appear above every view. Like the proxy, the API accepts only local requests. The UI is served with a strict Content-Security-Policy.

`GET /api/v1/spans/{id}/why` explains a tool call; `GET /api/v1/traces/{id}/changes` and `GET /api/v1/spans/{id}/changes` return the file changes (they read captured content, so they need the same permission as `/content`). `GET /api/v1/spans` takes `since` and `until` (Unix milliseconds or RFC 3339) and `before_id` for the next page back; `GET /api/v1/stats` with `since`/`until` adds the counts of that range. The API under `/api/v1/` is GET only, except the decision on a call that awaits approval (see *Ask before running*) and the policy simulation, a POST that carries a draft policy and changes nothing.

## Watch from the terminal

```sh
monitor tail -f            # live
monitor tail --blocked     # blocked and would-block only
monitor tail --json
```

## What is stored, and for how long

By default only metadata and a hash of the arguments are stored, in `~/.monitor/monitor.db` (SQLite). Prompts, tool arguments and results are not.

**Content capture** is opt-in, with two switches (flag > environment > `~/.monitor/config.yaml`):

| What | config.yaml | Flag / environment |
|---|---|---|
| Tool arguments and results, resource contents (MCP and Claude Code tools) | `capture: { tools: true }` | `--capture-tools`, `MONITOR_CAPTURE_TOOLS` |
| The new messages of each LLM call (not the whole resent history) and the model's output | `capture: { prompts: true }` | `--capture-prompts`, `MONITOR_CAPTURE_PROMPTS` |

Personal data is mostly in what people write to the model, so `prompts` is a separate switch: leave it off unless you need it, and that part needs no redaction at all. Captured content is shown in the request details in the UI.

- **Redaction is always on.** API keys and tokens (Anthropic, OpenAI, GitHub, AWS, Slack, Google, Stripe, JWT, Bearer), private keys, passwords in URLs, values under keys such as `password`, `api_key`, `token` or `authorization`, e-mail addresses, card numbers (in card groups such as `1234 5678 9012 3456` or next to a word like "card"/"kartica"; a bare run of digits must pass the Luhn check), IBANs (mod 97) and JMBGs (checksum) are replaced with `[REDACTED:kind]` before anything is written. Images and other base64 data are dropped.
- **Special categories of personal data** (GDPR art. 9) are redacted too: religion, health, ethnic origin, sexual orientation, political opinion (a vote, a party), trade-union membership, and values under keys such as `religion`, `diagnosis` or `nationality`. "I am Catholic" is stored as "I am [REDACTED:religion]", and "Ja sam katolik" as "Ja sam [REDACTED:religion]". They have no shape, so they are found by vocabulary, and the vocabulary is data, not code: **language packs**, one YAML file per language. English and Serbian (Latin and Cyrillic) are built in; add a language without touching code:

  ```sh
  monitor redact --show en > ~/.monitor/redact/de.yaml   # copy a built-in pack, translate the words
  monitor redact --list                                  # which packs are loaded
  monitor redact "Sie ist Jüdin und hat Diabetes"        # try it
  ```

  `capture.languages: [en, sr]` (or `MONITOR_REDACT_LANGUAGES=en,sr`) limits the packs in use; by default all are. The format is in [`internal/redact/lang/README.md`](internal/redact/lang/README.md). A word list misses paraphrase and now and then hides a neutral word ("bipolar transistor"). On by default; `capture: { sensitive_categories: false }` or `MONITOR_REDACT_CATEGORIES=false` turns it off. Names are not recognized.
- Each field is limited to 64 KB (`capture.max_bytes`).
- `monitor wrap` and the Claude Code hook run as separate processes, so set `capture.tools` in `config.yaml` (or the environment) for their content; flags on `serve` cover only the LLM proxy and remote MCP servers.
- The header of the UI says whether content is being stored.

**Retention:** requests older than 30 days are deleted (with their content), at startup of `monitor serve` and then every hour. Change it with `--retention 7d`, `MONITOR_RETENTION` or `retention:` in `config.yaml`; `off` keeps everything. `monitor prune [--older-than 7d]` deletes now.

## Export to OpenTelemetry

```sh
monitor serve --otlp-endpoint http://localhost:4318 [--otlp-header "x-api-key=…"]
```

Spans go to any OTLP/HTTP collector (Jaeger, Grafana Tempo, Honeycomb, Langfuse…) as one trace per agent task, with OpenTelemetry GenAI attributes (`gen_ai.request.model`, `gen_ai.usage.input_tokens`, `gen_ai.tool.name`, `gen_ai.tool.call.id`…) and `monitor.*` attributes for policy and approvals. Blocked calls have error status. Only spans recorded after the export is turned on are sent; a span waits about 5 s so it is linked to its trace first. **Captured content is never exported.**

## Settings file

`~/.monitor/config.yaml` (or `$MONITOR_CONFIG`), every key optional:

```yaml
capture:
  tools: false         # store tool arguments and results, redacted
  prompts: false       # store LLM prompts and model output, redacted
  max_bytes: 65536     # per field
  sensitive_categories: true  # also redact religion, health, ethnicity, ...
  languages: [en, sr]  # language packs for that (default: all)
retention: 30d         # or 12h, off
otlp:
  endpoint: http://localhost:4318
  headers: { x-api-key: "..." }
ask:
  timeout: 60s         # 5s to 10m
  notify: true         # desktop notification
hook:
  ask: claude          # or web: answer ask rules in the web UI instead of Claude Code's prompt
injection:
  scan: true           # look for prompt injection in tool results
  warn: true           # and warn the model next to the result
self_protection: true  # ask before an agent changes the monitor itself
resolve_dest_ip: true  # look up the IP addresses tool calls sent data to (after they ran)
llm_proxy:
  mask_secrets: false  # replace credentials in LLM requests before they are sent
```

## Environment

| Variable | Default |
|---|---|
| `MONITOR_HOME` | `~/.monitor` |
| `MONITOR_POLICY` | `$MONITOR_HOME/policy.yaml` |
| `MONITOR_DB` | `$MONITOR_HOME/monitor.db` |
| `MONITOR_SERVERS` | `$MONITOR_HOME/servers.yaml` |
| `MONITOR_ANTHROPIC_UPSTREAM` | `https://api.anthropic.com` |
| `MONITOR_OPENAI_UPSTREAM` | `https://api.openai.com` |
| `MONITOR_CONFIG` | `$MONITOR_HOME/config.yaml` |
| `MONITOR_CAPTURE_TOOLS` | `false` |
| `MONITOR_CAPTURE_PROMPTS` | `false` |
| `MONITOR_REDACT_CATEGORIES` | `true` |
| `MONITOR_REDACT_LANGUAGES` | all packs |
| `MONITOR_RETENTION` | `30d` |
| `MONITOR_OTLP_ENDPOINT` | (no export) |
| `MONITOR_ASK_TIMEOUT` | `60s` |
| `MONITOR_INJECTION_SCAN` / `MONITOR_INJECTION_WARN` | `true` |
| `MONITOR_SELF_PROTECTION` | `true` |
| `MONITOR_LLM_MASK_SECRETS` | `false` |
| `MONITOR_RESOLVE_DEST_IP` | `true` |

## How it works

### Shape

- **One binary, local first.** Everything is one Go binary with subcommands; it runs on the developer's machine, with no account and no login. The first user is a single developer with Claude Desktop, Claude Code or Cursor. Features such as authentication or shared state can be added through `pkg/ext` without changing this module.
- **MCP first.** Claude Desktop cannot point its LLM calls at another URL, but its MCP servers can be wrapped. So the MCP layer works on its own, for every client, and the LLM proxy adds the model side where the client allows it (Claude Code, SDKs, your own agents).
- **No daemon on the request path.** `monitor wrap` and the Claude Code hook load the policy and decide by themselves, and write spans straight to SQLite (WAL, busy timeout; many processes write at once). `monitor serve` is the UI, the HTTP proxies and background jobs (linking, retention, OTLP), and it reads the same database. Blocking never depends on the UI running.

```
 Agent / SDK ─HTTP──▶  LLM proxy (serve)      ──▶ Anthropic, OpenAI
 MCP client ──HTTP──▶  MCP HTTP proxy (serve) ──▶ remote MCP servers
 MCP client ──stdio─▶  monitor wrap           ──▶ local MCP servers
 Claude Code ──hook─▶  monitor hook pre|post     (every tool call)
                          │ policy in memory, decided inline
                          ▼ spans: async, bounded, never block a request
                       SQLite  ──▶  linker · retention · OTLP export
                          ▼
                       API + web UI on 127.0.0.1 (monitor serve)
```

### Policy and blocking

- Blocking happens where the call is about to run: an MCP `tools/call` gets a tool result with `isError: true` that names the rule (the model reads it and adapts instead of retrying), a `resources/read` gets a JSON-RPC error, an LLM request gets HTTP 403 in the provider's own error format, a Claude Code tool call gets a hook `deny`. A `tool_use` inside a streamed model response is not cut: that is fragile, and blocking where the tool runs has the same effect.
- Rules are plain YAML, first match wins; a richer language (Rego, CEL) is left to extensions. Evaluation is in memory with no I/O.
- **Fail closed.** A policy file that is invalid at start blocks every call with a message saying what is wrong; an invalid edit later keeps the previous rules. A policy extension that panics, times out (2 s) or returns an unknown action denies. Every block is recorded, even when ordinary spans are dropped under load.
- A tool is hidden from `tools/list` only if *every* call to it would be blocked, whatever the arguments. A JSON-RPC batch with one blocked call is refused whole.
- `path_under` cleans `..`, ignores case on macOS and Windows, and treats relative paths as suspicious (deny rules apply, allow rules do not). It does not resolve symlinks: only the server could.
- **`ask`** holds the call in the process that has it and records the request in the shared database; `serve` shows it and writes the decision. No answer in time, `serve` not running (heartbeat older than 10 s) or no database means **deny**. A remembered approval (table `grants`) is checked first, by the process that holds the call, so it needs no `serve`. Arguments shown for approval are redacted and deleted once decided. `ask` protects against an agent's mistakes, not against an agent that sets out to get around it: an agent with a shell runs as the same user.
- The Claude Code hook never answers `allow`, because that would skip Claude Code's own permission prompts; silence means the normal flow. A broken policy gets an explicit `deny`, since any other hook failure lets the call through.

### Recording

- **Metadata by default, content opt-in.** Without capture only metadata and a hash of the arguments are stored; the hash is enough for correlation. Content (tools and prompts are separate switches) is stored only after redaction, and never exported over OTLP or to audit sinks.
- **Correlation, most reliable first:** an explicit header (`traceparent`, `X-Monitor-Trace`); for LLM calls, a request that answers a `tool_use` continues the trace of the call that asked for it, and each new prompt starts a new trace (one trace = one agent task); MCP calls written by other processes are linked afterwards by the linker in `serve`, by exact `tool_use_id` when known (the hook), otherwise by the same argument hash and a compatible tool name. Explicit links are never changed.
- The LLM parser sees each streamed chunk before the client does, without delaying it, so tool ids are known before the agent can answer them. Cost in dollars is not computed (prices change; a wrong amount is worse than none); tokens are recorded.
- Telemetry goes through a bounded buffer: the request path adds well under a millisecond and never waits on the disk.

### Local API and UI

- The UI, API and HTTP proxies listen on loopback only, and refuse any request whose `Host` or `Origin` is not local (DNS rebinding).
- The API is read-only. It changes something in one place only: an approval decision, which needs the per-run token (only readable by the UI), a JSON body and a local `Origin`. That stops web pages, not local programs. Rules are edited in `policy.yaml`, not in the UI, until there is authentication.
- `monitor install` changes only the server entries of a client config and copies every other byte as it was (key order, large numbers), keeps a backup (mode 0600) and writes atomically. Uninstall needs no saved state: the original command is kept after `--`.

## Known limitations

- Remote MCP servers that use OAuth may not work through the proxy (the client's OAuth discovery would reach localhost), which is why `--remote` is opt-in. The legacy SSE transport is not supported, nor is Gemini.
- Subagents (Claude Code `Task`) start their own conversation, so they show up as separate request paths.
- A stdio server that is wrapped *and* seen by the hook is recorded twice. If the hook process crashes, the call goes through.
- Special categories are found by vocabulary: paraphrase is missed, names are not recognized. The same goes for prompt injection phrases.

## Extending

`pkg/ext` is the public extension API and `pkg/app` the entry point. Another Go module can build its own binary with extensions for authentication, authorization, a final policy decision, shared state, audit sinks and extra subcommands:

```go
func main() {
	os.Exit(app.Main(os.Args[1:], ext.Set{Name: "my-monitor", Audit: []ext.AuditSink{mySink}}))
}
```

Blocking stays in this module: a policy extension that panics or returns an unknown action denies the call, and a failing audit sink is logged without stopping requests. `ext.APIVersion` changes on any incompatible change; `pkg/ext/exttest` has conformance tests for implementations.

## Contributing

Issues and pull requests are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) first: pull requests need a signed [CLA](CLA.md). For UI work, `make dev` runs Vite with hot reload against a running `monitor serve`.

### Code layout

```
cmd/monitor/            single binary, subcommands
pkg/ext/                public extension API (interfaces and their defaults)
pkg/app/                public entry point: app.Main(args, ext.Set)
internal/bridge/        connects pkg/ext to the internals, contains extension failures
internal/cli/           wrap, serve, install, uninstall, tail, policy, prune
internal/api/           JSON API + SSE stream for the UI (GET only, plus approval decisions and the read-only simulation)
internal/web/           embedded UI build (dist/ is generated from web/)
web/                    UI source: Svelte 5 + Vite
internal/mcp/           Session (policy + recording), stdio proxy, HTTP proxy
internal/llm/           LLM proxy: Anthropic/OpenAI adapters, SSE tee, trace assignment
internal/correlate/     links MCP tool calls to the LLM call that asked for them
internal/clients/       finding and rewriting client configs, order-preserving JSON
internal/upstream/      servers.yaml: remote route name → real URL
internal/policy/        rules, conditions, hot reload, built-in self-protection
internal/simulate/      replays recorded calls through a policy or a new rule
internal/suggest/       learning mode: rules proposed from recorded calls
internal/telegram/      approvals answered from the phone through a Telegram bot
internal/inject/        prompt-injection signals in tool results
internal/hook/          Claude Code PreToolUse/PostToolUse hook
internal/approval/      action "ask": held calls, decisions, remembered approvals (grants), heartbeat, notifications
internal/content/       content capture (redaction + size limit), off by default
internal/redact/        secret and personal-data redaction (checksums, special categories)
internal/otlp/          OTLP/HTTP JSON exporter
internal/config/        paths and config.yaml settings
internal/pipeline/      async, non-blocking event writer
internal/store/sqlite/  span storage (pure Go, no cgo)
internal/event/         span model (OpenTelemetry GenAI–style fields)
```

## Security

Please do not open a public issue for a security problem. Report it privately through GitHub: **Security → Report a vulnerability** on this repository.

## License

Copyright (c) 2026 Andrej Kaločanj Mohači. Licensed under the [GNU Affero General Public License v3.0](LICENSE) (`AGPL-3.0-only`); see [NOTICE](NOTICE). Licenses of bundled dependencies: [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
