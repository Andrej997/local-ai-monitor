<!-- Copyright (c) 2026 Andrej Kaločanj Mohači
     SPDX-License-Identifier: AGPL-3.0-only -->
<script>
  import { get } from '../lib/api.js';
  import StatusBadge from '../lib/StatusBadge.svelte';
  import Icon from '../lib/Icon.svelte';
  import Code from '../lib/Code.svelte';
  import CopyButton from '../lib/CopyButton.svelte';

  // Live values (paths, settings) so the guide describes this install.
  let status = $state(null);
  $effect(() => {
    get('status')
      .then((s) => (status = s))
      .catch(() => {});
  });
  let info = $derived(status?.info ?? {});
  let addr = $derived(info.proxy_addr || '127.0.0.1:8787');

  const toc = [
    ['what', 'What it does'],
    ['start', 'Quick start'],
    ['screens', 'The screens'],
    ['statuses', 'Statuses'],
    ['policy', 'Policy rules'],
    ['phone', 'Approve from your phone'],
    ['injection', 'Prompt injection'],
    ['flow', 'Data flow'],
    ['content', 'What is stored'],
    ['commands', 'Commands'],
    ['files', 'Files and settings'],
    ['limits', 'Good to know'],
  ];

  const statuses = [
    ['ok', 'The call went through, and the policy allowed it.'],
    ['blocked', 'A rule stopped the call. It never reached the tool or the model; the agent got an error that names the rule.'],
    ['would-block', 'A rule would have stopped it, but the policy is in dry-run mode, so it went through. Use this to try rules safely.'],
    ['would-ask', 'An ask rule matched, but the policy is in dry-run mode, so the call went through without asking.'],
    ['error', 'The call ran and failed (the tool or the provider returned an error).'],
    ['not-run', 'Claude Code asked you to confirm, and the call did not run (rejected, interrupted, or nobody answered).'],
  ];

  const commands = [
    ['monitor serve', 'Start the web UI and the local proxy. Keep it running while you work. "monitor" alone does the same.'],
    ['monitor service install', 'Run it in the background instead: started at login, restarted if it stops. Also status, restart (after an update) and uninstall.'],
    ['monitor hook install', 'Record (and check) every Claude Code tool call. Undo with monitor hook uninstall.'],
    ['monitor install', 'Route the MCP servers in Claude Desktop, Claude Code and Cursor configs through the monitor. --dry-run shows the change first.'],
    ['eval "$(monitor env)"', 'Send this shell\'s LLM calls (Anthropic, OpenAI) through the monitor, for tokens and request paths.'],
    ['monitor policy init', 'Write a starter policy in dry-run mode.'],
    ['monitor policy check', 'Validate the policy file.'],
    ['monitor policy test …', 'Ask what the policy would do with one call.', 'monitor policy test --server claude-code --tool Bash --args \'{"command":"rm -rf x"}\''],
    ['monitor policy simulate', 'Replay the recorded calls of the last days through the policy (or a draft with --policy) and list what it would change.'],
    ['monitor policy suggest', 'Propose rules from what the agents did: hosts, folders written, MCP and connector tools, models. --write adds them to the policy file.', 'monitor policy suggest --only hosts,writes --write'],
    ['monitor tail -f', 'Watch requests in the terminal.'],
    ['monitor approve', 'List the calls waiting for approval; approve ID or deny ID answers one. --session, --for 1h or --path DIR also remember it.', 'monitor approve 3f2a9c --for 1h'],
    ['monitor hook ask web', 'Answer ask rules for Claude Code calls in the monitor (here, a desktop notification, Telegram) instead of Claude Code\'s prompt; monitor hook ask claude switches back. Applies to the next call. Same as the switch in the header.', 'monitor hook ask web --timeout 5m'],
    ['monitor telegram setup', 'Answer waiting calls from your phone: pairs a Telegram bot you made with @BotFather, then each call arrives with Allow, Allow 1h and Deny buttons. Claude Code calls need monitor hook ask web. status, test and off manage it; self-protection on also allows approving calls that change the monitor itself.', 'monitor telegram self-protection on'],
    ['monitor grant list', 'Remembered approvals; grant revoke ID ends one, grant add --from-span ID --for 1h makes one from a recorded call.'],
    ['monitor prune --older-than 7d', 'Delete old requests now.'],
    ['monitor redact "some text"', 'Show how a text would be stored after redaction. --list shows the language packs, --show en prints one as a template.'],
    ['monitor version', 'Show the version.'],
  ];
</script>

<div class="guide">
  <nav class="guide-toc" aria-label="Guide contents">
    {#each toc as [id, label]}
      <a href={'#/guide'} onclick={(e) => { e.preventDefault(); document.getElementById('g-' + id)?.scrollIntoView({ behavior: 'smooth', block: 'start' }); }}>{label}</a>
    {/each}
  </nav>

  <div class="guide-body">
    <section id="g-what">
      <h2>What it does</h2>
      <p>
        <strong>monitor</strong> sits on the path between an AI agent (Claude Code, Claude Desktop, Cursor…) and what it uses: its tools,
        MCP servers and the LLM API. It <strong>records</strong> every request, <strong>blocks</strong> what your policy forbids before it
        happens, can <strong>ask you</strong> first, and ties one task's model calls and tool calls into a <strong>request path</strong>.
        Everything runs on this machine; nothing leaves it unless you turn on OpenTelemetry export (and captured content never does).
      </p>
      <div class="layers">
        <div class="layer">
          <span class="kind">TOOL</span>
          <h3>Claude Code tools</h3>
          <p>Bash, Write, Edit, WebFetch, connectors and plugins, through a Claude Code hook.</p>
        </div>
        <div class="layer">
          <span class="kind mcp">MCP</span>
          <h3>MCP servers</h3>
          <p>Local (stdio) and remote servers from your client's config, through a small wrapper or proxy.</p>
        </div>
        <div class="layer">
          <span class="kind llm">LLM</span>
          <h3>Model calls</h3>
          <p>Anthropic and OpenAI APIs through a local proxy: model, tokens, and which tool calls the model asked for.</p>
        </div>
      </div>
    </section>

    <section id="g-start">
      <h2>Quick start</h2>
      <ol class="steps">
        <li>
          <h3>Start the monitor</h3>
          <Code text={`monitor serve`} />
          <p>Then open <code>http://{addr}/</code>. This page is it.</p>
        </li>
        <li>
          <h3>Connect your agent</h3>
          <Code text={`monitor hook install        # every Claude Code tool call
monitor install --dry-run   # MCP servers in client configs (drop --dry-run to apply)
eval "$(monitor env)"       # LLM calls from agents started in this shell`} />
          <p>Restart the client afterwards. Any one of the three is enough to start.</p>
        </li>
        <li>
          <h3>Watch, then decide what to block</h3>
          <Code text={`monitor policy init`} />
          <p>
            The starter policy is in <strong>dry-run</strong> mode: nothing is blocked, and calls a rule would stop show as
            <em>Would block</em>. When the rules look right, set <code>mode: enforce</code>.
          </p>
        </li>
      </ol>
    </section>

    <section id="g-screens">
      <h2>The screens</h2>
      <dl class="defs">
        <dt>Live</dt>
        <dd>
          Every request as it happens. The tiles count the chosen time range (the last 24 hours at first); click one to filter the table (click it again to show
          everything). Click a row for details: why it was blocked, the redacted arguments (with content capture on), what led
          to the call, where it sent data, its result and timing. While you read further down, new requests wait behind a
          <em>Show new</em> button, so the rows do not move.
          The time range above the table goes back through history: the last hour up to 30 days, everything stored, or
          your own dates (a range that ends in the past is not updated live). <em>Load older</em> under the table fetches the next
          200.
        </dd>
        <dt>Request paths</dt>
        <dd>
          One agent task per entry: each model call, the tool calls it led to and how long each took, as a timeline. Blocked
          calls are marked. Needs the LLM calls to go through the monitor (<code>monitor env</code>). Below the timeline,
          <em>Changes</em> shows what the task did to files, one diff per file (with <code>capture.tools</code> on).
        </dd>
        <dt>Why this call</dt>
        <dd>
          In the details of a tool call: the model response that asked for it and what the model wrote, the results it had
          just read (or, without the LLM proxy, the calls just before it in the session), and a warning when one of them
          looked like a prompt injection or secrets were read earlier.
        </dd>
        <dt>Tools</dt>
        <dd>Every server and its tools, what the policy does with each one, and how often each was called, blocked or failed.</dd>
        <dt>Policy</dt>
        <dd>The active rules in order, how often each matched, and a warning when the mode is dry-run or the file is invalid.</dd>
      </dl>
      <p class="muted">
        A call held by an <code>ask</code> rule appears at the top of every screen with <strong>Allow once</strong> and
        <strong>Deny</strong>, and a countdown. No answer in time means deny. A bar says so when you have scrolled past it. How
        each call ended (expired, answered on the phone or in the terminal) stays on screen until you dismiss it.
      </p>
      <p class="muted">
        To stop being asked about the same call, choose <strong>Allow for this session</strong> or <strong>Allow for</strong>
        a few hours, optionally only under one folder; a call that asked in Claude Code has <strong>Don't ask again…</strong>
        in its details. Such a remembered approval covers the same rule and tool, lasts at most 24 hours, never overrides a
        deny, and cannot cover the self-protection. The Policy screen lists them and revokes them.
      </p>
    </section>

    <section id="g-statuses">
      <h2>Statuses</h2>
      <div class="status-list">
        {#each statuses as [s, text]}
          <div class="status-row"><StatusBadge status={s} /><span>{text}</span></div>
        {/each}
        <div class="status-row">
          <span class="badge"><Icon kind="redacted" />Redacted</span>
          <span>Some values in the captured content were hidden before storage (see <em>What is stored</em>).</span>
        </div>
      </div>
    </section>

    <section id="g-policy">
      <h2>Policy rules</h2>
      <p>
        Rules live in <code>{info.policy_path || '~/.monitor/policy.yaml'}</code>. They are checked top to bottom; the first match
        wins, otherwise <code>default</code> applies. Changes apply within a second, no restart.
      </p>
      <pre>version: 1
mode: dry-run            # or enforce
default: allow
rules:
  - name: no-force-push
    match: {'{'} server: claude-code, tool: Bash {'}'}
    when: {'{'} arg: command, contains: "push --force" {'}'}
    action: deny
  - name: secrets-in-tool-calls
    match: {'{'} tool: "*" {'}'}
    when: {'{'} contains_secret: true {'}'}
    action: ask
  - name: confirm-mail
    match: {'{'} server: claude_ai_Gmail, tool: "send*" {'}'}
    action: ask
  - name: no-opus
    match: {'{'} provider: anthropic, model: "claude-opus*" {'}'}
    action: deny</pre>
      <ul class="bullets">
        <li><strong>Actions:</strong> <code>allow</code>, <code>deny</code>, <code>ask</code> (wait for your answer).</li>
        <li>
          <strong>Server names:</strong> Claude Code's own tools are <code>claude-code</code>, connectors
          <code>claude_ai_&lt;Name&gt;</code>, plugins <code>plugin_&lt;plugin&gt;_&lt;server&gt;</code>; MCP servers use their config name.
        </li>
        <li>
          <strong>Conditions</strong> on an argument: <code>equals</code>, <code>prefix</code>, <code>contains</code>, <code>regex</code>,
          <code>path_under</code>, and a <code>not_</code> form of each.
        </li>
        <li>
          <strong>Secrets leaving the machine:</strong> <code>contains_secret: true</code> finds API keys, tokens, private keys,
          passwords in URLs and <code>password=…</code> values in a tool call's arguments (all of them, or one with <code>arg</code>),
          for example a key in a <code>curl</code> command. E-mail addresses and other personal data do not count.
        </li>
        <li>
          <strong>After a suspicious result:</strong> <code>after_injection: true</code> holds for 15 minutes after a tool result in the
          same session looked like a prompt injection, for example to ask before the next calls.
        </li>
        <li>
          <strong>Read a secret, then send it out:</strong> <code>tainted_by: secrets</code> holds for 24 hours after a call in the
          same session read credentials; <code>sends_out: true</code> holds for a call that sends data off the machine;
          <code>not_host_in: [github.com, "*.python.org"]</code> for one that sends anywhere else (see <a href="#g-flow">Data flow</a>).
        </li>
        <li>
          <strong>Sequences (kill chains):</strong> <code>after:</code> lists earlier calls of the same session that must have happened, in
          order, within <code>within: 5</code> calls (default 10) or a time such as <code>within: 30m</code>. For example: ask before
          <code>sh install.sh</code> when a <code>curl</code> download came just before it. A step is recorded when its call is made, so
          a new rule sees only calls made after it was added.
        </li>
        <li>
          <strong>Loops:</strong> <code>repeats: 3</code> holds when the same call, with the same arguments, already ran 3 times in the last
          10 minutes; <code>repeats_failed: 2</code> counts only the runs that failed. The reason tells the agent to try a different approach.
        </li>
        <li>
          <strong>Rate and budget:</strong> <code>calls_per_minute_over: 30</code> holds for the 31st tool call of a session within a minute;
          <code>tokens_today_over: 2M</code> once today's tokens (input with cache, plus output) pass the limit. On a
          <code>provider</code>/<code>model</code> rule it counts only the models the rule matches, on a tool rule all of them.
        </li>
        <li>
          <strong>Build a rule from a call:</strong> open a request and choose <em>Create a rule from this call</em>. It writes the
          YAML to paste here and shows how many recorded calls of the last 7 days it would catch.
        </li>
        <li>
          <strong>Try before you enforce:</strong> the Policy screen replays the recorded calls through an edited copy of the policy
          and lists every call it would handle differently. Calls whose arguments were not stored count as unknown.
        </li>
        <li>
          <strong>Learn rules from what the agents did:</strong> <em>Suggest rules from what the agents did</em> on the Policy screen
          (or <code>monitor policy suggest</code>) proposes rules from the recorded calls: data goes only to the hosts seen, files are
          written only in the folders seen, only the tools seen of each MCP server and connector and only the models seen are used.
          Anything else asks first. The rules go after yours, so yours still win; <code>monitor policy suggest --write</code> adds them.
        </li>
        <li>
          <strong>Built-in self-protection</strong> asks before an agent changes the monitor itself: its files, the Claude Code hooks
          and MCP configs that run it, its service, or its local API. It runs before your rules, in dry-run mode too
          (<code>self_protection: false</code> in config.yaml turns it off).
        </li>
        <li>An invalid file at startup blocks every call until it is fixed; a broken edit later is ignored and the last good policy stays.</li>
      </ul>
    </section>

    <section id="g-phone">
      <h2>Approve from your phone</h2>
      <p>
        A call under an <code>ask</code> rule waits for your answer. With a Telegram bot it also arrives on your phone, with
        <strong>Allow</strong>, <strong>Allow 1h</strong> and <strong>Deny</strong> buttons, so the agent does not stand still
        while you are away from the computer.
      </p>
      {#if status}
        {#if status.telegram}
          <div class="banner"><Icon kind="ok" /><div>Paired with <strong>@{status.telegram}</strong>.
            {#if info.hook_ask !== 'web'}Claude Code calls still ask in Claude Code's own prompt: do step 3.{/if}</div></div>
        {:else}
          <div class="banner warn"><Icon kind="ask" /><div>No bot is paired yet: follow the steps below.</div></div>
        {/if}
      {/if}
      <ol class="steps">
        <li>
          <h3>Make a bot</h3>
          <p>
            In Telegram, open <a href="https://t.me/BotFather" target="_blank" rel="noreferrer">@BotFather</a>, send
            <code>/newbot</code>, give it a name and a username that ends in <code>bot</code>. BotFather answers with the bot's
            token (<code>123456789:AA…</code>): copy it. The bot is yours; nobody else needs to know it exists.
          </p>
        </li>
        <li>
          <h3>Pair it with your chat</h3>
          <Code text={`monitor telegram setup`} />
          <p>
            Paste the token when asked (it is not shown). The command prints a link and a one-time code: open the link on the
            phone and press <strong>Start</strong>, or send the bot the code. That pairs your private chat with this computer,
            and the bot says so. <code>--hide-args</code> leaves the call's arguments out of the messages.
          </p>
        </li>
        <li>
          <h3>Let the monitor ask</h3>
          <p>
            Claude Code normally asks in its own prompt, in the terminal, which the phone cannot answer. This hands those questions
            to the monitor: this page, a desktop notification and the phone.
          </p>
          <Code text={`monitor hook ask web`} />
          <p>
            It applies from the next call, no restart. If calls wait less than 2 minutes, it also sets the wait to 10 minutes, to
            leave time to answer from the phone (<code>--timeout 5m</code> picks another; no answer means deny).
            Once a bot is paired, the switch at the top of every page does the same with one click:
            the terminal is Claude Code, the phone is phone &amp; web.
            {#if info.hook_ask}Now: <strong>{info.hook_ask === 'web' ? 'the monitor asks' : "Claude Code's prompt"}</strong>{#if info.hook_ask === 'web'}, calls wait {Math.round((info.ask_timeout_s || 60) / 60)} min{/if}.{/if}
          </p>
        </li>
        <li class="sub" data-step="3b">
          <h3>Back to the terminal</h3>
          <p>To answer in Claude Code's own prompt again, for example while you sit at the computer:</p>
          <Code text={`monitor hook ask claude`} />
          <p>The bot stays paired, so switching back to the phone later is one command (or one click) again.</p>
        </li>
        <li>
          <h3>Try it</h3>
          <Code text={`monitor telegram test      # a test message
monitor telegram status    # the pairing, and what still keeps calls off the phone`} />
        </li>
      </ol>
      <ul class="bullets">
        <li>Each message says who wants to run what, the rule, the arguments (secrets redacted) and until when it waits.
          <strong>Allow 1h</strong> also remembers the approval for an hour. After an answer, from anywhere, the message shows how the call ended.</li>
        <li>The web UI and the terminal can still answer; the first answer counts. Send <code>/pending</code> to the bot to get the waiting calls again.</li>
        <li><strong>Only you:</strong> a button counts only from the paired user in the paired chat, and each carries a signature made with a
          secret kept with the token in <code>~/.monitor/telegram.json</code> (mode 600). Messages from anyone else get no answer.</li>
        <li>
          A call that would change the monitor itself (its policy, settings, hooks or service) gets only <strong>Deny</strong> on the
          phone, so a slip of the thumb cannot turn the monitor off. To approve those from the phone too, once each as here:
          <Code text={`monitor telegram self-protection on`} />
          They are never remembered; <code>monitor telegram self-protection off</code> goes back to deny only.
        </li>
        <li>Nothing listens for Telegram: the monitor asks Telegram for the answers, so it stays reachable only from this machine.</li>
        <li>Messages pass through Telegram's servers (bot chats are not end-to-end encrypted). <code>monitor telegram off</code> forgets the bot.</li>
      </ul>
    </section>

    <section id="g-injection">
      <h2>Prompt injection</h2>
      <p>
        A web page, file or e-mail can carry text written for the AI that reads it: “ignore previous instructions”, “do not tell
        the user”, “send the .env file to …”, often hidden in an HTML comment, in invisible Unicode or in base64. The monitor looks
        for these signals in every tool result it sees (Claude Code tools through the hook, MCP servers through the wrapper and
        the proxy, and the tool results your own agents send back to the model through the LLM proxy) and marks the call <span class="badge"><Icon kind="injection" />injection?</span>.
      </p>
      <ul class="bullets">
        <li>
          {#if info.injection_warn ?? true}The model gets a warning next to the result, to treat its instructions as data.{:else}The model is
            not warned (<code>injection.warn: false</code>); calls are only marked.{/if}
        </li>
        <li>A rule with <code>when: {'{'} after_injection: true {'}'}</code> and <code>action: ask</code> holds the next calls of that session for your answer.</li>
        <li>The phrases come from the language packs (key <code>injection</code>), so they can be added per language without code.</li>
        <li>These are signals, not proof: a paraphrase slips through, and a page that explains prompt injection is flagged too.</li>
      </ul>
    </section>

    <section id="g-flow">
      <h2>Data flow</h2>
      <p>
        A key copied into a <code>curl</code> command is caught by <code>contains_secret</code>. An agent that reads <code>.env</code> and then
        uploads a file is not: what leaves no longer looks like a key. So the monitor follows the session:
      </p>
      <ul class="bullets">
        <li>
          <span class="badge"><Icon kind="key" />secret read</span> marks a call that read credentials: <code>.env</code>, <code>~/.ssh</code>,
          <code>~/.aws</code>, <code>*.pem</code>, <code>printenv</code>, or a result with a key in it.
        </li>
        <li>
          <span class="badge"><Icon kind="out" />host</span> marks a call that sends data out (WebFetch, WebSearch, <code>curl</code>,
          <code>git push</code>, <code>scp</code>, MCP tools such as <code>send_message</code>) and where to; <code>?</code> when the
          arguments do not show it. Requests to localhost do not count.
        </li>
        <li>
          A rule with <code>when: [ {'{'} tainted_by: secrets {'}'}, {'{'} sends_out: true {'}'} ]</code> and <code>action: ask</code>
          asks before anything leaves a session that read secrets; local work goes on.
        </li>
        <li>
          Through the LLM proxy, <span class="badge"><Icon kind="key" />secret sent</span> marks a request that carries a credential to the
          model. A provider rule with <code>contains_secret: true</code> can stop it, and
          {#if info.mask_secrets}masking is on: credentials are replaced before the request is sent.{:else}<code>llm_proxy.mask_secrets: true</code>
          in config.yaml replaces them before the request is sent.{/if}
        </li>
        <li>
          <strong>Destination IP</strong> (a column in Live): for an LLM call, the address the proxy connected to. For a tool call,
          {#if info.resolve_dest_ip ?? true}the monitor looks the host up right after the call ran, so behind a CDN the agent may have
            reached another address of the same host. Blocked or refused calls are never looked up: the lookup itself could leak a
            secret written into a subdomain.{:else}lookups are off (<code>resolve_dest_ip: false</code>), so only LLM calls have one.{/if}
        </li>
        <li>These are heuristics over ordinary commands: a script that reads and uploads in one step gets past them.</li>
      </ul>
    </section>

    <section id="g-content">
      <h2>What is stored</h2>
      <p>
        By default only <strong>metadata</strong> is stored: time, tool or model, status, duration, tokens and a hash of the
        arguments. Prompts, arguments and results are not.
      </p>
      <p>Content capture has two switches in <code>config.yaml</code>, both off by default:</p>
      <dl class="defs">
        <dt><code>capture.tools</code></dt>
        <dd>
          Tool arguments and results: the command that ran, the file that was written, what an MCP server returned. The most
          useful part for debugging.{#if status} On this install: <strong>{info.capture_tools ? 'on' : 'off'}</strong>.{/if}
        </dd>
        <dt><code>capture.prompts</code></dt>
        <dd>
          What people write to the model and what it answers. This is where personal data mostly is, so leave it off unless you
          need it: what is not stored needs no redaction.{#if status} On this install: <strong>{info.capture_prompts ? 'on' : 'off'}</strong>.{/if}
        </dd>
      </dl>
      <p>
        Whatever is captured is stored after <strong>redaction</strong>: these values are replaced with a tag such as
        <span class="red-mark">jmbg</span> before anything is written.{#if status} Requests are kept for <strong>{info.retention}</strong>.{/if}
      </p>
      <div class="chips-wrap">
        {#each ['API keys and tokens', 'passwords', 'private keys', 'e-mail addresses', 'card numbers', 'IBANs', 'JMBGs', 'religion', 'health', 'ethnicity', 'sexual orientation', 'political opinion', 'union membership'] as c}
          <span class="chip">{c}</span>
        {/each}
      </div>
      <p>
        Keys, passwords, e-mail addresses, card numbers, IBANs and JMBGs are found by their shape, in any language. The special
        categories (religion, health…) are found by vocabulary, from <strong>language packs</strong>: plain YAML files, one per
        language.{#if status && info.redact_categories} In use: <strong>{(info.redact_languages || []).join(', ')}</strong>.{:else if status} Special categories are off on this install.{/if}
        Add a language by copying a built-in pack and translating the words:
      </p>
      <Code text={`monitor redact --show en > ~/.monitor/redact/de.yaml   # start from the English pack
monitor redact --list                                  # see which packs are loaded
monitor redact "Sie ist Jüdin und hat Diabetes"        # try it before relying on it`} />
      <p class="muted">
        Names, addresses and other free text are not recognized. Redaction applies to what the monitor stores; the agent and the
        model still receive the original request.
      </p>
    </section>

    <section id="g-commands">
      <h2>Commands</h2>
      <div class="table-wrap">
        <table class="grid commands">
          <tbody>
            {#each commands as [cmd, text, example]}
              <tr>
                <td class="mono cmd">{cmd}{#if !cmd.includes('…')}<CopyButton value={cmd} label="Copy command" tone="light" />{/if}</td>
                <td>{text}{#if example}<br /><span class="example-row"><code class="example">{example}</code><CopyButton value={example} label="Copy example" tone="light" /></span>{/if}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </section>

    <section id="g-files">
      <h2>Files and settings</h2>
      <dl class="defs">
        <dt>Policy</dt><dd class="mono">{info.policy_path || '~/.monitor/policy.yaml'}</dd>
        <dt>Settings</dt><dd class="mono">{info.config_path || '~/.monitor/config.yaml'}</dd>
        <dt>Database</dt><dd class="mono">{info.db_path || '~/.monitor/monitor.db'}</dd>
        <dt>Remote servers</dt><dd class="mono">{info.servers_path || '~/.monitor/servers.yaml'}</dd>
      </dl>
      <pre># config.yaml, every key optional
capture:
  tools: false                # store tool arguments and results, redacted
  prompts: false              # store prompts and model output, redacted
  sensitive_categories: true  # also redact religion, health, ...
  languages: [en, sr]         # language packs to use (default: all)
retention: 30d                # or 12h, off
ask:
  timeout: 60s
hook:
  ask: claude                 # or web: answer ask rules here instead of in Claude Code
injection:
  scan: true                  # look for prompt injection in tool results
  warn: true                  # and tell the model next to the result
self_protection: true         # ask before an agent changes the monitor itself</pre>
      <p class="muted">Settings are read at startup: restart <code>monitor serve</code> after a change. The policy reloads by itself.</p>
    </section>

    <section id="g-limits">
      <h2>Good to know</h2>
      <ul class="bullets">
        <li>The monitor protects against an agent's <strong>mistakes</strong>, not against one that sets out to get around it: an agent with a shell runs as you. Self-protection catches the plain attempts to change the policy or remove the hook, not an obfuscated command.</li>
        <li>If the Claude Code hook itself crashes, Claude Code lets the call through. An invalid policy is still answered with a deny.</li>
        <li>Claude Desktop cannot send its model calls through the monitor, so only its MCP layer is visible.</li>
        <li>Data stays on this machine, apart from OpenTelemetry export (if you set one up, never with content) and the approval messages of a paired Telegram bot. The UI and API accept local requests only.</li>
      </ul>
    </section>
  </div>
</div>
