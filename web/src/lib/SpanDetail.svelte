<!-- Copyright (c) 2026 Andrej Kaločanj Mohači
     SPDX-License-Identifier: AGPL-3.0-only -->
<script>
  import { tick } from 'svelte';
  import StatusBadge from './StatusBadge.svelte';
  import Redacted from './Redacted.svelte';
  import Icon from './Icon.svelte';
  import RuleBuilder from './RuleBuilder.svelte';
  import Why from './Why.svelte';
  import Diff from './Diff.svelte';
  import Remember from './Remember.svelte';
  import { fmtMs, fmtTokens, get, post, PROTECT_RULE, isLLM, pretty, toolCallsOf, shownStatus, redactionsOf, infoOf, editsFiles, destIPOf } from './api.js';

  // inPath: the drawer is opened from the request path view, so no link back to it.
  // onselect(span): open another call in this drawer (from "Why this call").
  let { span, onclose, inPath = false, onselect = null } = $props();

  // The same call is a new object when its row is updated; the id is not.
  let spanId = $derived(span.span_id);

  // What a file-editing call changed (GET /spans/{id}/changes).
  let diff = $state(null);
  $effect(() => {
    diff = null;
    if (!editsFiles(span) || !span.has_content) return;
    const id = span.span_id;
    get(`spans/${encodeURIComponent(id)}/changes`)
      .then((d) => id === span.span_id && (diff = d))
      .catch(() => {});
  });
  // Special categories are redacted too (capture.sensitive_categories).
  const categories = infoOf().redact_categories ?? true;

  // The drawer takes the keyboard focus, keeps it while open, and gives it
  // back to the row it was opened from.
  let drawer = $state(null);
  let heading = $state(null);
  const opener = document.activeElement;
  $effect(() => () => opener?.isConnected && opener.focus({ preventScroll: true }));
  $effect(() => {
    void spanId; // another call opened in the drawer starts at its top
    heading?.focus({ preventScroll: true });
    drawer?.scrollTo(0, 0);
  });
  // The button that opens a form goes away: its heading takes the focus.
  async function focusOn(id) {
    await tick();
    document.getElementById(id)?.focus();
  }
  function onKey(e) {
    if (e.key === 'Escape') return onclose();
    if (e.key !== 'Tab' || !drawer) return;
    // The bar about waiting approvals stays reachable.
    const all = [...drawer.querySelectorAll('a[href], button, input, select, textarea, summary, [tabindex="0"]'), ...document.querySelectorAll('.wait-bar button')]
      .filter((el) => !el.disabled && el.getClientRects().length);
    const i = all.indexOf(document.activeElement);
    const to = e.shiftKey ? (i <= 0 ? all.length - 1 : i - 1) : i === all.length - 1 ? 0 : i < 0 ? 0 : i + 1;
    // A group of radio buttons is one stop: let the browser move inside the drawer.
    if (i > 0 && i < all.length - 1 && drawer.contains(all[to])) return;
    e.preventDefault();
    all[to]?.focus();
  }

  // Attributes shown in their own form, or not useful to read raw.
  const special = new Set(['tool_calls', 'tool_results', 'stop_reason', 'user_agent', 'approval', 'approval_wait_ms', 'source', 'injection', 'injection_match', 'injection_warned', 'taint', 'taint_source', 'dest', 'secrets', 'secrets_masked', 'ran', 'steps', 'dest_ip', 'dest_ip_via', 'dest_ip_dns', 'grant']);

  // Data flow (internal/policy/flow.go): secrets read or sent, and where a call sends data.
  let dests = $derived((span.attrs?.dest ?? '').split(',').filter(Boolean));
  const destName = (d) => d === '?' ? 'a destination the arguments do not show' : d === 'web-search' ? 'a web search' : d.startsWith('mcp:') ? `the ${d.slice(4)} service (MCP)` : d;
  let dip = $derived(destIPOf(span));
  let flow = $derived(!!(span.attrs?.taint || span.attrs?.secrets_masked || dests.length));

  // A result that looked like a prompt injection (internal/inject).
  const injectionText = {
    override: 'tells the model to drop its instructions or take new ones',
    'addressed-to-ai': 'speaks to an AI model reading it',
    secrecy: 'asks to keep something from the user',
    exfiltration: 'asks to send data somewhere',
    'hidden-unicode': 'has invisible characters that can carry text a person does not see',
    'hidden-html': 'hides an instruction in an HTML comment',
    'role-tag': 'contains chat-format markers that fake a system or user turn',
    encoded: 'hides an instruction in a base64 block',
  };
  let injection = $derived((span.attrs?.injection ?? '').split(',').filter(Boolean));
  const warnsModel = infoOf().injection_warn ?? true;
  // An LLM request carries the tool results the agent sends back to the model.
  let llmCall = $derived(span.kind?.startsWith('llm.'));
  let warned = $derived(llmCall ? span.attrs?.injection_warned === 'true' : warnsModel);

  // "Create a rule from this call"; the captured arguments let it test one.
  let building = $state(false);
  let ruleArgs = $derived.by(() => {
    if (!content?.input || isLLM(span) || span.resource) return null;
    try {
      const v = JSON.parse(content.input);
      return v && typeof v === 'object' && !Array.isArray(v) ? v : null;
    } catch {
      return null;
    }
  });
  const canBuild = (s) => !!(s.tool || s.resource || s.model) && s.kind !== 'mcp.list';

  // Captured content (only with capture.tools / capture.prompts).
  let content = $state(null);
  let contentError = $state('');
  let contentOf = '';
  $effect(() => {
    // An update of the same call (its result arrived) keeps what is shown
    // until the new copy is here.
    if (contentOf !== span.span_id) content = null;
    contentOf = span.span_id;
    contentError = '';
    if (!span.has_content) return;
    const id = span.span_id;
    get(`spans/${encodeURIComponent(id)}/content`)
      .then((c) => id === span.span_id && (content = c))
      .catch((e) => (contentError = e.message));
  });
  // Model output is {text, tool_calls}; show the text as text.
  let llmOut = $derived.by(() => {
    if (!llm || !content?.output) return null;
    try {
      const o = JSON.parse(content.output);
      return typeof o === 'object' && o ? o : null;
    } catch {
      return null;
    }
  });

  // Redacted values in the captured content, by kind.
  let redactions = $derived(content ? Object.entries(redactionsOf(content.input, content.output)).sort((a, b) => b[1] - a[1]) : []);
  let redactedTotal = $derived(redactions.reduce((n, [, c]) => n + c, 0));

  let approval = $derived(span.attrs?.approval);

  // "Don't ask again": remember the approval of a call under an ask rule.
  let canRemember = $derived(span.policy_action === 'ask' && !!span.policy_rule && span.policy_rule !== PROTECT_RULE && approval !== 'granted');
  let remembering = $state(false);
  let rememberBusy = $state(false);
  let remembered = $state(null); // the grant made here
  let rememberError = $state('');
  $effect(() => {
    void spanId;
    building = false;
    remembering = false;
    remembered = null;
    rememberError = '';
  });
  async function remember(scope) {
    rememberBusy = true;
    rememberError = '';
    try {
      remembered = await post('grants', { span_id: span.span_id, ...scope });
    } catch (e) {
      rememberError = e.message;
    } finally {
      rememberBusy = false;
    }
  }
  let waited = $derived(fmtMs(Number(span.attrs?.approval_wait_ms ?? 0)));

  let llm = $derived(isLLM(span));
  let rule = $derived(span.policy_rule || 'the default action');
  // What the rule's conditions found, from the reason the agent got:
  // denied by rule "x" (it follows Bash in this session, within 5 calls).
  let blockedWhy = $derived(span.error?.match(/^denied by rule "[^"]*" \((.+)\)$/s)?.[1] ?? '');
  let calls = $derived(toolCallsOf(span));
  let u = $derived(span.usage);
  let linkLabel = $derived(
    {
      explicit: 'explicit (trace header)',
      heuristic: llm ? 'continues earlier tool calls' : 'matched to the LLM call that asked for it',
      tool_use: 'exact: Claude Code reported the tool_use id',
      session: span.attrs?.source === 'hook' ? 'Claude Code session only' : 'MCP session only',
    }[span.link_kind] ?? '',
  );
  let fields = $derived(
    [
      ['Time', new Date(span.time).toLocaleString()],
      ['Provider', span.provider],
      ['Model', span.model],
      ['Server', span.server],
      ['Method', span.method],
      ['Tool', span.tool],
      ['Resource', span.resource],
      ['Duration', span.status === 'blocked' ? '' : fmtMs(span.duration_ms)],
      ['Tokens', u ? `${fmtTokens(u.input)} in · ${fmtTokens(u.cache_read)} cached · ${fmtTokens(u.cache_write)} cache write · ${fmtTokens(u.output)} out` : ''],
      ['Stop reason', span.attrs?.stop_reason],
      ['Destination IP', dip?.kind === 'connection' ? dip.title : ''],
      ['Sequence steps', (span.attrs?.steps ?? '').split(',').filter(Boolean).map((m) => m.replace(/#(\d+)$/, (_, i) => ` (step ${Number(i) + 1})`)).join(', ')],
      ['Client', span.client],
      ['User agent', span.attrs?.user_agent],
      [llm ? '' : 'Session', llm ? '' : span.session],
      ['Linked', linkLabel],
      ['Policy', span.policy_action ? `${span.policy_action}${span.policy_rule ? ` (${span.policy_rule})` : ' (default)'}` : ''],
      ['Error', span.status === 'blocked' ? '' : span.error],
      ['Arguments hash', span.args_hash],
      ...Object.entries(span.attrs ?? {})
        .filter(([k]) => !special.has(k))
        .map(([k, v]) => [k.replaceAll('_', ' '), v]),
    ].filter(([k, v]) => k && v),
  );
  const mono = new Set(['Session', 'Arguments hash', 'Tool', 'Resource', 'Method', 'Model', 'tool use id', 'request id', 'response id', 'api key']);
</script>

<svelte:window onkeydown={onKey} onclosedetails={onclose} />
<!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
<div class="scrim" onclick={onclose}></div>
<div class="drawer" role="dialog" aria-modal="true" aria-labelledby="drawer-title" bind:this={drawer}>
  <header>
    <h2 id="drawer-title" tabindex="-1" bind:this={heading}>{span.tool || span.resource || span.model || span.method}</h2>
    <button onclick={onclose} aria-label="Close">Close</button>
  </header>
  <StatusBadge status={shownStatus(span)} />

  {#if approval === 'asked_in_claude'}
    <p class="explain asked">
      <strong>{rule}</strong> asked for confirmation in Claude Code's own prompt. No result was reported, so the call
      was not run: it was rejected there, interrupted, or nobody could answer (non-interactive mode).
    </p>
  {:else if approval === 'approved' && span.attrs?.source === 'hook' && !span.attrs?.approval_wait_ms}
    <p class="explain asked">
      <strong>{rule}</strong> asked for confirmation in Claude Code, and it was allowed there.
    </p>
  {:else if approval === 'approved'}
    <p class="explain asked">
      <strong>{rule}</strong> asked for approval; you allowed it after {waited}.
    </p>
  {:else if approval === 'granted'}
    <p class="explain asked">
      <strong>{rule}</strong> asks for approval, but you had already allowed calls like this one
      (a remembered approval{#if span.attrs?.grant}, <span class="mono">{span.attrs.grant}</span>{/if}), so it went through
      without asking. The Policy screen lists remembered approvals and can revoke them.
    </p>
  {:else if approval}
    <p class="explain blocked">
      <strong>{rule}</strong> asked for approval:
      {#if approval === 'denied'}you denied it after {waited}.
      {:else if approval === 'expired'}nobody answered within the time limit, so it was denied.
      {:else if approval === 'unavailable'}<code>monitor serve</code> was not running, so nobody could approve it and it was denied.
      {:else if approval === 'canceled'}the client canceled the request while it waited.
      {:else}{approval}.{/if}
      {#if approval !== 'canceled'}The {llm ? 'request' : 'call'} was not executed.{/if}
    </p>
  {:else if span.status === 'blocked'}
    <p class="explain blocked">
      Blocked by <strong>{rule}</strong>.
      {#if llm}
        The request never reached {span.provider}; the agent got HTTP 403 with a message that names the rule.
      {:else}
        The call never reached the server; the agent got an error that names the rule.
      {/if}
      {#if blockedWhy}<br />What the rule found: {blockedWhy}.{/if}
    </p>
  {:else if span.policy_action === 'ask' && !span.policy_enforced}
    <p class="explain would-block">
      <strong>{rule}</strong> would have asked for your approval. The policy is in dry-run mode, so the call went through without asking.
    </p>
  {:else if span.status === 'would-block'}
    <p class="explain would-block">
      <strong>{rule}</strong> would have blocked this call. The policy is in dry-run mode, so it went through.
    </p>
  {/if}

  {#if span.policy_rule === 'monitor-self-protection'}
    <p class="explain asked">
      The built-in self-protection asked about this call: {span.attrs?.approval === 'approved' ? 'it was allowed' : 'it'}
      looked like it would change the monitor itself (its files, hooks, service or local API). It runs before your
      policy, in dry-run mode too; <code>self_protection: false</code> in <code>config.yaml</code> turns it off.
    </p>
  {/if}

  {#if injection.length}
    <div class="explain injection" role="note">
      <p><Icon kind="injection" /> <strong>{llmCall ? 'A tool result in this request' : 'This result'} may contain a prompt injection.</strong> It:</p>
      <ul>
        {#each injection as k}<li>{injectionText[k] ?? k}</li>{/each}
      </ul>
      {#if span.attrs?.injection_match}<p class="mono small"><Redacted text={span.attrs.injection_match} /></p>{/if}
      <p class="small">
        {#if warned}The model got a warning next to the result, to treat it as data.{:else}The model was not warned
          {#if !warnsModel}(<code>injection.warn: false</code>){/if}.{/if}
        A rule with <code>when: {'{'} after_injection: true {'}'}</code> can ask before the next calls of this
        {llmCall ? 'agent task, this request included' : 'session'}.
        These are signals, not proof: a page about prompt injection is flagged too.
      </p>
    </div>
  {/if}

  <div class="drawer-actions">
    {#if canBuild(span) && !building}<button onclick={() => { building = true; focusOn('rule-title'); }}>Create a rule from this call…</button>{/if}
    {#if canRemember && !remembered && !remembering}<button onclick={() => { remembering = true; focusOn('remember-title'); }}>Don't ask again…</button>{/if}
    {#if !inPath && span.trace_id && (llm || span.link_kind !== 'session')}
      <a href={'#/paths/' + encodeURIComponent(span.trace_id)} onclick={onclose}>Open the request path →</a>
    {/if}
  </div>
  {#if canRemember}
    {#if remembered}
      <p class="explain asked">
        Remembered until {new Date(remembered.expires).toLocaleString()}{remembered.session ? ', in this session only' : ', in every session'}{#if remembered.path}, only under <span class="mono">{remembered.path}</span>{/if}.
        Calls like this one under <strong>{span.policy_rule}</strong> go through without asking. Revoke it on the Policy screen.
      </p>
    {:else if remembering}
      <h3 class="sub-h" id="remember-title" tabindex="-1">Don't ask again</h3>
      <p class="muted">Calls to <span class="mono">{span.tool || span.resource || span.model}</span> under <strong>{span.policy_rule}</strong> will go through without asking. At most 24 hours; for longer, add an allow rule to the policy.</p>
      <Remember session={!!span.session} args={llm ? null : content?.input} busy={rememberBusy} label="Don't ask" onpick={remember} />
      {#if rememberError}<p class="explain blocked">{rememberError}</p>{/if}
    {/if}
  {/if}

  {#if building}
    <h3 class="sub-h" id="rule-title" tabindex="-1">Create a rule from this call</h3>
    <!-- The builder reads the call once: a new one per call, and when its arguments arrive. -->
    {#key spanId + !!ruleArgs}<RuleBuilder {span} args={ruleArgs} />{/key}
  {/if}

  {#if span.has_content}
    <h3 class="sub-h">{llm ? 'Prompt (new messages)' : span.resource ? 'Resource' : 'Arguments'}</h3>
    {#if contentError}
      <p class="note">Cannot load content: {contentError}</p>
    {:else if !content}
      <p class="note loading">Loading…</p>
    {:else}
      {#if redactedTotal}
        <div class="red-summary" role="note">
          <Icon kind="redacted" />
          <strong>{redactedTotal} {redactedTotal === 1 ? 'value' : 'values'} redacted before storage</strong>
          {#each redactions as [kind, n]}<span class="chip">{kind}{n > 1 ? ` × ${n}` : ''}</span>{/each}
        </div>
      {/if}
      {#if content.input}<pre class="content"><Redacted text={pretty(content.input)} /></pre>{:else}<p class="note">Nothing captured.</p>{/if}
    {/if}
  {/if}

  {#if diff?.files.length}
    <h3 class="sub-h">Changes</h3>
    <Diff files={diff.files} single />
  {/if}

  {#if !isLLM(span) && span.kind !== 'mcp.list'}
    <Why {span} {onselect} />
  {/if}

  {#if flow}
    <div class="explain flow" role="note">
      {#if span.attrs?.taint && llmCall}
        <p><Icon kind="key" /> <strong>This request sent secrets to the model</strong> ({(span.attrs.secrets ?? '').split(',').join(', ')}).
          A provider rule with <code>when: {'{'} contains_secret: true {'}'}</code> can stop such requests;
          <code>llm_proxy.mask_secrets: true</code> in <code>config.yaml</code> replaces them before they are sent.</p>
      {:else if span.attrs?.taint}
        <p><Icon kind="key" /> <strong>This call brought secrets into the session:</strong> <span class="mono">{span.attrs.taint_source}</span>.
          For the next 24 hours, rules with <code>when: {'{'} tainted_by: secrets {'}'}</code> apply to this session, so a
          later call that sends data out can be asked about.</p>
      {/if}
      {#if span.attrs?.secrets_masked}
        <p><Icon kind="redacted" /> Secrets in the request were masked before it was sent: {span.attrs.secrets_masked.split(',').join(', ')}.</p>
      {/if}
      {#if dests.length}
        <p><Icon kind="out" /> <strong>Sends data out</strong> to {dests.map(destName).join(', ')}.
          <span class="small">Rules can test this with <code>sends_out: true</code> or an allowlist, <code>not_host_in: [...]</code>.</span></p>
        {#if dip?.kind === 'dns'}
          <ul class="dest-ips">
            {#each dip.hosts as h}<li><span class="mono">{h.host}</span>: {#if h.ips.length}<span class="mono">{h.ips.join(', ')}</span>{:else}did not resolve{/if}</li>{/each}
          </ul>
          <p class="small">Addresses the monitor looked up right after the call ran. The agent made its own lookup, so with a CDN it may have reached another address of the same host.</p>
        {:else if dip}
          <p class="small">{dip.title}.</p>
        {/if}
      {/if}
    </div>
  {/if}

  {#if calls.length}
    <h3 class="sub-h">Tool calls the model asked for</h3>
    <ul class="calls">
      {#each calls as c}
        <li><span class="mono">{c.name}</span> <span class="muted mono">{c.id}</span></li>
      {/each}
    </ul>
  {/if}

  {#if content}
    <h3 class="sub-h">{llm ? 'Model output' : 'Result'}</h3>
    {#if llmOut}
      {#if llmOut.text}<pre class="content prose"><Redacted text={llmOut.text} /></pre>{/if}
      {#if llmOut.tool_calls?.length}<pre class="content"><Redacted text={JSON.stringify(llmOut.tool_calls, null, 2)} /></pre>{/if}
      {#if llmOut.error}<pre class="content"><Redacted text={llmOut.error} /></pre>{/if}
    {:else if content.output}
      <pre class="content"><Redacted text={pretty(content.output)} /></pre>
    {:else}
      <p class="note">{span.status === 'blocked' || shownStatus(span) === 'not-run' ? 'None: the call was not executed.' : 'Nothing captured.'}</p>
    {/if}
  {/if}

  <h3 class="sub-h">Details</h3>
  <dl>
    {#each fields as [k, v]}
      <dt>{k}</dt>
      <dd class:mono={mono.has(k)}>{v}</dd>
    {/each}
  </dl>

  {#if span.has_content}
    <p class="note">
      Captured with content capture on. Keys, tokens and passwords, e-mail addresses, card numbers, IBANs and JMBGs are
      redacted before storage{#if categories}, and so are special categories of personal data (religion, health,
      ethnicity, sexual orientation, political opinion, union membership){/if}. Names are not recognized.
    </p>
  {:else}
    <p class="note">
      {#if llm}
        Prompts and responses are not stored: only the model, token counts and the tools the model asked for.
        Set <code>capture.prompts: true</code> in <code>config.yaml</code> to store them, redacted.
      {:else}
        Tool arguments are not stored, only their hash. Equal hashes mean the same arguments.
        Set <code>capture.tools: true</code> in <code>config.yaml</code> to store them, redacted.
      {/if}
    </p>
  {/if}
</div>
