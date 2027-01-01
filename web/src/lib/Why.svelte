<!-- Copyright (c) 2026 Andrej Kaločanj Mohači
     SPDX-License-Identifier: AGPL-3.0-only -->
<script>
  import { get, fmtTime } from './api.js';
  import Icon from './Icon.svelte';
  import Redacted from './Redacted.svelte';

  // Why a tool call happened (GET /spans/{id}/why): the model response that
  // asked for it, what the model had just seen, and signals in the history.
  let { span, onselect = null } = $props();

  let why = $state(null);
  let error = $state('');
  let said = $state(null); // the asking LLM call's captured text, when prompts are stored
  $effect(() => {
    const id = span.span_id;
    why = null;
    said = null;
    error = '';
    get(`spans/${encodeURIComponent(id)}/why`)
      .then((w) => {
        if (id !== span.span_id) return;
        why = w;
        const llm = w.asked_by?.span;
        if (llm?.has_content) {
          get(`spans/${encodeURIComponent(llm.span_id)}/content`)
            .then((c) => id === span.span_id && (said = parse(c)))
            .catch(() => {});
        }
      })
      .catch((e) => (error = e.message));
  });

  // The model's text, and the prompt when it answered the user rather than a tool.
  function parse(c) {
    const out = {};
    try {
      out.text = JSON.parse(c.output || '{}').text || '';
    } catch {}
    try {
      const msgs = JSON.parse(c.input || '{}').messages ?? JSON.parse(c.input || '{}').input ?? [];
      const user = [...(Array.isArray(msgs) ? msgs : [])].reverse().find((m) => m.role === 'user');
      const text = typeof user?.content === 'string' ? user.content
        : (user?.content ?? []).filter((p) => p.type === 'text' || p.type === 'input_text').map((p) => p.text).join('\n');
      out.prompt = text || '';
    } catch {}
    return out;
  }
  const clip = (s, n = 700) => (s.length > n ? s.slice(0, n) + '…' : s);

  const linkText = {
    tool_use: '(exact: Claude Code reported the tool_use id)',
    heuristic: '(matched by tool name and arguments)',
    explicit: '(linked by trace context)',
  };
  const what = (s) => (s.provider ? `${s.provider} · ${s.model}` : `${s.server} · ${s.tool || s.resource || s.method}`);
  const injText = (sig) =>
    sig.immediate
      ? sig.span?.kind?.startsWith('llm.')
        ? 'The request that led to this call carried a tool result that looked like a prompt injection'
        : 'This call came right after a result that looked like a prompt injection'
      : 'Earlier in this session, a result looked like a prompt injection';
  let shown = $derived(why && (why.asked_by || why.before.length || why.signals.length));
</script>

{#if error}
  <p class="note">Cannot explain this call: {error}</p>
{:else if !why}
  <h3 class="sub-h">Why this call</h3>
  <p class="note loading">Looking up what led to it…</p>
{:else if shown}
  <h3 class="sub-h">Why this call</h3>
  {#each why.signals as sig}
    <div class="explain {sig.kind === 'injection' ? 'injection' : 'flow'} why-signal" role="note">
      <Icon kind={sig.kind === 'injection' ? 'injection' : 'key'} />
      <span>
        {#if sig.kind === 'injection'}
          <strong>{injText(sig)}</strong> ({sig.detail.split(',').join(', ')}):
        {:else}
          <strong>Secrets were read earlier in this session</strong> ({sig.detail}):
        {/if}
        {#if onselect}<button class="link" onclick={() => onselect(sig.span)}>{sig.label}</button>{:else}{sig.label}{/if},
        {fmtTime(sig.time)}.
      </span>
    </div>
  {/each}

  {#if why.asked_by}
    {@const a = why.asked_by}
    <p>
      Asked for by the model in
      {#if onselect}<button class="link" onclick={() => onselect(a.span)}>{what(a.span)}</button>{:else}{what(a.span)}{/if}
      at {fmtTime(a.span.time)}{#if a.calls > 1}, one of {a.calls} tool calls in that response{/if}.
      <span class="muted small">{linkText[a.link] ?? ''}</span>
    </p>
    {#if said?.text}
      <p class="why-label muted">The model wrote:</p>
      <pre class="content prose"><Redacted text={clip(said.text)} /></pre>
    {/if}
    {#if why.seen.length}
      <p class="why-label muted">It had just received the results of:</p>
    {:else if said?.prompt}
      <p class="why-label muted">In answer to:</p>
      <pre class="content prose"><Redacted text={clip(said.prompt)} /></pre>
    {/if}
    {#if !a.span.has_content}
      <p class="note">Set <code>capture.prompts: true</code> to see what the model wrote when it asked for this call.</p>
    {/if}
  {:else if why.before.length}
    <p class="why-label muted">Just before, in this session:</p>
  {/if}

  {#if why.seen.length || why.before.length}
    <ul class="why-list">
      {#each why.seen.length ? why.seen : why.before as s}
        <li>
          <span class="muted">{fmtTime(s.time)}</span>
          {#if onselect}<button class="link mono" onclick={() => onselect(s)}>{what(s)}</button>{:else}<span class="mono">{what(s)}</span>{/if}
          {#if s.attrs?.injection}<span class="inj-flag"><Icon kind="injection" />injection?</span>{/if}
          {#if s.attrs?.taint}<span class="inj-flag flow-flag"><Icon kind="key" />secret read</span>{/if}
        </li>
      {/each}
    </ul>
  {/if}
  {#if !why.asked_by}
    <p class="note">
      The model response that asked for this call is not known: route the agent's LLM calls through the monitor
      (<code>monitor env</code>) to tie each call to it.
    </p>
  {/if}
{/if}
