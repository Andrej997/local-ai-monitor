<!-- Copyright (c) 2026 Andrej Kaločanj Mohači
     SPDX-License-Identifier: AGPL-3.0-only -->
<script>
  import { untrack } from 'svelte';
  import { get, getChanged, fmtMs, fmtTokens, fmtTime, ago, isLLM, toolCallsOf, shownStatus, editsFiles } from '../lib/api.js';
  import Diff from '../lib/Diff.svelte';
  import StatusBadge from '../lib/StatusBadge.svelte';
  import Icon from '../lib/Icon.svelte';
  import SpanDetail from '../lib/SpanDetail.svelte';

  let { traceId = '' } = $props();

  let list = $state([]);
  let listLoaded = $state(false);
  let listError = $state('');
  let detail = $state(null);
  let detailError = $state('');
  let selected = $state(null);
  let hover = $state(null); // { x, y, lines }

  async function loadList() {
    try {
      list = await get('traces', { limit: 100 });
      listError = '';
    } catch (e) {
      listError = e.message;
    }
    listLoaded = true;
  }
  $effect(() => {
    loadList();
    const t = setInterval(loadList, 3000);
    return () => clearInterval(t);
  });

  // Without a trace in the URL, show the newest one.
  let current = $derived(traceId || list[0]?.trace_id || '');

  $effect(() => {
    const id = current;
    if (!id) {
      detail = null;
      return;
    }
    let stop = false;
    // Asked again every few seconds; the server answers 304 while nothing
    // in the trace changed, so a long task is not sent and drawn again.
    let tag = '';
    const load = async () => {
      try {
        const r = await getChanged('traces/' + encodeURIComponent(id), tag);
        if (!stop) {
          if (r) {
            detail = r.data;
            tag = r.tag;
          }
          detailError = '';
        }
      } catch (e) {
        if (!stop) detailError = e.message;
      }
    };
    // untrack: reading detail here would make every load start this effect,
    // and so the next load, again at once, in a loop.
    untrack(() => {
      if (detail?.trace_id !== id) detail = null;
    });
    load();
    // Tool calls are linked to their LLM call a moment after they finish.
    const t = setInterval(load, 3000);
    return () => {
      stop = true;
      clearInterval(t);
    };
  });

  let summary = $derived(list.find((t) => t.trace_id === current));

  // What the task changed in files (GET /traces/{id}/changes), loaded again
  // only when its file-editing calls change.
  let editSpans = $derived((detail?.trace_id === current ? detail.spans : []).filter(editsFiles));
  let editKey = $derived(current + '|' + editSpans.map((s) => s.span_id + (s.has_content ? '+' : '') + s.status + (s.attrs?.approval ?? '')).join(','));
  let changes = $state(null);
  let changesError = $state('');
  // Only editKey is tracked: editSpans is a new array every time the trace
  // is loaded, and diffing every change of a long task is expensive.
  $effect(() => {
    const key = editKey;
    const [id, n] = untrack(() => [current, editSpans.length]);
    if (!n) {
      changes = null;
      return;
    }
    get('traces/' + encodeURIComponent(id) + '/changes')
      .then((c) => key === untrack(() => editKey) && ((changes = c), (changesError = '')))
      .catch((e) => (changesError = e.message));
  });
  const openSpan = (id) => (selected = detail?.spans.find((s) => s.span_id === id) ?? selected);

  function titleOf(t) {
    const folder = t.cwd ? t.cwd.replace(/[\\/]+$/, '').split(/[\\/]/).pop() : '';
    if (t.kind === 'agent') return [folder || t.clients[0], t.models[0]].filter(Boolean).join(' · ') || 'Agent task';
    // Claude Code's hook reports its own tools and its MCP servers alike.
    if (t.cwd || t.servers.includes('claude-code') || t.clients.includes('claude-code')) {
      return ['Claude Code session', folder || t.servers.filter((n) => n !== 'claude-code').join(', ')].filter(Boolean).join(' · ');
    }
    return 'MCP session · ' + (t.servers.join(', ') || 'unknown server');
  }

  // ---- waterfall ----

  const t = (s) => new Date(s.time).getTime();

  let view = $derived.by(() => {
    const spans = detail?.trace_id === current ? detail.spans : [];
    if (!spans.length) return null;
    const start = Math.min(...spans.map(t));
    const end = Math.max(...spans.map((s) => t(s) + (s.duration_ms || 0)));
    const total = Math.max(end - start, 1);
    const byId = new Map(spans.map((s) => [s.span_id, s]));
    const llms = spans.filter(isLLM);

    // MCP spans whose parent is an LLM call of this trace nest under it.
    const kids = new Map();
    const roots = [];
    for (const s of spans) {
      const parent = byId.get(s.parent_id);
      if (!isLLM(s) && parent && isLLM(parent)) {
        if (!kids.has(parent.span_id)) kids.set(parent.span_id, []);
        kids.get(parent.span_id).push(s);
      } else {
        roots.push(s);
      }
    }

    // When did the agent answer a tool call? The LLM call that sent its result.
    const answeredAt = new Map();
    for (const s of llms) {
      let ids = [];
      try {
        ids = JSON.parse(s.attrs?.tool_results ?? '[]');
      } catch {}
      for (const id of ids) if (!answeredAt.has(id)) answeredAt.set(id, t(s));
    }

    const rows = [];
    for (const s of roots) {
      rows.push({ key: s.span_id, span: s, depth: 0 });
      if (!isLLM(s)) continue;
      const own = kids.get(s.span_id) ?? [];
      const used = new Set();
      for (const c of toolCallsOf(s)) {
        const k = own.find((x) => x.attrs?.tool_use_id === c.id);
        if (k) {
          used.add(k);
          rows.push({ key: k.span_id, span: k, depth: 1 });
        } else {
          const from = t(s) + (s.duration_ms || 0);
          const to = answeredAt.get(c.id);
          rows.push({ key: s.span_id + c.id, ghost: { ...c, from, to }, depth: 1 });
        }
      }
      for (const k of own) if (!used.has(k)) rows.push({ key: k.span_id, span: k, depth: 1 });
    }

    const pct = (ms) => (ms / total) * 100;
    for (const r of rows) {
      if (r.span) {
        r.left = pct(t(r.span) - start);
        r.width = r.span.status === 'blocked' ? 0 : pct(r.span.duration_ms || 0);
      } else if (r.ghost.to) {
        r.left = pct(r.ghost.from - start);
        r.width = pct(r.ghost.to - r.ghost.from);
      } else {
        r.left = pct(r.ghost.from - start);
        r.width = null;
      }
    }
    const ticks = [0, 0.25, 0.5, 0.75, 1].map((f) => ({ f, label: f === 0 ? '0' : fmtMs(total * f) }));
    return { rows, start, total, ticks };
  });

  function rowLabel(s) {
    if (isLLM(s)) return { tag: 'LLM', name: s.model || s.method, sub: s.provider };
    if (s.kind === 'tool.call') return { tag: 'TOOL', name: s.tool, sub: 'Claude Code' };
    if (s.kind === 'mcp.tool_call') return { tag: 'MCP', name: s.tool, sub: s.server };
    if (s.kind === 'mcp.resource') return { tag: 'MCP', name: s.resource, sub: s.server };
    return { tag: 'MCP', name: s.method, sub: s.server };
  }

  const approvalText = { approved: 'you allowed', denied: 'you denied', expired: 'not answered', unavailable: 'nobody to ask', canceled: 'canceled', asked_in_claude: 'in Claude Code, not run', granted: 'remembered approval' };

  function rowNote(s) {
    const a = s.attrs?.approval;
    if (a) return `${approvalText[a] ?? a}, rule ${s.policy_rule || 'default'}`;
    if (s.status === 'blocked') return 'rule ' + (s.policy_rule || 'default');
    if (s.status === 'would-block') return 'would block, rule ' + (s.policy_rule || 'default');
    if (s.policy_action === 'ask' && !s.policy_enforced) return 'would ask, rule ' + (s.policy_rule || 'default');
    if (isLLM(s)) {
      const u = s.usage;
      const parts = [];
      if (u && u.input + u.cache_read + u.cache_write + u.output > 0) {
        parts.push(`${fmtTokens(u.input + u.cache_read + u.cache_write)} → ${fmtTokens(u.output)} tokens`);
      }
      if (s.attrs?.stop_reason) parts.push(s.attrs.stop_reason.replaceAll('_', ' '));
      return parts.join(' · ');
    }
    return '';
  }

  function showTip(e, r) {
    const lines = [];
    if (r.span) {
      const l = rowLabel(r.span);
      lines.push(`${l.sub} · ${l.name}`);
      lines.push(`starts at +${fmtMs(t(r.span) - view.start)}`);
      if (r.span.status !== 'blocked') lines.push(`took ${fmtMs(r.span.duration_ms)}`);
      const note = rowNote(r.span);
      if (note) lines.push(note);
      if (r.span.attrs?.injection) lines.push('the result may contain a prompt injection');
      if (r.span.attrs?.taint) lines.push(isLLM(r.span) ? 'sent secrets to the model' : 'brought secrets into the session');
    } else {
      lines.push(r.ghost.name);
      lines.push('The model asked for it, but the client ran it itself and the monitor did not see the call.');
      if (r.ghost.to) lines.push(`result sent after ${fmtMs(r.ghost.to - r.ghost.from)}`);
    }
    hover = { x: e.clientX, y: e.clientY, lines };
  }
</script>

{#if listError}
  <div class="banner bad"><Icon kind="error" /><div>Cannot load request paths: {listError}</div></div>
{/if}

{#if listLoaded && list.length === 0 && !listError}
  <div class="empty">
    <strong>No request paths yet</strong>
    A request path is one agent task: the LLM calls and the tool calls they led to.<br />
    Run <code>eval "$(monitor env)"</code>, then start your agent (for example <code>claude</code>) in the same shell.<br />
    MCP-only clients such as Claude Desktop show their sessions here too, after <code>monitor install</code>.
  </div>
{:else if list.length > 0}
  <div class="paths">
    <nav class="trace-list" aria-label="Request paths">
      {#each list as tr (tr.trace_id)}
        <a href={'#/paths/' + encodeURIComponent(tr.trace_id)} class:active={tr.trace_id === current} aria-current={tr.trace_id === current ? 'true' : undefined}>
          <div class="tl-top">
            <span class="tl-title" title={tr.cwd || titleOf(tr)}>{titleOf(tr)}</span>
            <span class="muted tl-time" title={new Date(tr.start).toLocaleString()}>{ago(tr.start)}</span>
          </div>
          <div class="tl-meta muted">
            {[
              tr.kind === 'agent' ? `${tr.llm_calls} LLM` : '',
              `${tr.tool_calls} tool${tr.tool_calls === 1 ? '' : 's'}`,
              tr.tokens.input + tr.tokens.output > 0 ? `${fmtTokens(tr.tokens.input + tr.tokens.output)} tokens` : '',
              fmtMs(tr.duration_ms),
            ].filter(Boolean).join(' · ')}
          </div>
          {#if tr.blocked || tr.would_block || tr.errors}
            <div class="tl-flags">
              {#if tr.blocked}<span class="badge"><Icon kind="blocked" />{tr.blocked} blocked</span>{/if}
              {#if tr.would_block}<span class="badge"><Icon kind="would" />{tr.would_block} would block</span>{/if}
              {#if tr.errors}<span class="badge"><Icon kind="error" />{tr.errors} error{tr.errors === 1 ? '' : 's'}</span>{/if}
            </div>
          {/if}
        </a>
      {/each}
    </nav>

    <section class="trace" aria-label="Request path">
      {#if detailError}
        <div class="banner bad"><Icon kind="error" /><div>{detailError}</div></div>
      {:else if view && summary}
        <div class="card">
          <div class="card-head">
            <div>
              <h2>{titleOf(summary)}</h2>
              <div class="sub">Started {fmtTime(summary.start)}{#if summary.cwd}{' in '}<span class="mono">{summary.cwd}</span>{/if} · <span class="mono">{summary.trace_id}</span></div>
            </div>
            <div class="legend" aria-label="Legend">
              <span><i class="sw llm"></i>LLM call</span>
              <span><i class="sw mcp"></i>Tool call</span>
              <span><i class="sw ghost"></i>Client tool</span>
            </div>
          </div>
          <div class="trace-stats">
            <div><span class="muted">Duration</span><strong>{fmtMs(summary.duration_ms)}</strong></div>
            <div><span class="muted">LLM calls</span><strong>{summary.llm_calls}</strong></div>
            <div><span class="muted">Tool calls</span><strong>{summary.tool_calls}</strong></div>
            <div><span class="muted">Tokens in → out</span><strong>{fmtTokens(summary.tokens.input)} → {fmtTokens(summary.tokens.output)}</strong></div>
          </div>

          <div class="wf" role="table" aria-label="Steps of the request path">
            <div class="wf-row wf-head" role="row">
              <div role="columnheader">Step</div>
              <div role="columnheader" class="wf-track axis">
                {#each view.ticks as tk}
                  <span style:left={tk.f * 100 + '%'} class:end={tk.f === 1} class:start={tk.f === 0}>{tk.label}</span>
                {/each}
              </div>
              <div role="columnheader" class="num">Time</div>
              <div role="columnheader">Status</div>
            </div>
            {#each view.rows as r (r.key)}
              {#if r.span}
                {@const l = rowLabel(r.span)}
                <!-- svelte-ignore a11y_click_events_have_key_events, a11y_interactive_supports_focus -->
                <div
                  class="wf-row clickable {r.span.status}"
                  role="row"
                  tabindex="0"
                  onclick={() => (selected = r.span)}
                  onkeydown={(e) => e.key === 'Enter' && (selected = r.span)}
                >
                  <div role="cell" class="wf-name" style:padding-left={8 + r.depth * 20 + 'px'}>
                    <span class="kind {l.tag === 'LLM' ? 'llm' : 'mcp'}">{l.tag}</span>
                    <span class="mono nm" title={l.name}>{l.name}</span>
                    {#if r.span.attrs?.injection}<span class="wf-flag" title={`The result may contain a prompt injection (${r.span.attrs.injection})`}><Icon kind="injection" /><span class="sr-only">possible prompt injection</span></span>{/if}
                    {#if r.span.attrs?.taint}<span class="wf-flag" title={r.span.attrs.taint_source}><Icon kind="key" /><span class="sr-only">{isLLM(r.span) ? 'secret sent' : 'secret read'}</span></span>{/if}
                    <span class="muted sub">{l.sub}</span>
                    {#if rowNote(r.span)}<span class="muted rnote" class:decided={r.span.policy_action === 'deny' || r.span.policy_action === 'ask'} title={rowNote(r.span)}>{rowNote(r.span)}</span>{/if}
                  </div>
                  <!-- svelte-ignore a11y_mouse_events_have_key_events, a11y_interactive_supports_focus -->
                  <div role="cell" class="wf-track" onmousemove={(e) => showTip(e, r)} onmouseleave={() => (hover = null)}>
                    {#each view.ticks as tk}<i class="grid-line" style:left={tk.f * 100 + '%'}></i>{/each}
                    {#if r.width === 0}
                      <span class="mark {r.span.status}" style:left={r.left + '%'}></span>
                    {:else}
                      <span
                        class="bar {isLLM(r.span) ? 'llm' : 'mcp'} {r.span.status}"
                        style:left={r.left + '%'}
                        style:width={'max(3px, ' + r.width + '%)'}
                      ></span>
                    {/if}
                  </div>
                  <div role="cell" class="num">{r.span.status === 'blocked' ? '–' : fmtMs(r.span.duration_ms)}</div>
                  <div role="cell"><StatusBadge status={shownStatus(r.span)} /></div>
                </div>
              {:else}
                <div class="wf-row ghost" role="row">
                  <div role="cell" class="wf-name" style:padding-left={8 + r.depth * 20 + 'px'}>
                    <span class="kind ghost">Tool</span>
                    <span class="mono nm" title={r.ghost.name}>{r.ghost.name}</span>
                    <span class="muted sub">run by the client</span>
                  </div>
                  <!-- svelte-ignore a11y_mouse_events_have_key_events, a11y_interactive_supports_focus -->
                  <div role="cell" class="wf-track" onmousemove={(e) => showTip(e, r)} onmouseleave={() => (hover = null)}>
                    {#each view.ticks as tk}<i class="grid-line" style:left={tk.f * 100 + '%'}></i>{/each}
                    {#if r.width !== null}
                      <span class="bar ghost" style:left={r.left + '%'} style:width={'max(3px, ' + r.width + '%)'}></span>
                    {/if}
                  </div>
                  <div role="cell" class="num muted">{r.ghost.to ? fmtMs(r.ghost.to - r.ghost.from) : ''}</div>
                  <div role="cell" class="muted">Not recorded</div>
                </div>
              {/if}
            {/each}
          </div>
          <p class="note">
            {#if summary.kind === 'agent'}
              Tool calls are tied to the LLM call that asked for them: exactly when Claude Code reports the tool_use id
              (<code>monitor hook install</code>), otherwise by tool name and argument hash. Dashed rows were requested by
              the model but not seen by the monitor.
            {:else}
              No LLM calls were seen for this session, so it shows the MCP calls in order. Route the agent's LLM calls
              through the monitor (<code>monitor env</code>) to see the whole path.
            {/if}
          </p>
        </div>

        {#if editSpans.length}
          <div class="card changes-card">
            <div class="card-head">
              <div>
                <h2>Changes</h2>
                <div class="sub">
                  {#if changes?.files.length}
                    {changes.files.length} file{changes.files.length === 1 ? '' : 's'} ·
                    <span class="add-n">+{changes.files.reduce((n, f) => n + f.added, 0)}</span>
                    <span class="del-n">−{changes.files.reduce((n, f) => n + f.removed, 0)}</span> lines
                  {:else}
                    What the agent changed in files during this task
                  {/if}
                </div>
              </div>
            </div>
            {#if changesError}
              <p class="note">Cannot load changes: {changesError}</p>
            {:else if changes?.files.length}
              <div class="changes-body"><Diff files={changes.files} onopen={openSpan} /></div>
            {/if}
            {#if changes && changes.unreadable}
              <p class="note">
                {changes.unreadable} of {changes.calls} file-editing call{changes.calls === 1 ? '' : 's'}
                {changes.unreadable === 1 ? 'has' : 'have'} no readable arguments:
                {#if changes.unreadable === changes.calls}tool content is not stored; set <code>capture.tools: true</code> in <code>config.yaml</code>.{:else}not stored, or cut short at <code>capture.max_bytes</code>.{/if}
              </p>
            {/if}
          </div>
        {/if}
      {:else}
        <div class="empty">Loading…</div>
      {/if}
    </section>
  </div>
{/if}

{#if hover}
  <div class="tip" style:left={hover.x + 14 + 'px'} style:top={hover.y + 14 + 'px'} role="tooltip">
    {#each hover.lines as line, i}<div class:strong={i === 0}>{line}</div>{/each}
  </div>
{/if}

{#if selected}
  <SpanDetail span={selected} inPath={selected.trace_id === current} onclose={() => (selected = null)} onselect={(s) => (selected = s)} />
{/if}
