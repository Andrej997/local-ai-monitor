<!-- Copyright (c) 2026 Andrej Kaločanj Mohači
     SPDX-License-Identifier: AGPL-3.0-only -->
<script>
  import { get, stream, fmtCount, fmtTime, fmtMs, fmtTokens, targetOf, isLLM, shownStatus } from '../lib/api.js';
  import StatusBadge from '../lib/StatusBadge.svelte';
  import Icon from '../lib/Icon.svelte';
  import SpanDetail from '../lib/SpanDetail.svelte';

  const MAX_ROWS = 500;

  // Each tile filters the table by its status; clicking the active one
  // shows everything again.
  const tiles = [
    { key: 'total', label: 'Requests, last 24 h', filter: '' },
    { key: 'blocked', label: 'Blocked', icon: 'blocked', filter: 'blocked' },
    { key: 'would_block', label: 'Would block', icon: 'would', filter: 'would-block' },
    { key: 'errors', label: 'Errors', icon: 'error', filter: 'error' },
    { key: 'redacted', label: 'Values redacted', icon: 'redacted', filter: 'redacted' },
    { key: 'injection', label: 'Possible injection', icon: 'injection', filter: 'injection' },
  ];
  const statusFilters = [
    { id: '', label: 'All' },
    { id: 'blocked', label: 'Blocked' },
    { id: 'would-block', label: 'Would block' },
    { id: 'error', label: 'Errors' },
    { id: 'redacted', label: 'Redacted' },
    { id: 'injection', label: 'Injection' },
  ];
  function pickTile(t) {
    status = status === t.filter ? '' : t.filter;
  }

  let rows = $state([]);
  let loaded = $state(false);
  let stats = $state(null);
  let servers = $state([]);
  let search = $state('');
  let query = $state('');
  let server = $state('');
  let status = $state('');
  let kind = $state('');
  let paused = $state(false);
  let queued = $state([]);
  let conn = $state('connecting');
  let error = $state('');
  let selected = $state(null);

  let filtered = $derived(query !== '' || server !== '' || status !== '' || kind !== '');

  // Debounce the search box.
  $effect(() => {
    const v = search.trim();
    const t = setTimeout(() => (query = v), 250);
    return () => clearTimeout(t);
  });

  // Load the newest rows, then follow new ones. Re-runs when a filter changes.
  $effect(() => {
    const params = { server, status, q: query, kind };
    let close = () => {};
    let cancelled = false;
    conn = 'connecting';
    (async () => {
      try {
        const data = await get('spans', { ...params, limit: 200 });
        if (cancelled) return;
        rows = data;
        queued = [];
        error = '';
        loaded = true;
        close = stream({ ...params, after_id: data.length ? data[0].id : undefined }, onSpan, (s) => (conn = s));
      } catch (e) {
        if (!cancelled) error = e.message;
      }
    })();
    return () => {
      cancelled = true;
      close();
    };
  });

  function onSpan(s) {
    if (paused) {
      if (!queued.some((r) => r.id === s.id)) queued = [s, ...queued].slice(0, MAX_ROWS);
      return;
    }
    if (rows.some((r) => r.id === s.id)) return;
    rows = [s, ...rows].slice(0, MAX_ROWS);
    ping();
  }

  // The live dot pings once for each new request (restarting the animation).
  let pinged = $state(false);
  let pingTimer;
  function ping() {
    pinged = false;
    clearTimeout(pingTimer);
    requestAnimationFrame(() => {
      pinged = true;
      pingTimer = setTimeout(() => (pinged = false), 900);
    });
  }

  function togglePause() {
    if (paused) {
      const seen = new Set(rows.map((r) => r.id));
      rows = [...queued.filter((r) => !seen.has(r.id)), ...rows].slice(0, MAX_ROWS);
      queued = [];
    }
    paused = !paused;
  }

  async function refresh() {
    try {
      const [s, t] = await Promise.all([get('stats'), get('tools')]);
      stats = s.last_24h;
      servers = t.map((x) => x.name);
    } catch {
      /* the header shows when the server is unreachable */
    }
  }
  $effect(() => {
    refresh();
    const t = setInterval(refresh, 5000);
    return () => clearInterval(t);
  });

  function ruleOf(r) {
    if (r.policy_action !== 'deny' && !(r.policy_action === 'ask' && r.policy_enforced)) return '';
    return r.policy_rule || 'default';
  }
</script>

<section class="tiles" aria-label="Last 24 hours">
  {#each tiles as t}
    <button
      class="tile"
      class:on={status === t.filter}
      aria-pressed={status === t.filter}
      title={t.filter ? `Show only: ${t.label.toLowerCase()}` : 'Show all requests'}
      onclick={() => pickTile(t)}
    >
      <span class="label">{#if t.icon}<Icon kind={t.icon} />{/if}{t.label}</span>
      <span class="value">{stats ? fmtCount(stats[t.key]) : '–'}</span>
    </button>
  {/each}
</section>

<div class="toolbar">
  <input type="search" placeholder="Search tool, server, model" bind:value={search} aria-label="Search" />
  <select bind:value={kind} aria-label="Layer">
    <option value="">MCP and LLM</option>
    <option value="mcp">MCP only</option>
    <option value="llm">LLM only</option>
  </select>
  <select bind:value={server} aria-label="Server">
    <option value="">All servers</option>
    {#each servers as s}
      <option value={s}>{s}</option>
    {/each}
  </select>
  <div class="segmented" role="group" aria-label="Status">
    {#each statusFilters as f}
      <button class:on={status === f.id} aria-pressed={status === f.id} onclick={() => (status = f.id)}>{f.label}</button>
    {/each}
  </div>
  <span class="spacer"></span>
  <span class="conn" class:live={conn === 'open' && !paused} class:ping={pinged}>
    {#if conn !== 'open'}Reconnecting…{:else if paused}Paused{:else}Live{/if}
  </span>
  <button onclick={togglePause}>
    {#if paused}Resume{#if queued.length} ({queued.length} new){/if}{:else}Pause{/if}
  </button>
</div>

{#if error}
  <div class="banner bad"><Icon kind="error" /><div>Cannot load requests: {error}</div></div>
{/if}

{#if loaded && rows.length === 0}
  <div class="empty">
    {#if filtered}
      <strong>No requests match these filters</strong>
      New matching requests appear here as they happen.
    {:else}
      <strong>No traffic yet</strong>
      Run <code>monitor install</code> and restart your MCP client: its tool calls appear here live.<br />
      For LLM calls, start your agent in a shell after <code>eval "$(monitor env)"</code>.<br />
      New here? Read the <a href="#/guide">Guide</a>.
    {/if}
  </div>
{:else if rows.length > 0}
  <div class="table-wrap">
    <table class="grid">
      <thead>
        <tr>
          <th>Time</th>
          <th>Status</th>
          <th>Server / provider</th>
          <th>Method</th>
          <th>Tool / model</th>
          <th>Rule</th>
          <th class="num">Duration</th>
          <th>Client</th>
        </tr>
      </thead>
      <tbody>
        {#each rows as r (r.id)}
          <!-- svelte-ignore a11y_no_noninteractive_element_interactions, a11y_no_noninteractive_tabindex -->
          <tr
            class="clickable {r.status}"
            class:sel={selected?.id === r.id}
            tabindex="0"
            onclick={() => (selected = r)}
            onkeydown={(e) => e.key === 'Enter' && (selected = r)}
          >
            <td class="time" title={new Date(r.time).toLocaleString()}>{fmtTime(r.time)}</td>
            <td><StatusBadge status={shownStatus(r)} /></td>
            <td>{#if isLLM(r)}<span class="kind-dot llm" aria-hidden="true"></span>{r.provider}{:else}{r.server}{/if}</td>
            <td class="mono">{r.method}</td>
            <td class="mono target" title={targetOf(r)}>
              {targetOf(r)}
              {#if r.usage && r.usage.input + r.usage.cache_read + r.usage.cache_write + r.usage.output > 0}
                <span class="muted tokens">{fmtTokens(r.usage.input + r.usage.cache_read + r.usage.cache_write)} → {fmtTokens(r.usage.output)}</span>
              {/if}
              {#if r.attrs?.injection}
                <span class="inj-flag" title={`The result may contain a prompt injection (${r.attrs.injection}). Open the request for details.`}><Icon kind="injection" />injection?</span>
              {/if}
              {#if r.redactions}
                <span class="red-count" title={`${r.redactions} ${r.redactions === 1 ? 'value was' : 'values were'} redacted before storage. Open the request to see where.`}><Icon kind="redacted" />{r.redactions} redacted</span>
              {/if}
            </td>
            <td class="mono">{ruleOf(r)}</td>
            <td class="num">{r.status === 'blocked' ? '–' : fmtMs(r.duration_ms)}</td>
            <td class="muted">{r.client || ''}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}

{#if selected}
  <SpanDetail span={selected} onclose={() => (selected = null)} />
{/if}
