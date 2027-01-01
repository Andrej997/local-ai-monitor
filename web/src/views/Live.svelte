<!-- Copyright (c) 2026 Andrej Kaločanj Mohači
     SPDX-License-Identifier: AGPL-3.0-only -->
<script>
  import { get, stream, fmtCount, fmtTime, fmtMs, fmtTokens, targetOf, isLLM, shownStatus, destIPOf } from '../lib/api.js';
  import StatusBadge from '../lib/StatusBadge.svelte';
  import Icon from '../lib/Icon.svelte';
  import Code from '../lib/Code.svelte';
  import SpanDetail from '../lib/SpanDetail.svelte';

  const MAX_ROWS = 5000;
  const PAGE = 200;

  // Time range. Relative ranges follow new requests live; a custom range
  // that ends in the past is history: no live updates.
  const ranges = [
    { id: '1h', label: 'Last hour', tile: 'last hour', ms: 3600e3 },
    { id: '24h', label: 'Last 24 hours', tile: 'last 24 h', ms: 86400e3 },
    { id: '7d', label: 'Last 7 days', tile: 'last 7 days', ms: 7 * 86400e3 },
    { id: '30d', label: 'Last 30 days', tile: 'last 30 days', ms: 30 * 86400e3 },
    { id: 'all', label: 'Everything stored', tile: 'all stored' },
    { id: 'custom', label: 'Custom range…', tile: 'in range' },
  ];
  let range = $state('24h');
  let from = $state(''); // datetime-local values, for the custom range
  let to = $state('');
  let rangeDef = $derived(ranges.find((r) => r.id === range));

  // localInput formats a time for <input type="datetime-local">.
  function localInput(ms) {
    const d = new Date(ms - new Date(ms).getTimezoneOffset() * 60e3);
    return d.toISOString().slice(0, 16);
  }
  function pickRange(id) {
    if (id === 'custom' && !from) {
      from = localInput(Date.now() - 86400e3);
      to = localInput(Date.now());
    }
    range = id;
  }
  // bounds returns the since/until query values (Unix ms) of the range now.
  function bounds() {
    if (rangeDef.ms) return { since: Date.now() - rangeDef.ms };
    if (range === 'custom') {
      const s = from ? new Date(from).getTime() : NaN;
      const u = to ? new Date(to).getTime() + 59999 : NaN; // the whole last minute
      return { since: isNaN(s) ? undefined : s, until: isNaN(u) ? undefined : u };
    }
    return {};
  }
  let past = $derived(range === 'custom' && !!to && new Date(to).getTime() + 59999 < Date.now());
  let badRange = $derived(range === 'custom' && !!from && !!to && new Date(from) > new Date(to));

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
  let more = $state(false); // the last page was full: older rows may exist
  let loadingOlder = $state(false);

  // Debounce the search box.
  $effect(() => {
    const v = search.trim();
    const t = setTimeout(() => (query = v), 250);
    return () => clearTimeout(t);
  });

  // Load the newest rows of the range, then follow new ones unless the range
  // is history. Re-runs when a filter or the range changes.
  $effect(() => {
    const params = { server, status, q: query, kind };
    const win = bounds();
    const live = !past;
    if (badRange) {
      rows = [];
      more = false;
      conn = 'history'; // nothing is loaded or followed
      return;
    }
    let close = () => {};
    let cancelled = false;
    conn = live ? 'connecting' : 'history';
    (async () => {
      try {
        const data = await get('spans', { ...params, ...win, limit: PAGE });
        if (cancelled) return;
        rows = data;
        more = data.length === PAGE;
        queued = [];
        error = '';
        loaded = true;
        if (live) close = stream({ ...params, since: win.since, after_id: data.length ? Math.max(...data.map((r) => r.id)) : undefined }, onSpan, (s) => (conn = s), onUpdate);
      } catch (e) {
        if (!cancelled) error = e.message;
      }
    })();
    return () => {
      cancelled = true;
      close();
    };
  });

  // Once the top of the table is scrolled away, new rows wait behind a
  // button, so what is being read does not move.
  let table = $state(null);
  let away = $state(false);
  function onScroll() {
    const was = away;
    away = !!table && table.getBoundingClientRect().top < 0;
    if (was && !away && !paused) flush();
  }
  function showNew() {
    flush();
    away = false;
    const top = table ? table.getBoundingClientRect().top + scrollY - 90 : 0;
    scrollTo({ top, behavior: 'auto' });
    table?.querySelector('tbody tr')?.focus({ preventScroll: true });
  }

  function onSpan(s) {
    if (paused || away) {
      if (!queued.some((r) => r.id === s.id)) queued = [s, ...queued].slice(0, MAX_ROWS);
      return;
    }
    if (rows.some((r) => r.id === s.id)) return;
    rows = placed(rows, s).slice(0, MAX_ROWS);
    ping();
  }

  // onUpdate replaces a row that changed after it was shown.
  function onUpdate(s) {
    const swap = (list) => (list.some((r) => r.id === s.id) ? list.map((r) => (r.id === s.id ? s : r)) : list);
    rows = swap(rows);
    queued = swap(queued);
    if (selected?.id === s.id) selected = s;
  }

  // placed puts a row where its start time belongs (rows are newest first):
  // a call is recorded when it ends, so one that ran long arrives after
  // calls that started later.
  function placed(list, s) {
    const t = new Date(s.time).getTime();
    const i = list.findIndex((r) => new Date(r.time).getTime() <= t);
    return i < 0 ? [...list, s] : [...list.slice(0, i), s, ...list.slice(i)];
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

  // loadOlder fetches the page before the oldest row shown.
  async function loadOlder() {
    if (!rows.length || loadingOlder) return;
    loadingOlder = true;
    try {
      const older = await get('spans', {
        server, status, q: query, kind, ...bounds(), before_id: rows[rows.length - 1].id, limit: PAGE,
      });
      const seen = new Set(rows.map((r) => r.id));
      rows = [...rows, ...older.filter((r) => !seen.has(r.id))];
      more = older.length === PAGE;
    } catch (e) {
      error = e.message;
    } finally {
      loadingOlder = false;
    }
  }

  function flush() {
    if (!queued.length) return;
    const seen = new Set(rows.map((r) => r.id));
    rows = queued.filter((r) => !seen.has(r.id)).reduce(placed, rows).slice(0, MAX_ROWS);
    queued = [];
  }
  function togglePause() {
    if (paused) flush();
    paused = !paused;
  }

  async function refresh() {
    try {
      const [s, t] = await Promise.all([get('stats', range === '24h' ? {} : bounds()), get('tools')]);
      stats = s.range ?? s.last_24h;
      servers = t.map((x) => x.name);
    } catch {
      /* the header shows when the server is unreachable */
    }
  }
  $effect(() => {
    void [range, from, to]; // refresh at once when the range changes
    refresh();
    const t = setInterval(refresh, 5000);
    return () => clearInterval(t);
  });

  function ruleOf(r) {
    if (r.policy_action !== 'deny' && r.policy_action !== 'ask') return '';
    return r.policy_rule || 'default';
  }
</script>

<svelte:window onscroll={onScroll} />

<section class="tiles" aria-label={`Counts, ${rangeDef.tile}`}>
  {#each tiles as t}
    <button
      class="tile"
      class:on={status === t.filter}
      aria-pressed={status === t.filter}
      title={t.filter ? `Show only: ${t.label.toLowerCase()}` : 'Show all requests'}
      onclick={() => pickTile(t)}
    >
      <span class="label">{#if t.icon}<Icon kind={t.icon} />{/if}{t.key === 'total' ? `Requests, ${rangeDef.tile}` : t.label}</span>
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
  <select value={range} onchange={(e) => pickRange(e.currentTarget.value)} aria-label="Time range">
    {#each ranges as r}<option value={r.id}>{r.label}</option>{/each}
  </select>
  <span class="spacer"></span>
  <span class="conn" title={past ? 'Requests in this range, without live updates' : undefined} class:live={conn === 'open' && !paused} class:ping={pinged}>
    {#if conn === 'history'}History{:else if conn !== 'open'}Reconnecting…{:else if paused}Paused{:else}Live{/if}
  </span>
  {#if conn !== 'history'}
    <button onclick={togglePause}>
      {#if paused}Resume{#if queued.length} ({queued.length} new){/if}{:else}Pause{/if}
    </button>
  {/if}
</div>

{#if range === 'custom'}
  <div class="toolbar range-custom">
    <label class="range-field">From <input type="datetime-local" bind:value={from} max={to || undefined} /></label>
    <label class="range-field">To <input type="datetime-local" bind:value={to} min={from || undefined} /></label>
    {#if to}<button class="quiet" onclick={() => (to = '')} title="Leave the end open and follow new requests live">Until now</button>{/if}
    {#if past}<span class="range-note">History: requests in this range, without live updates.</span>
    {:else}<span class="range-note">Open-ended: new requests appear live.</span>{/if}
  </div>
{/if}

{#if badRange}
  <p class="range-note bad">“From” is after “To”: pick an earlier start.</p>
{/if}

{#if error}
  <div class="banner bad"><Icon kind="error" /><div>Cannot load requests: {error}</div></div>
{/if}

{#if loaded && rows.length === 0}
  <div class="empty">
    {#if filtered}
      <strong>No requests match these filters</strong>
      {#if past}Nothing in this range matches.{:else}New matching requests appear here as they happen.{/if}
    {:else if range !== '24h' && range !== 'all'}
      <strong>No requests in this range</strong>
      {#if past}Pick another range, or click “Until now” to follow new requests.{:else}New requests appear here as they happen.{/if}
    {:else}
      <strong>No calls yet</strong>
      Connect an agent in any of these ways, then restart it. Its calls appear here as they happen.
      <ul class="connect">
        <li><h3>Claude Code</h3><Code text="monitor hook install" /></li>
        <li><h3>MCP servers of Claude Desktop, Cursor and others</h3><Code text="monitor install --dry-run   # shows the changes; run it without --dry-run to apply" /></li>
        <li><h3>Model calls of an agent started in this shell</h3><Code text={'eval "$(monitor env)"'} /></li>
      </ul>
      The <a href="#/guide">Guide</a> explains each one.
    {/if}
  </div>
{:else if rows.length > 0}
  <div class="table-wrap" bind:this={table}>
    <table class="grid live">
      <thead>
        <tr>
          <th>Time</th>
          <th>Status</th>
          <th class="wide">Server / provider</th>
          <th>Tool / model</th>
          <th class="wide">Destination IP</th>
          <th class="wide">Rule</th>
          <th class="num wide">Duration</th>
        </tr>
      </thead>
      <tbody>
        {#each rows as r (r.id)}
          {@const dip = destIPOf(r)}
          <!-- svelte-ignore a11y_no_noninteractive_element_interactions, a11y_no_noninteractive_tabindex -->
          <tr
            class="clickable {shownStatus(r)}"
            class:sel={selected?.id === r.id}
            tabindex="0"
            onclick={() => (selected = r)}
            onkeydown={(e) => e.key === 'Enter' && (selected = r)}
          >
            <td class="time" title={new Date(r.time).toLocaleString()}>{fmtTime(r.time)}</td>
            <td><StatusBadge status={shownStatus(r)} /></td>
            <td class="wide">{#if isLLM(r)}<span class="kind-dot llm" aria-hidden="true"></span>{r.provider}{:else}{r.server}{/if}</td>
            <td class="mono target" title={targetOf(r) || r.method}>
              <span class="narrow muted">{isLLM(r) ? r.provider : r.server}</span>
              {targetOf(r) || r.method}
              {#if r.usage && r.usage.input + r.usage.cache_read + r.usage.cache_write + r.usage.output > 0}
                <span class="muted tokens">{fmtTokens(r.usage.input + r.usage.cache_read + r.usage.cache_write)} → {fmtTokens(r.usage.output)}</span>
              {/if}
              {#if r.attrs?.injection}
                <span class="inj-flag" title={`The result may contain a prompt injection (${r.attrs.injection}). Open the request for details.`}><Icon kind="injection" />injection?</span>
              {/if}
              {#if r.attrs?.taint}
                <span class="inj-flag flow-flag" title={r.attrs.taint_source}><Icon kind="key" />{isLLM(r) ? 'secret sent' : 'secret read'}</span>
              {/if}
              {#if r.attrs?.dest}
                <span class="inj-flag flow-flag" title={'Sends data to ' + r.attrs.dest.replaceAll(',', ', ').replace('?', 'an unknown destination')}><Icon kind="out" />{r.attrs.dest.split(',')[0] === '?' ? 'out' : r.attrs.dest.split(',')[0].replace(/^mcp:/, '')}{r.attrs.dest.split(',').length > 1 ? ' +' + (r.attrs.dest.split(',').length - 1) : ''}</span>
              {/if}
              {#if r.redactions}
                <span class="red-count" title={`${r.redactions} ${r.redactions === 1 ? 'value was' : 'values were'} redacted before storage. Open the request to see where.`}><Icon kind="redacted" />{r.redactions} redacted</span>
              {/if}
              {#if ruleOf(r)}<span class="narrow muted">rule {ruleOf(r)}</span>{/if}
            </td>
            <td class="mono dest-ip wide" title={dip?.title ?? ''}>
              {#if dip?.ip}{dip.ip}{#if dip.more}<span class="muted"> +{dip.more}</span>{/if}{:else if dip?.kind === 'dns'}<span class="muted">unresolved</span>{:else if dip}<span class="muted">–</span>{/if}
            </td>
            <td class="mono wide">{ruleOf(r)}</td>
            <td class="num wide">{r.status === 'blocked' ? '–' : fmtMs(r.duration_ms)}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
  <div class="more-bar">
    <span class="muted">{fmtCount(rows.length)} {rows.length === 1 ? 'request' : 'requests'} shown, newest first</span>
    {#if more}<button onclick={loadOlder} disabled={loadingOlder}>{loadingOlder ? 'Loading…' : 'Load older'}</button>{/if}
  </div>
{/if}

{#if away && !paused && queued.length}
  <button class="new-rows" onclick={showNew}>Show {fmtCount(queued.length)} new</button>
{/if}

{#if selected}
  <SpanDetail span={selected} onclose={() => (selected = null)} onselect={(s) => (selected = s)} />
{/if}
