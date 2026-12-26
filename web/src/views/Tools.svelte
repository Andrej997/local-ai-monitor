<!-- Copyright (c) 2026 Andrej Kaločanj Mohači
     SPDX-License-Identifier: AGPL-3.0-only -->
<script>
  import { get, fmtCount, fmtMs, ago } from '../lib/api.js';
  import Icon from '../lib/Icon.svelte';

  let servers = $state(null);
  let error = $state('');

  async function load() {
    try {
      servers = await get('tools');
      error = '';
    } catch (e) {
      error = e.message;
    }
  }
  $effect(() => {
    load();
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  });

  const states = {
    allowed: { icon: 'ok', label: 'Allowed' },
    conditional: { icon: 'conditional', label: 'Depends on arguments' },
    denied: { icon: 'blocked', label: 'Blocked, hidden from agent' },
    'would-deny': { icon: 'would', label: 'Would block (dry-run)' },
    ask: { icon: 'ask', label: 'Asks for your approval' },
  };
</script>

{#if error}
  <div class="banner bad"><Icon kind="error" /><div>Cannot load tools: {error}</div></div>
{/if}

{#if servers && servers.length === 0}
  <div class="empty">
    <strong>No MCP servers seen yet</strong>
    Servers and their tools appear here after a client connects through the monitor.
  </div>
{:else if servers}
  {#each servers as s (s.name)}
    <section class="card">
      <header class="card-head">
        <div>
          <h2>{s.name}</h2>
          <div class="sub">
            {#if s.server_info}{s.server_info} ·{/if}
            {#if s.remote}remote ·{/if}
            {fmtCount(s.requests)} requests · last seen {ago(s.last_seen)}
          </div>
        </div>
        <div class="chips" aria-label="Clients">
          {#each s.clients as c}<span class="chip">{c}</span>{/each}
        </div>
      </header>
      {#if !s.listed}
        <p class="note">The client has not listed this server's tools yet, so only tools that were called are shown.</p>
      {/if}
      {#if s.tools.length === 0}
        <p class="note">No tools.</p>
      {:else}
        <div style="overflow:auto">
          <table class="grid">
            <thead>
              <tr>
                <th>Tool</th>
                <th>Policy</th>
                <th class="num">Calls</th>
                <th class="num">Blocked</th>
                <th class="num">Would block</th>
                <th class="num">Errors</th>
                <th class="num">Avg time</th>
                <th>Last used</th>
              </tr>
            </thead>
            <tbody>
              {#each s.tools as t (t.name)}
                <tr>
                  <td class="mono">
                    {t.name}
                    {#if s.listed && !t.advertised}
                      <span class="tag" title="Called, but missing from the server's latest tools/list">not listed</span>
                    {/if}
                  </td>
                  <td>
                    <span class="badge"><Icon kind={states[t.state].icon} />{states[t.state].label}</span>
                    {#each t.rules as r}<span class="rule">{r}</span>{/each}
                  </td>
                  <td class="num" class:zero={!t.calls}>{fmtCount(t.calls)}</td>
                  <td class="num" class:zero={!t.blocked}>{fmtCount(t.blocked)}</td>
                  <td class="num" class:zero={!t.would_block}>{fmtCount(t.would_block)}</td>
                  <td class="num" class:zero={!t.errors}>{fmtCount(t.errors)}</td>
                  <td class="num">{t.calls > t.blocked ? fmtMs(t.avg_ms) : '–'}</td>
                  <td class="muted">{t.last_used ? ago(t.last_used) : 'never'}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>
  {/each}
{/if}
