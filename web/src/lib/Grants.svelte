<!-- Copyright (c) 2026 Andrej Kaločanj Mohači
     SPDX-License-Identifier: AGPL-3.0-only -->
<script>
  import Icon from './Icon.svelte';
  import { get, post, fmtTime } from './api.js';

  // Remembered approvals (GET /api/v1/grants): calls under an ask rule that
  // go through without asking until a grant ends or is revoked.
  let list = $state([]);
  let error = $state('');
  let busy = $state({});

  async function load() {
    try {
      list = await get('grants');
      error = '';
    } catch (e) {
      error = e.message;
    }
  }
  $effect(() => {
    load();
    const t = setInterval(load, 3000);
    return () => clearInterval(t);
  });

  async function revoke(g) {
    busy = { ...busy, [g.id]: true };
    try {
      await post('grants/' + encodeURIComponent(g.id) + '/revoke', {});
    } catch (e) {
      error = e.message;
    } finally {
      const { [g.id]: _, ...rest } = busy;
      busy = rest;
      load();
    }
  }

  let active = $derived(list.filter((g) => g.state === 'active'));
  let ended = $derived(list.filter((g) => g.state !== 'active'));

  const call = (g) => (g.kind === 'llm' ? `${g.provider} ${g.model}` : g.kind === 'resource' ? `${g.server} › ${g.resource}` : `${g.server} › ${g.tool}`);
  const until = (t) => {
    const d = new Date(t);
    return d.toDateString() === new Date().toDateString() ? fmtTime(t) : d.toLocaleString();
  };
</script>

<section class="card grants">
  <div class="card-head"><h2>Remembered approvals</h2></div>
  <div class="sim-body">
  <p class="muted">
    Calls under an <strong>ask</strong> rule that you chose not to be asked about again, for a session or a few hours
    (at most 24). They never override a deny rule, and the self-protection is always asked one call at a time.
  </p>
  {#if error}<p class="explain blocked"><Icon kind="error" /> {error}</p>{/if}
  {#if active.length}
    <table class="grid">
      <thead><tr><th>Rule</th><th>Call</th><th>Scope</th><th>Until</th><th>Used</th><th></th></tr></thead>
      <tbody>
        {#each active as g (g.id)}
          <tr>
            <td class="mono">{g.rule}</td>
            <td class="mono">{call(g)}</td>
            <td>
              {g.session ? 'this session' : 'all sessions'}{#if g.path}, under <span class="mono">{g.path}</span>{/if}
              <span class="muted">· {{ terminal: 'from the terminal', telegram: 'from the phone' }[g.source] ?? 'from the web UI'}</span>
            </td>
            <td class="time">{until(g.expires)}</td>
            <td class="tnum">{g.uses}×{#if g.last_used} <span class="muted">(last {fmtTime(g.last_used)})</span>{/if}</td>
            <td><button disabled={!!busy[g.id]} onclick={() => revoke(g)}>Revoke</button></td>
          </tr>
        {/each}
      </tbody>
    </table>
  {:else}
    <p class="muted">None active. Choose "Allow for this session" or "Allow for…" when a call asks for approval, or
      "Don't ask again…" in the details of a call that asked in Claude Code.</p>
  {/if}
  {#if ended.length}
    <details>
      <summary class="muted">Ended in the last 24 hours ({ended.length})</summary>
      <table class="grid">
        <tbody>
          {#each ended as g (g.id)}
            <tr class="muted">
              <td class="mono">{g.rule}</td>
              <td class="mono">{call(g)}</td>
              <td>{g.state}</td>
              <td class="time">{until(g.revoked || g.expires)}</td>
              <td class="tnum">{g.uses}×</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </details>
  {/if}
  </div>
</section>
