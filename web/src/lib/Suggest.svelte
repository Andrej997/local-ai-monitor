<!-- Copyright (c) 2026 Andrej Kaločanj Mohači
     SPDX-License-Identifier: AGPL-3.0-only -->
<script>
  import Icon from './Icon.svelte';
  import { get, fmtCount, fmtTime, targetOf } from './api.js';

  // Learning mode (GET /api/v1/policy/suggest): rules proposed from what
  // the agents did. Nothing is written here: the rules are copied, tried
  // in the simulation below, or added with "monitor policy suggest --write".
  let { ontry = () => {}, onselect = () => {} } = $props();

  const groups = [
    { id: 'hosts', label: 'Hosts' },
    { id: 'writes', label: 'Folders written' },
    { id: 'tools', label: 'MCP and connector tools' },
    { id: 'models', label: 'Models' },
  ];
  let days = $state(7);
  let picked = $state({ hosts: true, writes: true, tools: true, models: true });
  let res = $state(null);
  let error = $state('');
  let running = $state(false);
  let copied = $state(false);
  let open = $state({});

  let only = $derived(groups.filter((g) => picked[g.id]).map((g) => g.id));
  let command = $derived(
    'monitor policy suggest --write' +
      (only.length < groups.length ? ' --only ' + only.join(',') : '') +
      (Number(days) !== 7 ? ' --days ' + days : ''),
  );

  async function learn() {
    if (!only.length) return;
    running = true;
    copied = false;
    try {
      res = await get('policy/suggest', { days: String(days), only: only.join(',') });
      error = '';
    } catch (e) {
      error = e.message;
      res = null;
    } finally {
      running = false;
    }
  }

  async function copy(text) {
    try {
      await navigator.clipboard.writeText(text);
      copied = true;
      setTimeout(() => (copied = false), 1500);
    } catch {
      copied = false;
    }
  }
  const calls = (n) => (n === 1 ? '1 call' : `${fmtCount(n)} calls`);
</script>

<section class="card suggest">
  <div class="card-head"><h3>Suggest rules from what the agents did</h3></div>
  <div class="sim-body">
    <p class="muted">
      Learns from the recorded calls which hosts got data, which folders got files, which tools of each MCP server
      and connector and which models were used, and proposes rules that ask before anything else. They go after your
      rules, so yours still win. Nothing is saved here.
    </p>
    <div class="sim-bar">
      {#each groups as g}
        <label class="check"><input type="checkbox" bind:checked={picked[g.id]} /> {g.label}</label>
      {/each}
    </div>
    <div class="sim-bar">
      <label>Learn from the last
        <select bind:value={days} aria-label="Days to learn from">
          <option value={1}>day</option>
          <option value={7}>7 days</option>
          <option value={14}>14 days</option>
          <option value={30}>30 days</option>
        </select>
      </label>
      <button class="primary" onclick={learn} disabled={running || !only.length}>{running ? 'Learning…' : 'Suggest rules'}</button>
    </div>

    {#if error}
      <div class="banner bad"><Icon kind="error" /><div>{error}</div></div>
    {:else if res}
      {@const r = res.report}
      <p>
        Learned from <strong>{fmtCount(r.calls)}</strong> calls of the last {res.days} {res.days === 1 ? 'day' : 'days'}{#if r.more}
          (the oldest ones only: there are more){/if}.
        {#if res.simulation}
          With these rules, <strong>{fmtCount(res.simulation.asks)}</strong> of them would have asked first.
        {/if}
      </p>
      {#each r.notes as n}<p class="hint">{n}</p>{/each}

      {#each r.suggestions as s (s.id)}
        <div class="sg">
          <div class="sg-head">
            <strong>{s.title}</strong>
            <span class="muted">· would have asked about {calls(s.asks)}</span>
          </div>
          <div class="muted">{s.why}</div>
          {#if s.evidence?.length}
            <div class="sg-chips">
              {#each open[s.id] ? s.evidence : s.evidence.slice(0, 12) as e}
                <span class="chip" title={calls(e.calls)}><span class="mono">{e.value}</span> <span class="muted">{fmtCount(e.calls)}</span></span>
              {/each}
              {#if s.evidence.length > 12 && !open[s.id]}
                <button class="link" onclick={() => (open = { ...open, [s.id]: true })}>+{s.evidence.length - 12} more</button>
              {/if}
            </div>
          {/if}
          {#if s.note}<div class="hint">{s.note}</div>{/if}
        </div>
      {/each}

      {#if r.suggestions.length}
        <pre class="sg-yaml">{res.yaml}</pre>
        <div class="sim-bar">
          <button class="primary" onclick={() => copy(res.yaml)}>{copied ? 'Copied' : 'Copy rules'}</button>
          {#if res.policy_after}
            <button onclick={() => ontry(res.policy_after)}>Try them below with your policy</button>
          {/if}
        </div>
        {#if res.policy_after_error}<p class="hint">{res.policy_after_error}</p>{/if}
        <p class="hint">
          To add them to the policy file, run <code>{command}</code> in a terminal (a backup of the file is kept),
          or paste them at the end of the <code>rules:</code> list.
        </p>

        {#if res.examples.length}
          <h3 class="sub-h">Recorded calls these rules would have asked about, newest first</h3>
          <table class="grid">
            <thead><tr><th>Time</th><th>Server</th><th>Tool / model</th><th>Rule</th></tr></thead>
            <tbody>
              {#each res.examples as e}
                <!-- svelte-ignore a11y_no_noninteractive_element_interactions, a11y_no_noninteractive_tabindex -->
                <tr class="clickable" tabindex="0" onclick={() => onselect(e.span)} onkeydown={(ev) => ev.key === 'Enter' && onselect(e.span)}>
                  <td class="time">{fmtTime(e.span.time)}</td>
                  <td>{e.span.server || e.span.provider}</td>
                  <td class="mono">{targetOf(e.span)}</td>
                  <td class="mono">{e.now.rule}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        {/if}
      {/if}
    {/if}
  </div>
</section>
