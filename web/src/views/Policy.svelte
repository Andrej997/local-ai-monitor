<!-- Copyright (c) 2026 Andrej Kaločanj Mohači
     SPDX-License-Identifier: AGPL-3.0-only -->
<script>
  import { get, post, fmtCount, ago, fmtTime, targetOf } from '../lib/api.js';
  import Icon from '../lib/Icon.svelte';
  import SpanDetail from '../lib/SpanDetail.svelte';
  import Grants from '../lib/Grants.svelte';
  import Suggest from '../lib/Suggest.svelte';

  let p = $state(null);
  let error = $state('');

  async function load() {
    try {
      p = await get('policy');
      error = '';
      if (draft === null) draft = p.text || '';
    } catch (e) {
      error = e.message;
    }
  }
  // The policy file is hot-reloaded by the server; follow it.
  $effect(() => {
    load();
    const t = setInterval(load, 3000);
    return () => clearInterval(t);
  });

  const opText = {
    equals: 'equals',
    not_equals: 'does not equal',
    prefix: 'starts with',
    not_prefix: 'does not start with',
    contains: 'contains',
    not_contains: 'does not contain',
    regex: 'matches',
    not_regex: 'does not match',
    path_under: 'is under',
    not_path_under: 'is not under',
    contains_secret: 'contains a secret',
    not_contains_secret: 'contains no secret',
    after_injection: 'a recent result in the session looked like a prompt injection',
    not_after_injection: 'no recent result in the session looked like a prompt injection',
    tainted_by: 'the session read secrets',
    not_tainted_by: 'the session read no secrets',
    sends_out: 'it sends data off this machine',
    not_sends_out: 'it does not send data off this machine',
    host_in: 'it sends only to',
    not_host_in: 'it sends somewhere other than',
  };
  // Operators that take a count: what they test, for the rule list.
  const countText = {
    repeats: (n) => `the same call, with the same arguments, already ran ${n} times in the last 10 minutes`,
    repeats_failed: (n) => `the same call, with the same arguments, already failed ${n} times in the last 10 minutes`,
    calls_per_minute_over: (n) => `the session made more than ${n} tool calls in the last minute`,
    tokens_today_over: (n) => `more than ${n} tokens were used today`,
  };

  // Simulation: replay recorded calls through an edited copy of the policy.
  let draft = $state(null);
  let days = $state(7);
  let sim = $state(null);
  let simError = $state('');
  let simRunning = $state(false);
  let selected = $state(null);
  let edited = $derived(p && draft !== null && draft !== (p.text || ''));
  async function simulate() {
    simRunning = true;
    try {
      sim = await post('policy/simulate', { policy: draft || 'version: 1\n', days: Number(days) });
      simError = '';
    } catch (e) {
      simError = e.message;
      sim = null;
    } finally {
      simRunning = false;
    }
  }
  // "Try them below": the policy with the suggested rules goes into the draft.
  let simCard = $state(null);
  function tryDraft(text) {
    draft = text;
    sim = null;
    simCard?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
  const sections = [
    ['p-rules', 'Rules'],
    ['p-grants', 'Remembered approvals'],
    ['p-suggest', 'Suggested rules'],
    ['p-try', 'Try changes'],
  ];
  const changeText = {
    'newly-denied': 'newly denied',
    'newly-asked': 'newly asked',
    'no-longer-denied': 'no longer denied',
    'no-longer-asked': 'no longer asked',
  };
</script>

{#snippet conds(list)}
  {#each list as c, j}
    {#if j > 0}{' and '}{/if}
    {#if countText[c.op]}
      {countText[c.op](c.value)}
    {:else if c.op.endsWith('after_injection') || c.op.endsWith('tainted_by') || c.op.endsWith('sends_out')}
      {opText[c.op]}
    {:else if c.op.endsWith('host_in')}
      {opText[c.op]} <code>{c.value.split(',').join(', ')}</code>
    {:else if c.op.endsWith('contains_secret')}
      {#if c.arg}<code>{c.arg}</code>{:else}any argument{/if} {opText[c.op]}
    {:else}
      <code>{c.arg}</code> {opText[c.op] ?? c.op} <code>{c.value}</code>
    {/if}
  {/each}
{/snippet}

{#snippet hits(h, dryRun)}
  {#if h.asked}
    <div><strong>{fmtCount(h.asked)}</strong> asked · <strong>{fmtCount(h.approved)}</strong> allowed</div>
    {#if h.last}<div>last {ago(h.last)}</div>{/if}
  {:else if h.blocked || h.would_block}
    <div>
      {#if h.blocked}<strong>{fmtCount(h.blocked)}</strong> blocked{/if}
      {#if h.blocked && h.would_block} · {/if}
      {#if h.would_block}<strong>{fmtCount(h.would_block)}</strong> would block{/if}
    </div>
    {#if h.last}<div>last {ago(h.last)}</div>{/if}
  {:else if h.would_ask}
    <div><strong>{fmtCount(h.would_ask)}</strong> would ask</div>
    {#if h.last}<div>last {ago(h.last)}</div>{/if}
  {:else if h.allowed}
    <div><strong>{fmtCount(h.allowed)}</strong> allowed</div>
    {#if h.last}<div>last {ago(h.last)}</div>{/if}
  {:else}
    <div>no calls yet</div>
  {/if}
{/snippet}

{#if error}
  <div class="banner bad"><Icon kind="error" /><div>Cannot load the policy: {error}</div></div>
{/if}

{#if p}
  {#if p.invalid}
    <div class="banner bad">
      <Icon kind="blocked" />
      <div>
        <strong>The policy file is invalid, so every tool call is blocked until it is fixed.</strong>
        <div class="mono banner-detail">{p.invalid}</div>
      </div>
    </div>
  {:else if p.load_error}
    <div class="banner bad">
      <Icon kind="blocked" />
      <div>
        <strong>The last change to the policy file is invalid, so it is not in effect.</strong>
        The rules below are the previous ones. Calls through the Claude Code hook are blocked until the file is fixed.
        <div class="mono banner-detail">{p.load_error}</div>
      </div>
    </div>
  {:else if !p.exists}
    <div class="banner">
      <Icon kind="conditional" />
      <div>No policy file yet: everything is allowed and recorded. Create one with <code>monitor policy init</code>.</div>
    </div>
  {:else if p.mode === 'dry-run'}
    <div class="banner warn">
      <Icon kind="would" />
      <div>
        <strong>Dry-run mode:</strong> nothing is blocked. Calls the rules would stop are marked “Would block” or “Would ask”.
        Set <code>mode: enforce</code> when the results look right.
      </div>
    </div>
  {/if}

  <div class="policy-head">
    <p>
      This page only reads the policy. To change it, edit <code>{p.path}</code>: changes apply within a second.
    </p>
    <nav aria-label="On this page">
      {#each sections as [id, label]}<button onclick={() => document.getElementById(id)?.scrollIntoView({ behavior: 'smooth', block: 'start' })}>{label}</button>{/each}
    </nav>
  </div>

  <section class="card" id="p-rules">
    <div class="card-head">
      <div>
        <h2>Rules</h2>
        <div class="sub">Checked top to bottom; the first match wins.</div>
      </div>
      {#if p.exists}<span class="pill">Mode: {p.mode}</span>{/if}
    </div>
    <ol class="rules">
      {#if p.protection}
        <li>
          <span class="n">0</span>
          <div>
            <div class="name">
              monitor-self-protection
              <span class="badge"><Icon kind="ask" />ask</span>
              <span class="badge builtin">built in</span>
            </div>
            <div class="match">
              Asks before an agent changes the monitor itself: its files and settings, the Claude Code hooks and MCP
              configs that run it, its service, or its local API. Runs first, in dry-run mode too.
              <code>self_protection: false</code> in <code>config.yaml</code> turns it off.
            </div>
          </div>
          <div class="hits">{@render hits(p.protection_hits)}</div>
        </li>
      {/if}
      {#each p.rules as r, i (r.name + i)}
        <li>
          <span class="n">{i + 1}</span>
          <div>
            <div class="name">
              {r.name}
              {#if r.action === 'deny'}
                <span class="badge"><Icon kind={p.mode === 'dry-run' ? 'would' : 'blocked'} />deny</span>
              {:else if r.action === 'ask'}
                <span class="badge" title={p.mode === 'dry-run' ? 'Dry-run: recorded, not asked' : 'Waits for your approval'}><Icon kind="ask" />ask</span>
              {:else}
                <span class="badge"><Icon kind="ok" />allow</span>
              {/if}
            </div>
            <div class="match">
              {#each Object.entries(r.match) as [k, v]}
                <span class="chip">{k}: <span class="mono">{v}</span></span>
              {/each}
            </div>
            {#if r.after?.length}
              <div class="when">
                after
                {#each r.after as st, j}
                  {#if j > 0}then{/if}
                  {#each Object.entries(st.match) as [k, v]}
                    <span class="chip">{k}: <span class="mono">{v}</span></span>
                  {/each}
                  {#if st.when.length}({@render conds(st.when)}){/if}
                {/each}
                within {r.within}
              </div>
            {/if}
            {#if r.when.length}
              <div class="when">
                when
                {@render conds(r.when)}
              </div>
            {/if}
          </div>
          <div class="hits">{@render hits(r.hits)}</div>
        </li>
      {/each}
      <li class="default">
        <span class="n"></span>
        <div>
          <div class="name">
            Default
            <span class="badge"><Icon kind={p.default === 'deny' ? 'blocked' : p.default === 'ask' ? 'ask' : 'ok'} />{p.default}</span>
          </div>
          <div class="match">Applies when no rule matches.</div>
        </div>
        <div class="hits">{@render hits(p.default_hits)}</div>
      </li>
    </ol>
  </section>

  <div id="p-grants"><Grants /></div>

  <div id="p-suggest"><Suggest ontry={tryDraft} onselect={(s) => (selected = s)} /></div>

  <section class="card sim" id="p-try" bind:this={simCard}>
    <div class="card-head"><h2>Try changes on recorded calls</h2></div>
    <div class="sim-body">
    <p class="muted">
      Edit a copy of the policy and replay the recorded calls through it, to see what it would block or ask about
      before you put it in effect. Copy the text into the policy file when it looks right.
    </p>
    <textarea bind:value={draft} spellcheck="false" aria-label="Draft policy"></textarea>
    <div class="sim-bar">
      <label>Replay the last
        <select bind:value={days} aria-label="Days">
          <option value={1}>day</option>
          <option value={7}>7 days</option>
          <option value={30}>30 days</option>
        </select>
      </label>
      <button class="primary" onclick={simulate} disabled={simRunning}>{simRunning ? 'Replaying…' : 'Simulate'}</button>
      {#if edited}<button onclick={() => (draft = p.text || '')}>Reset to the file</button>{/if}
      {#if edited}<span class="muted">Edited, not saved.</span>{/if}
    </div>
    {#if simError}
      <div class="banner bad"><Icon kind="error" /><div>{simError}</div></div>
    {:else if sim}
      {@const r = sim.report}
      <p>
        Replayed <strong>{fmtCount(r.calls)}</strong> calls of the last {sim.days} {sim.days === 1 ? 'day' : 'days'}{#if r.more}
          (the oldest ones only: there are more){/if}: {fmtCount(r.allow)} allowed, {fmtCount(r.deny)} denied,
        {fmtCount(r.ask)} asked{#if r.unknown}, {fmtCount(r.unknown)} unknown{/if}.
      </p>
      <div class="sim-tiles">
        <div class="sim-tile"><div class="value">{fmtCount(r.newly_denied)}</div><div class="label">newly denied</div></div>
        <div class="sim-tile"><div class="value">{fmtCount(r.newly_asked)}</div><div class="label">newly asked</div></div>
        <div class="sim-tile"><div class="value">{fmtCount(r.no_longer_denied)}</div><div class="label">no longer denied</div></div>
        <div class="sim-tile"><div class="value">{fmtCount(r.no_longer_asked)}</div><div class="label">no longer asked</div></div>
        <div class="sim-tile" title="Calls a rule would decide by their arguments, which were not stored (capture.tools is off, or the content was cut)."><div class="value">{fmtCount(r.unknown)}</div><div class="label">unknown: no arguments</div></div>
      </div>
      <table class="grid">
        <thead><tr><th>Rule</th><th>Action</th><th class="num">Calls</th><th class="num">Unknown</th></tr></thead>
        <tbody>
          {#each r.rules as rc}
            <tr><td class="mono">{rc.name}{#if rc.builtin} <span class="muted">(built in)</span>{/if}</td><td>{rc.action}</td><td class="num">{fmtCount(rc.hits)}</td><td class="num">{rc.unknown ? fmtCount(rc.unknown) : ''}</td></tr>
          {/each}
          <tr><td class="muted">default</td><td></td><td class="num">{fmtCount(r.default_hits)}</td><td></td></tr>
        </tbody>
      </table>
      {#if sim.examples.length}
        <h3 class="sub-h">Calls that would be handled differently, newest first</h3>
        <table class="grid">
          <thead><tr><th>Time</th><th>Change</th><th>Server</th><th>Tool / model</th><th>Then</th><th>Now</th></tr></thead>
          <tbody>
            {#each sim.examples as e}
              <!-- svelte-ignore a11y_no_noninteractive_element_interactions, a11y_no_noninteractive_tabindex -->
              <tr class="clickable" tabindex="0" onclick={() => (selected = e.span)} onkeydown={(ev) => ev.key === 'Enter' && (selected = e.span)}>
                <td class="time">{fmtTime(e.span.time)}</td>
                <td>{changeText[e.change] ?? e.change}</td>
                <td>{e.span.server || e.span.provider}</td>
                <td class="mono">{targetOf(e.span)}</td>
                <td>{e.was.action}{#if e.was.rule} <span class="muted mono">({e.was.rule})</span>{/if}</td>
                <td>{e.now.action}{#if e.now.rule} <span class="muted mono">({e.now.rule})</span>{/if}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      {:else if r.calls}
        <p class="muted">No call would be handled differently.</p>
      {/if}
      {#if r.mode === 'dry-run'}
        <p class="hint">This draft is in dry-run mode: in effect, its denies would only be recorded.</p>
      {/if}
    {/if}
    </div>
  </section>
{/if}

{#if selected}
  <SpanDetail span={selected} onclose={() => (selected = null)} onselect={(s) => (selected = s)} />
{/if}
