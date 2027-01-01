<!-- Copyright (c) 2026 Andrej Kaločanj Mohači
     SPDX-License-Identifier: AGPL-3.0-only -->
<script>
  import { tick } from 'svelte';
  import Icon from './Icon.svelte';
  import Remember from './Remember.svelte';
  import CallArgs from './CallArgs.svelte';
  import { get, post, PROTECT_RULE } from './api.js';

  // Calls held by an "ask" rule, shown on every view above the content.
  // A card keeps its place once its call is settled (here, on the phone, in
  // the terminal, or by the deadline) while others still wait: if it went
  // away, the next card's buttons would move under the pointer. With nothing
  // left to decide, the settled ones shrink to one line each.
  let cards = $state([]); // { ...approval, outcome: null | {icon, text, mine} }
  let lost = $state(false); // the last request for the list failed
  let error = $state('');
  let busy = $state({}); // id → true while the decision is in flight
  let now = $state(Date.now());
  let fetchedAt = Date.now();
  const seenAt = new Map(); // id → when its card appeared
  const mine = new Map(); // id → decision made in this window
  let announce = $state('');

  const SETTLE_MS = 700; // a new card takes no click this long: it may have appeared under one
  const MINE_MS = 4000; // how long the outcome of a decision made here stays

  function outcomeOf(a) {
    const here = mine.get(a.id);
    if (here) return { icon: here === 'deny' ? 'blocked' : 'ok', mine: true, text: { approve: 'Allowed', remember: 'Allowed and remembered', deny: 'Denied' }[here] };
    const by = { telegram: ' on the phone', terminal: ' in the terminal' }[a.decided_by] ?? ' in another window';
    if (a.state === 'approved') return { icon: 'ok', text: 'Allowed' + by };
    if (a.state === 'denied') return { icon: 'blocked', text: 'Denied' + by };
    if (a.state === 'canceled') return { icon: 'conditional', text: 'Canceled by the client before an answer' };
    return { icon: 'blocked', text: 'Expired without an answer, so it was denied' };
  }

  async function load() {
    let list;
    try {
      list = await get('approvals');
    } catch {
      lost = true;
      return;
    }
    lost = false;
    fetchedAt = Date.now();
    const byId = new Map(list.map((a) => [a.id, a]));
    const said = [];
    const next = cards.map((c) => {
      const a = byId.get(c.id);
      if (c.outcome) return c;
      if (a?.state === 'pending') return { ...c, remaining_s: a.remaining_s };
      // The server keeps only the newest decisions in the list.
      const outcome = outcomeOf(a ?? c);
      if (!outcome.mine) said.push(`${title(c)}: ${outcome.text}.`);
      return { ...c, outcome, settledAt: Date.now() };
    });
    for (const a of list) {
      if (a.state !== 'pending' || next.some((c) => c.id === a.id)) continue;
      seenAt.set(a.id, Date.now());
      next.push({ ...a, outcome: null });
      said.push(`Approval needed: ${title(a)}. ${ruleText(a)} ${Math.ceil(a.remaining_s)} seconds to answer.`);
    }
    const waiting = next.some((c) => !c.outcome);
    cards = waiting ? next : next.filter((c) => !(c.outcome.mine && Date.now() - c.settledAt > MINE_MS));
    if (said.length) announce = said.join(' ');
  }
  $effect(() => {
    load();
    const poll = setInterval(load, 1000);
    const clock = setInterval(() => (now = Date.now()), 250);
    return () => {
      clearInterval(poll);
      clearInterval(clock);
    };
  });

  let pending = $derived(cards.filter((c) => !c.outcome));
  let count = $derived(pending.length);
  $effect(() => {
    const base = document.title.replace(/^\(\d+\) /, '');
    document.title = count ? `(${count}) ${base}` : base;
  });

  // remember: {session, for, path} to also remember the approval (a grant).
  async function decide(a, decision, remember = null) {
    if (locked(a)) return;
    busy = { ...busy, [a.id]: true };
    mine.set(a.id, remember ? 'remember' : decision);
    try {
      await post('approvals/' + encodeURIComponent(a.id), remember ? { decision, remember } : { decision });
      error = '';
    } catch (e) {
      mine.delete(a.id);
      error = e.message;
    } finally {
      await load();
      const { [a.id]: _, ...rest } = busy;
      busy = rest;
      // The buttons are gone: keep the keyboard focus on the card.
      await tick();
      if (document.activeElement === document.body) document.getElementById('ap-' + a.id)?.focus({ preventScroll: true });
    }
  }
  const dismiss = (id) => (cards = cards.filter((c) => c.id !== id));

  function left(a) {
    return Math.max(0, a.remaining_s - (now - fetchedAt) / 1000);
  }
  function total(a) {
    return Math.max(1, (new Date(a.expires) - new Date(a.created)) / 1000);
  }
  const locked = (a) => lost || !!busy[a.id] || left(a) <= 0 || Math.max(now, Date.now()) - seenAt.get(a.id) < SETTLE_MS;
  function fmtLeft(s) {
    s = Math.ceil(s);
    return s < 120 ? `${s} s` : `${Math.floor(s / 60)} min ${String(s % 60).padStart(2, '0')} s`;
  }
  function what(a) {
    if (a.kind === 'llm') return { verb: 'call the model', target: a.model, where: a.provider };
    if (a.kind === 'resource') return { verb: 'read', target: a.resource, where: a.server };
    // Claude Code's own tools are on the server "claude-code": said once.
    return { verb: 'run', target: a.tool, where: a.server === a.client ? '' : a.server };
  }
  function title(a) {
    const w = what(a);
    return `${a.client || 'An agent'} wants to ${w.verb} ${w.target}${w.where ? ' on ' + w.where : ''}`;
  }
  function ruleText(a) {
    return a.rule === PROTECT_RULE ? 'It looks like it would change the monitor itself.' : `Rule ${a.rule || 'default'} asks first${a.detail ? ': ' + a.detail : ''}.`;
  }

  // A bar says that calls wait while none of their cards is on screen.
  let section = $state(null);
  let onScreen = $state(true);
  $effect(() => {
    if (!section) return;
    const io = new IntersectionObserver(([e]) => (onScreen = e.isIntersecting), { rootMargin: '-90px 0px -60px 0px' });
    io.observe(section);
    return () => io.disconnect();
  });
  let soonest = $derived(count ? Math.min(...pending.map(left)) : 0);
  async function show() {
    dispatchEvent(new Event('closedetails'));
    await tick();
    const card = document.getElementById('ap-' + pending[0]?.id);
    card?.focus({ preventScroll: true });
    card?.scrollIntoView({ block: 'center' });
  }
</script>

<!-- Announced once per new call and outcome; the countdown is not in it. -->
<div class="sr-only" role="alert">{announce}</div>

{#if count && !onScreen}
  <div class="wait-bar">
    <Icon kind="ask" />
    <span><strong>{count === 1 ? '1 call waits' : `${count} calls wait`} for your approval</strong>, {count === 1 ? 'denied in' : 'the first is denied in'} <span class="tnum">{fmtLeft(soonest)}</span></span>
    <button onclick={show}>Show</button>
  </div>
{/if}

{#if cards.length}
  <section class="approvals" aria-label="Calls waiting for your approval" bind:this={section}>
    {#if lost && count}
      <div class="banner bad"><Icon kind="error" /><div>
        <strong>Connection to monitor serve lost, so these calls cannot be answered here.</strong>
        Calls without an answer are denied at their deadline.
      </div></div>
    {/if}
    {#each cards as a (a.id)}
      {@const w = what(a)}
      {@const secs = left(a)}
      <article class="approval" class:settled={a.outcome} class:compact={!count} id={'ap-' + a.id} tabindex="-1" aria-label={title(a)}>
        <div class="ap-main">
          <div class="ap-title">
            <Icon kind={a.outcome ? a.outcome.icon : 'ask'} />
            <span><strong>{a.client || 'An agent'}</strong> {a.outcome ? 'wanted' : 'wants'} to {w.verb}
              <span class="mono strong">{w.target}</span>
              {#if w.where}<span class="muted">on {w.where}</span>{/if}</span>
          </div>
          {#if count}
            <div class="ap-meta muted">
              {#if a.rule === PROTECT_RULE}
                It looks like it would change the monitor itself (<span class="mono">{a.rule}</span>).
              {:else}
                Rule <span class="mono">{a.rule || 'default'}</span> asks first.
              {/if}
              {#if a.detail && a.rule !== PROTECT_RULE}<span class="ap-why">{a.detail[0].toUpperCase() + a.detail.slice(1)}.</span>{/if}
            </div>
            {#if a.args && a.args !== '{}' && a.args !== 'null'}
              <CallArgs args={a.args} llm={a.kind === 'llm'} />
            {/if}
          {/if}
        </div>
        <div class="ap-actions">
          {#if a.outcome}
            <span class="strong">{a.outcome.text}</span>
            {#if !a.outcome.mine && !count}<button onclick={() => dismiss(a.id)}>Dismiss</button>{/if}
          {:else}
            <div class="ap-deadline" class:soon={secs < 15}>
              {#if secs > 0}<span class="muted">Denied in</span> <strong class="tnum">{fmtLeft(secs)}</strong>{:else}<strong>Time is up</strong>{/if}
              <div class="ap-bar" aria-hidden="true"><span style:width={`${(secs / total(a)) * 100}%`}></span></div>
            </div>
            <div class="ap-buttons">
              <button class="deny" disabled={locked(a)} onclick={() => decide(a, 'deny')}>Deny</button>
              <button class="allow" disabled={locked(a)} onclick={() => decide(a, 'approve')}>Allow once</button>
            </div>
            {#if a.rule && a.rule !== PROTECT_RULE}
              <Remember session={!!a.session} args={a.kind === 'llm' ? null : a.args} busy={locked(a)}
                onpick={(scope) => decide(a, 'approve', scope)} />
            {:else if a.rule === PROTECT_RULE}
              <p class="muted small">Self-protection is approved one call at a time.</p>
            {/if}
          {/if}
        </div>
      </article>
    {/each}
    {#if error}
      <p class="ap-error" role="alert"><Icon kind="error" /> Not answered: {error}</p>
    {/if}
  </section>
{/if}
