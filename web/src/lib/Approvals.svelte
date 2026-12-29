<!-- Copyright (c) 2026 Andrej Kaločanj Mohači
     SPDX-License-Identifier: AGPL-3.0-only -->
<script>
  import Icon from './Icon.svelte';
  import Remember from './Remember.svelte';
  import { get, post, pretty, PROTECT_RULE } from './api.js';

  // Calls held by an "ask" rule. Shown on every view, above the content,
  // until they are decided or expire.
  let items = $state([]);
  let error = $state('');
  let busy = $state({}); // id → 'approve' | 'deny' while the request is in flight
  let done = $state({}); // id → decision made here, shown until the list drops it
  let now = $state(Date.now());
  let fetchedAt = Date.now();

  async function load() {
    try {
      const list = await get('approvals');
      items = list.filter((a) => a.state === 'pending');
      fetchedAt = Date.now();
      error = '';
    } catch (e) {
      error = e.message;
    }
  }
  $effect(() => {
    load();
    const poll = setInterval(load, 1000);
    const tick = setInterval(() => (now = Date.now()), 250);
    return () => {
      clearInterval(poll);
      clearInterval(tick);
    };
  });

  let pending = $derived(items.filter((a) => !done[a.id]));
  $effect(() => {
    const base = document.title.replace(/^\(\d+\) /, '');
    document.title = pending.length ? `(${pending.length}) ${base}` : base;
  });

  // remember: {session, for, path} to also remember the approval (a grant).
  async function decide(a, decision, remember = null) {
    busy = { ...busy, [a.id]: decision };
    try {
      await post('approvals/' + encodeURIComponent(a.id), remember ? { decision, remember } : { decision });
      done = { ...done, [a.id]: remember ? 'remember' : decision };
    } catch (e) {
      error = e.message;
    } finally {
      const { [a.id]: _, ...rest } = busy;
      busy = rest;
      load();
    }
  }

  function left(a) {
    return Math.max(0, a.remaining_s - (now - fetchedAt) / 1000);
  }
  function total(a) {
    return Math.max(1, (new Date(a.expires) - new Date(a.created)) / 1000);
  }
  function what(a) {
    if (a.kind === 'llm') return { verb: 'call the model', target: a.model, where: a.provider };
    if (a.kind === 'resource') return { verb: 'read', target: a.resource, where: a.server };
    return { verb: 'run', target: a.tool, where: a.server };
  }
</script>

{#if items.length || error}
  <section class="approvals" aria-label="Calls waiting for your approval" aria-live="polite">
    {#if error && !items.length}
      <div class="banner bad"><Icon kind="error" /><div>Cannot load approval requests: {error}</div></div>
    {/if}
    {#each items as a (a.id)}
      {@const w = what(a)}
      {@const secs = left(a)}
      <article class="approval" class:settled={done[a.id]}>
        <div class="ap-main">
          <div class="ap-title">
            <Icon kind="ask" />
            <span><strong>{a.client || 'An agent'}</strong> wants to {w.verb}
              <span class="mono strong">{w.target}</span>
              {#if w.where}<span class="muted">on {w.where}</span>{/if}</span>
          </div>
          <div class="ap-meta muted">
            Rule <span class="mono">{a.rule || 'default'}</span> asks for your approval.
            {#if !done[a.id]}
              No answer in <strong class="tnum">{Math.ceil(secs)} s</strong> means deny.
            {/if}
          </div>
          {#if a.args && a.args !== '{}' && a.args !== 'null'}
            <details open>
              <summary>{a.kind === 'llm' ? 'New messages' : 'Arguments'} <span class="muted">(secrets redacted, not kept after you decide)</span></summary>
              <pre class="args">{pretty(a.args)}</pre>
            </details>
          {/if}
          {#if !done[a.id]}
            <div class="ap-bar" aria-hidden="true"><span style:width={`${(secs / total(a)) * 100}%`}></span></div>
          {/if}
        </div>
        <div class="ap-actions">
          {#if done[a.id]}
            <span class="badge"><Icon kind={done[a.id] === 'deny' ? 'blocked' : 'ok'} />{{ approve: 'Allowed', remember: 'Allowed and remembered', deny: 'Denied' }[done[a.id]]}</span>
          {:else}
            <div class="ap-buttons">
              <button class="deny" disabled={!!busy[a.id]} onclick={() => decide(a, 'deny')}>Deny</button>
              <button class="allow" disabled={!!busy[a.id]} onclick={() => decide(a, 'approve')}>Allow once</button>
            </div>
            {#if a.rule && a.rule !== PROTECT_RULE}
              <Remember session={!!a.session} args={a.kind === 'llm' ? null : a.args} busy={!!busy[a.id]}
                onpick={(scope) => decide(a, 'approve', scope)} />
            {:else if a.rule === PROTECT_RULE}
              <p class="muted small">Self-protection is approved one call at a time.</p>
            {/if}
          {/if}
        </div>
      </article>
    {/each}
    {#if error && items.length}
      <p class="ap-error"><Icon kind="error" /> {error}</p>
    {/if}
  </section>
{/if}
