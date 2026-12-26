<!-- Copyright (c) 2026 Andrej Kaločanj Mohači
     SPDX-License-Identifier: AGPL-3.0-only -->
<script>
  import { get, fmtCount, ago } from '../lib/api.js';
  import Icon from '../lib/Icon.svelte';

  let p = $state(null);
  let error = $state('');

  async function load() {
    try {
      p = await get('policy');
      error = '';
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
  };
</script>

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
  {:else}
    <div>no hits</div>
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
        <div class="mono" style="margin-top:4px">{p.invalid}</div>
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
        <strong>Dry-run mode:</strong> nothing is blocked. Calls the rules would block are marked “Would block”.
        Set <code>mode: enforce</code> when the results look right.
      </div>
    </div>
  {/if}

  <div class="policy-head">
    <span class="pill">Mode: {p.mode}</span>
    <span class="pill">Default: {p.default}</span>
    <span class="path mono">{p.path}</span>
  </div>

  <section class="card">
    <ol class="rules">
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
            {#if r.when.length}
              <div class="when">
                when
                {#each r.when as c, j}
                  {#if j > 0}and{/if}
                  {#if c.op.endsWith('contains_secret')}
                    {#if c.arg}<code>{c.arg}</code>{:else}any argument{/if} {opText[c.op]}
                  {:else}
                    <code>{c.arg}</code> {opText[c.op] ?? c.op} <code>{c.value}</code>
                  {/if}
                {/each}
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
  <p class="hint">
    Rules are checked top to bottom; the first match wins. Edit <code>{p.path}</code>: changes apply within a second.
  </p>
{/if}
