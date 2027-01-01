<!-- Copyright (c) 2026 Andrej Kaločanj Mohači
     SPDX-License-Identifier: AGPL-3.0-only -->
<script>
  import { GRANT_DURATIONS, grantFolder } from './api.js';

  // Choices for remembering an approval. onpick({session, for, path}) is
  // called with the scope; the caller sends it (with a decision, or on its own).
  // session: the call has a session to limit the grant to.
  // args: the call's arguments (object or JSON text), for the folder option.
  let { session = true, args = null, busy = false, label = 'Allow', onpick } = $props();

  let folder = $derived(grantFolder(args));
  let underFolder = $state(false);
  let dur = $state('1h');

  function pick(scope) {
    onpick({ ...scope, path: underFolder && folder ? folder : '' });
  }
</script>

<div class="remember">
  {#if session}
    <button disabled={busy} onclick={() => pick({ session: true })} title="Until this session ends, at most 24 hours">{label} for this session</button>
  {/if}
  <span class="for">
    <button disabled={busy} onclick={() => pick({ for: dur })}>{label} for</button>
    <select bind:value={dur} disabled={busy} aria-label="How long">
      {#each GRANT_DURATIONS as [v, text]}<option value={v}>{text}</option>{/each}
    </select>
  </span>
  {#if folder}
    <label class="folder"><input type="checkbox" bind:checked={underFolder} disabled={busy} /> only under <span class="mono">{folder}</span></label>
  {/if}
</div>

<style>
  .remember {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px 10px;
  }
  .for {
    display: inline-flex;
    gap: 4px;
  }
  select {
    min-width: 92px;
  }
  .folder {
    font-size: var(--text-xs);
    display: inline-flex;
    gap: 4px;
    align-items: center;
  }
</style>
