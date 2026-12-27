<!-- Copyright (c) 2026 Andrej Kaločanj Mohači
     SPDX-License-Identifier: AGPL-3.0-only -->
<script>
  import { fmtTime } from './api.js';
  import Redacted from './Redacted.svelte';

  // files: [{file, added, removed, changes: [{span_id, time, tool, status, applied, kind, hunks, exact, truncated, note}]}]
  // onopen(span_id): open the call; single: one call's changes, no per-call header.
  let { files, onopen = null, single = false } = $props();

  const statusText = { blocked: 'blocked, not applied', error: 'failed, not applied' };
  const notApplied = (c) => statusText[c.status] ?? 'not run (asked in Claude Code, no result)';
  const kindText = { create: 'new file', write: 'whole file written', notebook: 'notebook cell' };
  const lineClass = (l) => (l[0] === '+' ? 'add' : l[0] === '-' ? 'del' : 'ctx');
</script>

<div class="diff-files">
  {#each files as f (f.file)}
    <details class="diff-file" open>
      <summary>
        <span class="mono diff-path" title={f.file}><bdi>{f.file}</bdi></span>
        <span class="diff-count"><span class="add-n">+{f.added}</span> <span class="del-n">−{f.removed}</span></span>
      </summary>
      {#each f.changes as c}
        {#if !single}
          <div class="diff-call" class:not-applied={!c.applied}>
            <span class="muted">{fmtTime(c.time)}</span>
            {#if onopen}<button class="link mono" onclick={() => onopen(c.span_id)}>{c.tool}</button>{:else}<span class="mono">{c.tool}</span>{/if}
            {#if kindText[c.kind]}<span class="chip">{kindText[c.kind]}</span>{/if}
            {#if !c.applied}<span class="chip warn">{notApplied(c)}</span>{/if}
          </div>
        {:else if !c.applied}
          <p class="note">{notApplied(c)}: this is what the agent tried to change.</p>
        {/if}
        {#if c.note || c.truncated || !c.exact}
          <p class="note diff-note">
            {[c.note, c.truncated ? 'the captured text was cut short (capture.max_bytes), so this diff is incomplete' : '',
              !c.exact && c.kind === 'edit' ? 'line numbers unknown: rebuilt from the arguments' : ''].filter(Boolean).join('; ')}
          </p>
        {/if}
        {#each c.hunks as h}
          <pre class="diff" class:not-applied={!c.applied}>{#if h.old_start}<span class="hunk">@@ -{h.old_start},{h.old_lines} +{h.new_start},{h.new_lines} @@</span>{/if}{#each h.lines as l, i}{#if i > 0 || h.old_start}{'\n'}{/if}<span class={lineClass(l)}><Redacted text={l} /></span>{/each}</pre>
        {/each}
      {/each}
    </details>
  {/each}
</div>
