<!-- Copyright (c) 2026 Andrej Kaločanj Mohači
     SPDX-License-Identifier: AGPL-3.0-only -->
<script>
  // The arguments of a call that waits for approval, for a quick decision:
  // the command, address or path first and as plain text, the rest as a
  // short list, and everything as JSON one click away.
  import Redacted from './Redacted.svelte';
  import { pretty } from './api.js';

  let { args, llm = false } = $props();

  const leads = [
    ['command', 'Command'], ['cmd', 'Command'], ['url', 'Address'], ['uri', 'Address'],
    ['file_path', 'File'], ['notebook_path', 'File'], ['path', 'Path'],
  ];
  const CLIP = 160;

  let fields = $derived.by(() => {
    try {
      const v = JSON.parse(args);
      return !llm && v && typeof v === 'object' && !Array.isArray(v) ? v : null;
    } catch {
      return null; // not JSON, or cut short: shown as it is
    }
  });
  let lead = $derived(fields && leads.find(([k]) => typeof fields[k] === 'string' && fields[k]));
  let rest = $derived(
    Object.entries(fields ?? {})
      .filter(([k]) => k !== lead?.[0])
      .map(([k, v]) => {
        const text = typeof v === 'string' ? v : JSON.stringify(v);
        return { k, text: text.length > CLIP ? text.slice(0, CLIP) + '…' : text, cut: text.length > CLIP };
      }),
  );
  let lines = $derived(lead ? fields[lead[0]].split('\n').length : 0);
</script>

{#if fields}
  <div class="call-args">
    {#if lead}
      <div class="ca-label muted">{lead[1]}{lines > 1 ? ` (${lines} lines)` : ''}</div>
      <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
      <pre class="args lead" tabindex={lines > 6 ? 0 : undefined}><Redacted text={fields[lead[0]]} /></pre>
    {/if}
    {#if rest.length}
      <dl>
        {#each rest as r (r.k)}
          <dt class="muted">{r.k}</dt>
          <dd><Redacted text={r.text} /></dd>
        {/each}
      </dl>
    {/if}
    {#if rest.some((r) => r.cut)}
      <details>
        <summary>Show all arguments in full</summary>
        <pre class="args"><Redacted text={pretty(args)} /></pre>
      </details>
    {/if}
  </div>
{:else}
  <div class="call-args">
    <div class="ca-label muted">{llm ? 'New messages' : 'Arguments'}</div>
    <pre class="args"><Redacted text={pretty(args)} /></pre>
  </div>
{/if}
