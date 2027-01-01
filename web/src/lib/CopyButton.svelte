<!-- Copyright (c) 2026 Andrej Kaločanj Mohači
     SPDX-License-Identifier: AGPL-3.0-only -->
<script>
  // A button that copies a value, and says so for a moment. Tone "dark" and
  // "light" are the small one on a block; "primary" is a full button.
  let { value, label = 'Copy', tone = 'dark' } = $props();
  let copied = $state(false);
  let failed = $state(false);

  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      copied = true;
      failed = false;
    } catch {
      failed = true;
    }
    setTimeout(() => {
      copied = false;
      failed = false;
    }, 1500);
  }
</script>

{#if tone === 'primary'}
  <button type="button" class="primary" onclick={copy}>{copied ? 'Copied' : failed ? 'Select and copy' : label}</button>
{:else}
<button type="button" class="copy-btn {tone}" class:copied onclick={copy} title={label + ': ' + value} aria-label={label + ': ' + value}>
  {#if copied}
    <svg width="13" height="13" viewBox="0 0 16 16" aria-hidden="true"><path d="M3.5 8.5l3 3 6-6.5" stroke="currentColor" stroke-width="1.9" fill="none" stroke-linecap="round" stroke-linejoin="round" /></svg>
    <span>Copied</span>
  {:else}
    <svg width="13" height="13" viewBox="0 0 16 16" aria-hidden="true">
      <rect x="5.5" y="5.5" width="8" height="8.5" rx="1.6" fill="none" stroke="currentColor" stroke-width="1.5" />
      <path d="M10.5 3.5V3a1.5 1.5 0 0 0-1.5-1.5H4A1.5 1.5 0 0 0 2.5 3v5.5A1.5 1.5 0 0 0 4 10h.5" fill="none" stroke="currentColor" stroke-width="1.5" />
    </svg>
    <span>{failed ? 'Select and copy' : 'Copy'}</span>
  {/if}
</button>
{/if}
