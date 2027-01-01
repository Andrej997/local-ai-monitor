<!-- Copyright (c) 2026 Andrej Kaločanj Mohači
     SPDX-License-Identifier: AGPL-3.0-only -->
<script>
  // Status icons: color is never the only signal, so each sits next to a text
  // label. The header's controls use icons alone, with a name and a tooltip.
  let { kind, size = 14 } = $props();
</script>

<svg class="icon {kind}" width={size} height={size} viewBox="0 0 16 16" aria-hidden="true">
  {#if kind === 'ok'}
    <circle cx="8" cy="8" r="7" fill="currentColor" />
    <path d="M4.6 8.3l2.2 2.2 4.6-4.8" stroke="#fff" stroke-width="1.8" fill="none" stroke-linecap="round" stroke-linejoin="round" />
  {:else if kind === 'blocked'}
    <circle cx="8" cy="8" r="6.1" fill="none" stroke="currentColor" stroke-width="2" />
    <path d="M3.7 12.3l8.6-8.6" stroke="currentColor" stroke-width="2" />
  {:else if kind === 'would'}
    <path d="M8 1.4l7 12.6H1z" fill="currentColor" stroke="currentColor" stroke-linejoin="round" />
    <path d="M8 6v3.4" stroke="#0b0b0b" stroke-width="1.6" stroke-linecap="round" />
    <circle cx="8" cy="11.7" r=".95" fill="#0b0b0b" />
  {:else if kind === 'error'}
    <circle cx="8" cy="8" r="7" fill="currentColor" />
    <path d="M8 4.3v4.4" stroke="#fff" stroke-width="1.8" stroke-linecap="round" />
    <circle cx="8" cy="11.4" r="1" fill="#fff" />
  {:else if kind === 'ask'}
    <circle cx="8" cy="8" r="7" fill="currentColor" />
    <path d="M5.9 6.1a2.2 2.2 0 1 1 3.1 2c-.6.3-1 .7-1 1.3v.4" stroke="#0b0b0b" stroke-width="1.6" fill="none" stroke-linecap="round" />
    <circle cx="8" cy="12" r=".95" fill="#0b0b0b" />
  {:else if kind === 'redacted'}
    <rect x="2.5" y="7.4" width="11" height="7.6" rx="1.8" fill="currentColor" />
    <path d="M4.9 7.6V4.9a3.1 3.1 0 0 1 6.2 0v2.7" stroke="currentColor" stroke-width="1.6" fill="none" />
  {:else if kind === 'injection'}
    <path d="M8 .9l7.1 7.1L8 15.1.9 8z" fill="currentColor" stroke="currentColor" stroke-linejoin="round" />
    <path d="M8 4.5v4.2" stroke="#fff" stroke-width="1.7" stroke-linecap="round" />
    <circle cx="8" cy="11.4" r=".95" fill="#fff" />
  {:else if kind === 'key'}
    <circle cx="5.2" cy="8" r="3.4" fill="none" stroke="currentColor" stroke-width="1.7" />
    <path d="M8.5 8h6.1M12.4 8v2.6M14.6 8v2" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" fill="none" />
  {:else if kind === 'out'}
    <path d="M9.5 2.5h4v4M13.4 2.6 7.6 8.4" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" fill="none" />
    <path d="M12 9.5v3.2a1 1 0 0 1-1 1H3.3a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1h3.2" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" fill="none" />
  {:else if kind === 'conditional'}
    <circle cx="8" cy="8" r="6.2" fill="none" stroke="currentColor" stroke-width="1.6" />
    <path d="M8 1.8a6.2 6.2 0 0 1 0 12.4z" fill="currentColor" />
  {:else if kind === 'terminal'}
    <rect x="1.3" y="2.5" width="13.4" height="11" rx="2" fill="none" stroke="currentColor" stroke-width="1.6" />
    <path d="M4.3 6l2.2 2-2.2 2M8.3 10.3h3.2" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" fill="none" />
  {:else if kind === 'phone'}
    <rect x="3.9" y="1.3" width="8.2" height="13.4" rx="2" fill="none" stroke="currentColor" stroke-width="1.6" />
    <path d="M7.2 12h1.6" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" />
  {:else if kind === 'screen'}
    <rect x="1.3" y="2.2" width="13.4" height="9" rx="1.8" fill="none" stroke="currentColor" stroke-width="1.6" />
    <path d="M8 11.4v2.3M5.2 13.9h5.6" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" />
  {:else if kind === 'not-stored'}
    <rect x="3.1" y="7.6" width="9.8" height="6.6" rx="1.6" fill="none" stroke="currentColor" stroke-width="1.6" />
    <path d="M5 7.4V4.9a3 3 0 0 1 5.7-1.3" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" fill="none" />
  {:else if kind === 'prompts'}
    <path d="M3.3 2.5h9.4a1.8 1.8 0 0 1 1.8 1.8v4.9a1.8 1.8 0 0 1-1.8 1.8H8.2l-3.4 2.8V11H3.3a1.8 1.8 0 0 1-1.8-1.8V4.3a1.8 1.8 0 0 1 1.8-1.8z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" />
  {/if}
</svg>
