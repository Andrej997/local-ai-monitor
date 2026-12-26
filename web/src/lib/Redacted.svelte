<!-- Copyright (c) 2026 Andrej Kaločanj Mohači
     SPDX-License-Identifier: AGPL-3.0-only -->
<script>
  // Captured text with every "[REDACTED:kind]" mark shown as a tag.
  let { text = '' } = $props();
  const re = /\[REDACTED:([a-z-]+)\]/g;
  let parts = $derived.by(() => {
    const out = [];
    let last = 0;
    for (const m of text.matchAll(re)) {
      if (m.index > last) out.push({ t: text.slice(last, m.index) });
      out.push({ kind: m[1] });
      last = m.index + m[0].length;
    }
    if (last < text.length) out.push({ t: text.slice(last) });
    return out;
  });
</script>

{#each parts as p}{#if p.kind}<span class="red-mark" title={`Redacted before storage: ${p.kind}`}>{p.kind}</span>{:else}{p.t}{/if}{/each}
