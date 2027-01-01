<!-- Copyright (c) 2026 Andrej Kaločanj Mohači
     SPDX-License-Identifier: AGPL-3.0-only -->
<script>
  import Icon from './Icon.svelte';

  let { status } = $props();

  const meta = {
    ok: { icon: 'ok', label: 'OK' },
    blocked: { icon: 'blocked', label: 'Blocked' },
    'would-block': { icon: 'would', label: 'Would block' },
    'would-ask': { icon: 'would', label: 'Would ask' },
    error: { icon: 'error', label: 'Error' },
    'not-run': { icon: 'ask', label: 'Not run' },
  };
  let m = $derived(meta[status] ?? { icon: '', label: status });
</script>

<span class="badge"><Icon kind={m.icon} />{m.label}</span>
