<!-- Copyright (c) 2026 Andrej Kaločanj Mohači
     SPDX-License-Identifier: AGPL-3.0-only -->
<script>
  // A text shown while its control is hovered or has keyboard focus (the
  // title attribute shows nothing on focus). Escape or using the control hides it. The control is
  // the child; it gets the tooltip's id, for aria-describedby.
  let { text, children } = $props();
  const id = $props.id();
  let hovered = $state(false);
  let focused = $state(false);
  let open = $derived(hovered || focused);

  const close = () => (hovered = focused = false);
</script>

<svelte:window onkeydown={(e) => e.key === 'Escape' && close()} />

<!-- svelte-ignore a11y_no_static_element_interactions, a11y_click_events_have_key_events -->
<span
  class="tooltip-wrap"
  onpointerenter={(e) => e.pointerType === 'mouse' && (hovered = true)}
  onpointerleave={() => (hovered = false)}
  onfocusin={(e) => (focused = e.target.matches(':focus-visible'))}
  onfocusout={() => (focused = false)}
  onclick={close}
>
  {@render children(id)}
  <span class="tooltip" class:open {id} role="tooltip">{text}</span>
</span>
