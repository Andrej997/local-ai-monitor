<!-- Copyright (c) 2026 Andrej Kaločanj Mohači
     SPDX-License-Identifier: AGPL-3.0-only -->
<script>
  // A code block with copy buttons. "shell": one button per command line,
  // which copies the command without its trailing "# comment" (zsh does not
  // accept comments typed at the prompt). "file": one button for the whole
  // text, comments included (YAML to paste into a file).
  import CopyButton from './CopyButton.svelte';

  let { text, kind = 'shell' } = $props();

  // Splits "cmd   # note" into the command and the comment.
  function split(line) {
    const m = line.match(/^(.*?\S)(\s+#\s.*)$/);
    return m ? [m[1], m[2]] : [line, ''];
  }
  let lines = $derived(text.split('\n').map(split));
</script>

{#if kind === 'file'}
  <div class="code file">
    <pre>{text}</pre>
    <CopyButton value={text} label="Copy" />
  </div>
{:else}
  <div class="code shell">
    <pre>{#each lines as [cmd, note]}<span class="line"><span class="cmd-text">{cmd}<span class="note">{note}</span></span><CopyButton value={cmd} label="Copy command" /></span>{/each}</pre>
  </div>
{/if}
