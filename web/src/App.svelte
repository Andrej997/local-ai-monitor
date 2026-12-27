<!-- Copyright (c) 2026 Andrej Kaločanj Mohači
     SPDX-License-Identifier: AGPL-3.0-only -->
<script>
  import Live from './views/Live.svelte';
  import Tools from './views/Tools.svelte';
  import Policy from './views/Policy.svelte';
  import Paths from './views/Paths.svelte';
  import Guide from './views/Guide.svelte';
  import Icon from './lib/Icon.svelte';
  import Approvals from './lib/Approvals.svelte';
  import { get, setToken, setInfo } from './lib/api.js';
  import { effectiveTheme, setTheme, onSystemChange } from './lib/theme.js';

  let theme = $state(effectiveTheme());
  $effect(() => onSystemChange(() => (theme = effectiveTheme())));
  function toggleTheme() {
    theme = theme === 'dark' ? 'light' : 'dark';
    setTheme(theme);
  }

  const tabs = [
    { id: 'live', label: 'Live', title: 'Live requests', sub: 'Every MCP tool call and LLM request as it happens, with what the policy decided.' },
    { id: 'paths', label: 'Request paths', title: 'Request paths', sub: 'How each prompt turned into model calls and tool calls, step by step.' },
    { id: 'tools', label: 'Tools', title: 'Tools', sub: 'MCP servers, the tools they offer, and what the policy does with each one.' },
    { id: 'policy', label: 'Policy', title: 'Policy', sub: 'The rules every call is checked against, in order, and how often each one matched.' },
    { id: 'guide', label: 'Guide', title: 'Guide', sub: 'What this tool is for, how to connect an agent, and how to read what you see here.' },
  ];
  let current = $derived(tabs.find((t) => t.id === route) ?? tabs[0]);

  // Routes: #/live, #/paths, #/paths/<trace id>, #/tools, #/policy
  function parseHash() {
    const [view, ...rest] = location.hash.replace(/^#\/?/, '').split('/');
    if (!tabs.some((t) => t.id === view)) return ['live', ''];
    return [view, decodeURIComponent(rest.join('/'))];
  }

  let route = $state(parseHash()[0]);
  let param = $state(parseHash()[1]);
  $effect(() => {
    const on = () => ([route, param] = parseHash());
    addEventListener('hashchange', on);
    return () => removeEventListener('hashchange', on);
  });

  let status = $state(null);
  let unreachable = $state(false);
  async function loadStatus() {
    try {
      status = await get('status');
      setToken(status.token);
      setInfo(status.info);
      unreachable = false;
    } catch {
      unreachable = true;
    }
  }
  $effect(() => {
    loadStatus();
    const t = setInterval(loadStatus, 5000);
    return () => clearInterval(t);
  });
</script>

<header class="top">
  <div class="brand">
    <svg class="logo" width="26" height="26" viewBox="0 0 64 64" aria-hidden="true">
      <rect class="logo-tile" width="64" height="64" rx="14" />
      <rect class="logo-a" x="12" y="12" width="28" height="10" rx="5" />
      <rect class="logo-b" x="22" y="27" width="24" height="10" rx="5" />
      <rect class="logo-c" x="34" y="42" width="18" height="10" rx="5" />
    </svg>local-ai-monitor
  </div>
  <nav aria-label="Views">
    {#each tabs as t}
      <a href={'#/' + t.id} class:active={route === t.id} aria-current={route === t.id ? 'page' : undefined}>{t.label}</a>
    {/each}
  </nav>
  <div class="meta">
    <button
      class="theme-switch"
      onclick={toggleTheme}
      aria-label={theme === 'dark' ? 'Switch to day mode' : 'Switch to night mode'}
      title={theme === 'dark' ? 'Day mode' : 'Night mode'}
    >
      {#if theme === 'dark'}
        <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true">
          <circle cx="8" cy="8" r="3.2" fill="currentColor" />
          <g stroke="currentColor" stroke-width="1.5" stroke-linecap="round">
            <path d="M8 1.2v1.6M8 13.2v1.6M1.2 8h1.6M13.2 8h1.6M3.2 3.2l1.1 1.1M11.7 11.7l1.1 1.1M3.2 12.8l1.1-1.1M11.7 4.3l1.1-1.1" />
          </g>
        </svg>
      {:else}
        <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true">
          <path d="M13.6 10.1A6 6 0 0 1 5.9 2.4a6 6 0 1 0 7.7 7.7z" fill="currentColor" />
        </svg>
      {/if}
    </button>
    {#if unreachable}
      <span class="pill"><Icon kind="error" />monitor serve is not reachable</span>
    {:else if status}
      {#if status.policy_invalid}
        <a class="pill" href="#/policy"><Icon kind="blocked" />Policy invalid: all calls blocked</a>
      {:else if status.policy_mode === 'dry-run'}
        <a class="pill" href="#/policy"><Icon kind="would" />Dry-run: nothing is blocked</a>
      {:else}
        <a class="pill" href="#/policy"><Icon kind="ok" />Policy enforced</a>
      {/if}
      {#if status.capture_content}
        <a class="pill" href="#/guide" title={`Stored after redaction: ${[status.info.capture_tools && 'tool arguments and results', status.info.capture_prompts && 'prompts and model output'].filter(Boolean).join(', ')}.${status.info.redact_categories ? ` Special categories redacted (${(status.info.redact_languages || []).join(', ')}).` : ''} At most ${Math.round(status.info.max_content_bytes / 1024)} KB per field, kept for ${status.info.retention}.`}><Icon kind="redacted" />{status.info.capture_tools && status.info.capture_prompts ? 'Tools and prompts stored' : status.info.capture_tools ? 'Tool content stored' : 'Prompts stored'}, redacted</a>
      {:else}
        <span class="pill subtle" title={`Prompts and tool arguments are not stored, only a hash of the arguments. Set capture.tools (and capture.prompts) in config.yaml to store them, redacted. Requests are kept for ${status.info.retention}.`}>Content not stored</span>
      {/if}
      {#if status.info.otlp_endpoint}
        <span class="pill subtle" title={`Spans are exported to ${status.info.otlp_endpoint}. Captured content is never exported.`}>OTLP export</span>
      {/if}
    {/if}
  </div>
</header>

<main>
  {#if !(route === 'paths' && param)}
    <div class="page-head">
      <h1>{current.title}</h1>
      <p>{current.sub}</p>
    </div>
  {/if}
  <Approvals />
  {#if route === 'live'}
    <Live />
  {:else if route === 'paths'}
    <Paths traceId={param} />
  {:else if route === 'tools'}
    <Tools />
  {:else if route === 'guide'}
    <Guide />
  {:else}
    <Policy />
  {/if}
</main>
