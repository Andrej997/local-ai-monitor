<!-- Copyright (c) 2026 Andrej Kaločanj Mohači
     SPDX-License-Identifier: AGPL-3.0-only -->
<script>
  // Back to top: a floating button once the page is scrolled down a screen.
  let scrolled = $state(false);
  $effect(() => {
    const on = () => (scrolled = scrollY > Math.min(600, innerHeight * 0.75));
    on();
    addEventListener('scroll', on, { passive: true });
    return () => removeEventListener('scroll', on);
  });
  function toTop() {
    const smooth = !matchMedia('(prefers-reduced-motion: reduce)').matches;
    scrollTo({ top: 0, behavior: smooth ? 'smooth' : 'auto' });
  }
  import Live from './views/Live.svelte';
  import Tools from './views/Tools.svelte';
  import Policy from './views/Policy.svelte';
  import Paths from './views/Paths.svelte';
  import Guide from './views/Guide.svelte';
  import Icon from './lib/Icon.svelte';
  import Tooltip from './lib/Tooltip.svelte';
  import Approvals from './lib/Approvals.svelte';
  import { get, post, setToken, setInfo } from './lib/api.js';
  import { effectiveTheme, setTheme } from './lib/theme.js';

  let theme = $state(effectiveTheme());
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

  // Where Claude Code calls under an ask rule are answered: in Claude Code's
  // own prompt, or by the monitor (this UI, a desktop notification and the
  // paired Telegram bot). Shown once a bot is paired, or while "web" is on.
  let askBusy = $state(false);
  let askNote = $state('');
  let askNoteTimer;
  let askIn = $derived(status?.info?.hook_ask === 'web' ? 'web' : 'claude');
  let showAsk = $derived(!!status && (!!status.telegram || status.info?.hook_ask === 'web'));
  let dryRun = $derived(!status?.policy_invalid && status?.policy_mode === 'dry-run');
  const dryRunNote = 'In dry-run, only monitor self-protection asks.';
  // name: the option itself; place: how it reads after "Approve".
  let askOptions = $derived([
    { mode: 'claude', icon: 'terminal', name: 'Claude Code', place: 'in Claude Code' },
    status?.telegram
      ? { mode: 'web', icon: 'phone', name: 'Phone & web', place: 'on phone & web' }
      : { mode: 'web', icon: 'screen', name: 'Web UI', place: 'in the web UI' },
  ]);
  async function setAsk({ mode, place }) {
    if (askBusy || askIn === mode) return;
    askBusy = true;
    try {
      const r = await post('settings/approvals', { ask: mode });
      showNote([`Claude Code calls are now approved ${place}, from the next call.`, r.note, dryRun && dryRunNote].filter(Boolean).join(' '));
      await loadStatus();
    } catch (e) {
      showNote('Could not switch: ' + e.message);
    } finally {
      askBusy = false;
    }
  }
  function showNote(text) {
    askNote = text;
    clearTimeout(askNoteTimer);
    askNoteTimer = setTimeout(() => (askNote = ''), 8000);
  }

  let themeLabel = $derived(theme === 'dark' ? 'Switch to day mode' : 'Switch to night mode');
  let policyState = $derived(
    !status ? null
      : status.policy_invalid
        ? { icon: 'blocked', label: 'Policy invalid', bad: true, tip: 'The policy file is invalid, so every call is blocked until it is fixed. Open Policy to see the error.' }
        : status.policy_error
        ? { icon: 'blocked', label: 'Policy error', bad: true, tip: 'The last change to the policy file is invalid. Calls through the Claude Code hook are blocked until it is fixed; the rest still follow the previous policy.' }
        : !status.policy_exists
        ? { icon: 'conditional', label: 'No policy', tip: `There is no policy file, so calls are allowed and recorded.${status.info.self_protection ? ' Only monitor self-protection asks.' : ''}` }
        : dryRun
          ? { icon: 'would', label: 'Dry-run', tip: `Nothing is blocked: calls your rules would stop are only recorded. ${dryRunNote}` }
          : { icon: 'ok', label: 'Enforced', tip: 'The policy is enforced: your rules block calls or ask before they run.' },
  );
  // What is stored of each call, for the lock.
  let capture = $derived.by(() => {
    if (!status) return null;
    const i = status.info;
    if (!status.capture_content) {
      return { icon: 'not-stored', label: 'Content not stored', tip: `Content not stored: only a hash of the arguments. Requests are kept for ${i.retention}.` };
    }
    const what = i.capture_tools && i.capture_prompts ? 'Tool content and prompts' : i.capture_tools ? 'Tool content' : 'Prompts';
    const langs = i.redact_categories ? ` Redaction languages: ${(i.redact_languages || []).join(', ')}.` : '';
    const off = i.capture_prompts ? '' : ' Prompts are not stored.';
    return { icon: 'redacted', label: `${what} stored, redacted`, prompts: i.capture_prompts,
      tip: `${what} stored, redacted.${off}${langs} At most ${Math.round(i.max_content_bytes / 1024)} KB per field, kept for ${i.retention}.` };
  });
</script>

<header class="top">
  <!-- The lockup from docs/brand/logo.svg (as on the landing page), inline so
       its colors follow the theme switch, not only the system setting. -->
  <div class="brand">
    <svg class="logo" height="40" viewBox="0 0 291 64" role="img" aria-label="local-ai-monitor">
      <rect class="logo-tile" width="64" height="64" rx="14" />
      <rect class="logo-a" x="12" y="12" width="28" height="10" rx="5" />
      <rect class="logo-b" x="22" y="27" width="24" height="10" rx="5" />
      <rect class="logo-c" x="34" y="42" width="18" height="10" rx="5" />
      <path class="logo-word" d="M88.5 40.8Q87.41 40.8 86.6 40.37Q85.78 39.93 85.33 39.14Q84.87 38.35 84.87 37.28V26.11H80.68V24.25H86.91V37.28Q86.91 38.05 87.35 38.49Q87.78 38.94 88.5 38.94H92.47V40.8ZM99.95 40.98Q98.45 40.98 97.37 40.41Q96.28 39.84 95.68 38.77Q95.08 37.69 95.08 36.22V32.91Q95.08 31.41 95.68 30.35Q96.28 29.28 97.37 28.71Q98.45 28.15 99.95 28.15Q101.45 28.15 102.53 28.71Q103.62 29.28 104.22 30.35Q104.82 31.41 104.82 32.88V36.22Q104.82 37.69 104.22 38.77Q103.62 39.84 102.53 40.41Q101.45 40.98 99.95 40.98ZM99.95 39.16Q101.29 39.16 102.04 38.42Q102.78 37.67 102.78 36.22V32.91Q102.78 31.46 102.04 30.71Q101.29 29.96 99.95 29.96Q98.63 29.96 97.88 30.71Q97.12 31.46 97.12 32.91V36.22Q97.12 37.67 97.88 38.42Q98.63 39.16 99.95 39.16ZM113.19 41.02Q111.69 41.02 110.57 40.46Q109.45 39.89 108.84 38.81Q108.22 37.74 108.22 36.26V32.86Q108.22 31.37 108.84 30.3Q109.45 29.23 110.57 28.67Q111.69 28.1 113.19 28.1Q115.34 28.1 116.66 29.26Q117.97 30.41 118.04 32.41H116Q115.93 31.21 115.2 30.56Q114.46 29.91 113.19 29.91Q111.85 29.91 111.06 30.67Q110.26 31.43 110.26 32.84V36.26Q110.26 37.67 111.06 38.44Q111.85 39.21 113.19 39.21Q114.46 39.21 115.2 38.55Q115.93 37.89 116 36.72H118.04Q117.97 38.71 116.66 39.87Q115.34 41.02 113.19 41.02ZM125.16 41.02Q123.19 41.02 122.05 40.01Q120.92 39.01 120.92 37.28Q120.92 35.54 122.05 34.54Q123.19 33.54 125.11 33.54H128.97V32.29Q128.97 31.14 128.28 30.52Q127.58 29.89 126.31 29.89Q125.2 29.89 124.46 30.36Q123.71 30.82 123.59 31.61H121.55Q121.76 30.01 123.07 29.05Q124.39 28.1 126.36 28.1Q128.51 28.1 129.76 29.21Q131.01 30.32 131.01 32.23V40.8H129.01V38.42H128.67L129.01 38.08Q129.01 39.44 127.96 40.23Q126.9 41.02 125.16 41.02ZM125.66 39.41Q127.11 39.41 128.04 38.69Q128.97 37.96 128.97 36.83V35.06H125.16Q124.14 35.06 123.55 35.63Q122.96 36.19 122.96 37.17Q122.96 38.21 123.67 38.81Q124.39 39.41 125.66 39.41ZM141.1 40.8Q140.01 40.8 139.19 40.37Q138.38 39.93 137.92 39.14Q137.47 38.35 137.47 37.28V26.11H133.27V24.25H139.51V37.28Q139.51 38.05 139.94 38.49Q140.37 38.94 141.1 38.94H145.06V40.8ZM148.92 34.22V32.41H156.17V34.22ZM164.6 41.02Q162.63 41.02 161.5 40.01Q160.37 39.01 160.37 37.28Q160.37 35.54 161.5 34.54Q162.63 33.54 164.56 33.54H168.41V32.29Q168.41 31.14 167.72 30.52Q167.03 29.89 165.76 29.89Q164.65 29.89 163.9 30.36Q163.15 30.82 163.04 31.61H161Q161.2 30.01 162.52 29.05Q163.83 28.1 165.81 28.1Q167.96 28.1 169.21 29.21Q170.45 30.32 170.45 32.23V40.8H168.46V38.42H168.12L168.46 38.08Q168.46 39.44 167.4 40.23Q166.35 41.02 164.6 41.02ZM165.1 39.41Q166.55 39.41 167.48 38.69Q168.41 37.96 168.41 36.83V35.06H164.6Q163.58 35.06 162.99 35.63Q162.41 36.19 162.41 37.17Q162.41 38.21 163.12 38.81Q163.83 39.41 165.1 39.41ZM173.97 40.8V38.94H178.39V30.19H174.53V28.33H180.43V38.94H184.62V40.8ZM179.18 26.08Q178.43 26.08 178 25.7Q177.57 25.31 177.57 24.65Q177.57 23.97 178 23.58Q178.43 23.18 179.18 23.18Q179.93 23.18 180.36 23.58Q180.79 23.97 180.79 24.65Q180.79 25.31 180.36 25.7Q179.93 26.08 179.18 26.08ZM188.36 34.22V32.41H195.62V34.22ZM199.52 40.8V28.33H201.83V30.01H202.3L201.92 30.41Q201.92 29.37 202.51 28.74Q203.1 28.1 204.03 28.1Q205.03 28.1 205.58 28.92Q206.14 29.73 206.14 31.12L205.64 30.01H206.41L206.11 30.41Q206.11 29.37 206.7 28.74Q207.29 28.1 208.27 28.1Q209.42 28.1 210.1 28.96Q210.78 29.82 210.78 31.3V40.8H208.29V31.41Q208.29 30.8 208.02 30.45Q207.75 30.1 207.22 30.1Q206.73 30.1 206.44 30.44Q206.16 30.78 206.16 31.41V40.8H204.12V31.41Q204.12 30.78 203.85 30.44Q203.57 30.1 203.05 30.1Q202.53 30.1 202.27 30.44Q202.01 30.78 202.01 31.41V40.8ZM218.29 41Q216.7 41 215.53 40.4Q214.37 39.8 213.72 38.7Q213.07 37.6 213.07 36.1V33.02Q213.07 31.52 213.72 30.42Q214.37 29.32 215.53 28.72Q216.7 28.12 218.29 28.12Q219.9 28.12 221.05 28.72Q222.21 29.32 222.86 30.42Q223.5 31.52 223.5 33V36.1Q223.5 37.6 222.86 38.7Q222.21 39.8 221.05 40.4Q219.9 41 218.29 41ZM218.29 38.53Q219.42 38.53 220.04 37.91Q220.67 37.28 220.67 36.1V33.02Q220.67 31.82 220.04 31.21Q219.42 30.59 218.29 30.59Q217.18 30.59 216.54 31.21Q215.91 31.82 215.91 33.02V36.1Q215.91 37.28 216.54 37.91Q217.18 38.53 218.29 38.53ZM226.38 40.8V28.33H229.15V30.71H229.92L229.15 31.37Q229.15 29.82 230.04 28.96Q230.94 28.1 232.5 28.1Q234.34 28.1 235.44 29.32Q236.54 30.55 236.54 32.61V40.8H233.7V32.91Q233.7 31.77 233.11 31.16Q232.52 30.55 231.46 30.55Q230.42 30.55 229.81 31.18Q229.21 31.82 229.21 33V40.8ZM239.51 40.8V38.21H243.86V30.89H240.07V28.33H246.58V38.21H250.43V40.8ZM244.99 26.24Q244.13 26.24 243.63 25.8Q243.13 25.36 243.13 24.61Q243.13 23.86 243.63 23.42Q244.13 22.98 244.99 22.98Q245.85 22.98 246.35 23.42Q246.85 23.86 246.85 24.61Q246.85 25.36 246.35 25.8Q245.85 26.24 244.99 26.24ZM259.09 40.8Q257.3 40.8 256.29 39.8Q255.28 38.8 255.28 37.06V30.89H251.91V28.33H255.28V24.81H258.14V28.33H262.92V30.89H258.14V37.06Q258.14 38.23 259.3 38.23H262.7V40.8ZM270.88 41Q269.29 41 268.13 40.4Q266.96 39.8 266.31 38.7Q265.67 37.6 265.67 36.1V33.02Q265.67 31.52 266.31 30.42Q266.96 29.32 268.13 28.72Q269.29 28.12 270.88 28.12Q272.49 28.12 273.65 28.72Q274.8 29.32 275.45 30.42Q276.1 31.52 276.1 33V36.1Q276.1 37.6 275.45 38.7Q274.8 39.8 273.65 40.4Q272.49 41 270.88 41ZM270.88 38.53Q272.01 38.53 272.64 37.91Q273.26 37.28 273.26 36.1V33.02Q273.26 31.82 272.64 31.21Q272.01 30.59 270.88 30.59Q269.77 30.59 269.14 31.21Q268.5 31.82 268.5 33.02V36.1Q268.5 37.28 269.14 37.91Q269.77 38.53 270.88 38.53ZM279.36 40.8V28.33H282.04V30.71H282.74L281.9 32.16Q281.9 30.14 282.81 29.12Q283.71 28.1 285.48 28.1Q287.5 28.1 288.65 29.35Q289.81 30.59 289.81 32.79V33.7H286.84V33Q286.84 31.8 286.22 31.14Q285.59 30.48 284.51 30.48Q283.4 30.48 282.79 31.14Q282.19 31.8 282.19 33V40.8Z" />
    </svg>
  </div>
  <nav aria-label="Views">
    {#each tabs as t}
      <a href={'#/' + t.id} class:active={route === t.id} aria-current={route === t.id ? 'page' : undefined}>{t.label}</a>
    {/each}
  </nav>
  <div class="meta">
    {#if showAsk}
      <div class="ask-switch" role="group" aria-label="Approve in">
        {#each askOptions as o (o.mode)}
          <Tooltip text={`Approve ${o.place}.${dryRun ? ' ' + dryRunNote : ''}`}>
            {#snippet children(tip)}
              <!-- aria-disabled, not disabled: a disabled button would drop the keyboard focus. -->
              <button
                class:on={askIn === o.mode}
                aria-pressed={askIn === o.mode}
                aria-label={o.name}
                aria-describedby={tip}
                aria-disabled={askBusy}
                onclick={() => setAsk(o)}
              ><Icon kind={o.icon} size={16} /><span class="ask-name">{o.name}</span></button>
            {/snippet}
          </Tooltip>
        {/each}
      </div>
    {/if}
    {#if unreachable}
      <Tooltip text="This page cannot reach monitor serve. Start it, or check monitor service status.">
        {#snippet children(tip)}
          <button class="pill bad" aria-describedby={tip} onclick={loadStatus}><Icon kind="error" />Not connected</button>
        {/snippet}
      </Tooltip>
    {:else if status}
      <Tooltip text={policyState.tip}>
        {#snippet children(tip)}
          <a class="pill" class:bad={policyState.bad} href="#/policy" aria-describedby={tip}><Icon kind={policyState.icon} />{policyState.label}</a>
        {/snippet}
      </Tooltip>
      <Tooltip text={capture.tip}>
        {#snippet children(tip)}
          <a class="pill icons" href="#/guide" aria-label={capture.label} aria-describedby={tip}>
            <Icon kind={capture.icon} size={16} />{#if capture.prompts}<Icon kind="prompts" size={16} />{/if}
          </a>
        {/snippet}
      </Tooltip>
      {#if status.info.otlp_endpoint}
        <Tooltip text={`Spans are exported to ${status.info.otlp_endpoint}. Captured content is never exported.`}>
          {#snippet children(tip)}
            <a class="pill icons" href="#/guide" aria-label="OpenTelemetry export is on" aria-describedby={tip}><Icon kind="out" size={16} /></a>
          {/snippet}
        </Tooltip>
      {/if}
    {/if}
    <Tooltip text={themeLabel}>
      {#snippet children()}
        <button class="theme-switch" onclick={toggleTheme} aria-label={themeLabel}>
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
      {/snippet}
    </Tooltip>
  </div>
</header>
<!-- Always in the page, so screen readers announce a text put into it. -->
<div class="toast" class:show={askNote} role="status">{askNote}</div>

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

<button class="up" class:show={scrolled} onclick={toTop} aria-label="Back to top" title="Back to top">
  <svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2.5"
    stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 19V5M5 12l7-7 7 7" /></svg>
</button>
