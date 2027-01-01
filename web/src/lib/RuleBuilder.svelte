<!-- Copyright (c) 2026 Andrej Kaločanj Mohači
     SPDX-License-Identifier: AGPL-3.0-only -->
<script>
  // "Create a rule from this call": builds the YAML of a rule that matches
  // the call, and previews on the recorded calls what it would catch. Rules
  // are changed in the policy file, never from the UI: this only writes the
  // text to paste there.
  import { post, isLLM, fmtTime, targetOf, infoOf } from './api.js';
  import Icon from './Icon.svelte';
  import CopyButton from './CopyButton.svelte';

  // args: the call's captured (redacted) arguments as an object, or null.
  let { span, args = null } = $props();

  const llm = isLLM(span);
  const resource = !llm && !!span.resource;
  const policyPath = infoOf().policy_path || 'policy.yaml';

  // A stopped call starts as the next milder step, for this call only: a rule
  // for the whole tool would switch off for every call what just stopped it.
  const stopped = span.policy_action === 'deny' || span.policy_action === 'ask';
  let action = $state(span.policy_action === 'deny' ? 'ask' : stopped ? 'allow' : 'deny');
  const scopes = llm
    ? [
        { id: 'model', label: `the model ${span.model}` },
        { id: 'provider', label: `every model of ${span.provider}` },
      ]
    : resource
      ? [
          { id: 'resource', label: 'this resource' },
          { id: 'server', label: `everything on ${span.server}` },
        ]
      : [
          { id: 'tool', label: `${span.tool} on ${span.server}` },
          { id: 'tool-any', label: `${span.tool} on any server` },
          { id: 'server', label: `every tool of ${span.server}` },
        ];
  let scope = $state(scopes[0].id);

  // Arguments the rule can test: top-level values that are text or numbers.
  const argNames = args && typeof args === 'object' && !Array.isArray(args)
    ? Object.keys(args).filter((k) => ['string', 'number', 'boolean'].includes(typeof args[k]))
    : [];
  let useCond = $state(stopped && argNames.length > 0);
  const telling = ['command', 'url', 'file_path', 'notebook_path', 'path'].find((k) => argNames.includes(k));
  let arg = $state(telling ?? argNames[0] ?? '');
  let wide = $derived(stopped && action === 'allow' && (!useCond || scope !== scopes[0].id));
  const looksLikePath = (v) => typeof v === 'string' && /^(~|\/|[A-Za-z]:\\|file:\/\/)/.test(v);
  let op = $state('');
  let value = $state('');
  // A new argument picks a sensible test and value.
  $effect(() => {
    const v = args?.[arg];
    if (looksLikePath(v)) {
      op = 'path_under';
      value = String(v).replace(/^file:\/\//, '').replace(/\/[^/]*$/, '') || '/';
    } else {
      op = 'prefix';
      value = String(v ?? '').split('\n')[0].slice(0, 80);
    }
  });
  const ops = [
    ['equals', 'equals'],
    ['prefix', 'starts with'],
    ['contains', 'contains'],
    ['path_under', 'is a path under'],
    ['not_path_under', 'is a path not under'],
    ['regex', 'matches the regex'],
    ['contains_secret', 'contains a secret'],
  ];
  let redactedValue = $derived(useCond && /\[REDACTED:/.test(value));

  const slug = (s) => String(s || 'call').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40);
  let name = $state('');
  let nameTouched = $state(false);
  $effect(() => {
    if (nameTouched) return;
    const what = scope === 'server' ? span.server : scope === 'provider' ? span.provider : targetOf(span);
    name = `${action}-${slug(what)}${useCond && arg ? '-' + slug(arg) : ''}`;
  });

  const q = (v) => JSON.stringify(String(v)); // a JSON string is a valid YAML scalar
  const plainName = (v) => (/^[A-Za-z0-9][A-Za-z0-9_.\-]*$/.test(v) ? v : q(v));
  let match = $derived.by(() => {
    switch (scope) {
      case 'model': return { provider: span.provider, model: span.model };
      case 'provider': return { provider: span.provider };
      case 'resource': return { server: span.server, resource: span.resource };
      case 'tool': return { server: span.server, tool: span.tool };
      case 'tool-any': return { tool: span.tool };
      default: return { server: span.server };
    }
  });
  let yaml = $derived.by(() => {
    const m = Object.entries(match).map(([k, v]) => `${k}: ${q(v)}`).join(', ');
    let out = `  - name: ${plainName(name || 'new-rule')}\n    match: { ${m} }\n`;
    if (useCond && !llm && !resource && arg) {
      out += op === 'contains_secret'
        ? `    when: { arg: ${q(arg)}, contains_secret: true }\n`
        : `    when: { arg: ${q(arg)}, ${op}: ${q(value)} }\n`;
    }
    return out + `    action: ${action}\n`;
  });

  // Preview on the recorded calls, a moment after the last change.
  let preview = $state(null);
  let previewError = $state('');
  let loading = $state(false);
  $effect(() => {
    const rule = yaml;
    loading = true;
    const t = setTimeout(async () => {
      try {
        const r = await post('policy/simulate', { add_rule: rule, days: 7 });
        if (rule !== yaml) return;
        preview = r;
        previewError = '';
      } catch (e) {
        previewError = e.message;
        preview = null;
      } finally {
        loading = false;
      }
    }, 350);
    return () => clearTimeout(t);
  });
  let hits = $derived(preview?.report.rules.find((r) => r.name === preview.rule) ?? null);
  let changed = $derived(preview ? preview.examples.filter((e) => e.was.action !== e.now.action).length : 0);

  const verb = { deny: 'blocked', ask: 'asked about', allow: 'allowed' };
</script>

<div class="rb">
  <div class="rb-row">
    <span class="rb-label">Action</span>
    <div class="segmented" role="group" aria-label="Action">
      {#each ['deny', 'ask', 'allow'] as a}
        <button class:on={action === a} aria-pressed={action === a} onclick={() => (action = a)}>{a}</button>
      {/each}
    </div>
  </div>
  <div class="rb-row">
    <span class="rb-label">Match</span>
    <div class="rb-options">
      {#each scopes as s}
        <label><input type="radio" bind:group={scope} value={s.id} /> {s.label}</label>
      {/each}
    </div>
  </div>
  {#if !llm && !resource}
    <div class="rb-row">
      <span class="rb-label">Only when</span>
      {#if argNames.length}
        <div class="rb-options">
          <label><input type="checkbox" bind:checked={useCond} /> an argument matches</label>
          {#if useCond}
            <div class="rb-cond">
              <select bind:value={arg} aria-label="Argument">
                {#each argNames as a}<option value={a}>{a}</option>{/each}
              </select>
              <select bind:value={op} aria-label="Test">
                {#each ops as [id, label]}<option value={id}>{label}</option>{/each}
              </select>
              {#if op !== 'contains_secret'}
                <input class="mono" bind:value aria-label="Value" />
              {/if}
            </div>
            {#if redactedValue}
              <p class="note"><Icon kind="redacted" /> The value was redacted before storage: put the real value in the rule.</p>
            {/if}
          {/if}
        </div>
      {:else}
        <span class="muted">The arguments were not stored (capture.tools is off), so the rule can match only by name.</span>
      {/if}
    </div>
  {/if}
  <div class="rb-row">
    <span class="rb-label">Name</span>
    <input class="mono" bind:value={name} oninput={() => (nameTouched = true)} aria-label="Rule name" />
  </div>

  {#if wide}
    <div class="banner warn"><Icon kind="would" /><div>
      This allows {useCond ? 'matching calls of more tools' : `every call to ${scopes.find((s) => s.id === scope).label}`}, also when <span class="mono">{span.policy_rule || 'the default'}</span> would stop it.
    </div></div>
  {/if}
  <pre class="content rb-yaml">{yaml}</pre>
  <div class="rb-actions">
    <CopyButton value={yaml} label="Copy rule" tone="primary" />
    <span class="muted">Paste it under <code>rules:</code> in <code>{policyPath}</code>, above the rules it should win over: the first match wins.</span>
  </div>

  <div class="rb-preview" aria-live="polite">
    {#if previewError}
      <p class="note">Cannot preview: {previewError}</p>
    {:else if preview && hits}
      <p>
        {#if loading}<span class="muted">Updating…</span>{/if}
        In the last 7 days this rule would have {verb[action]}
        <strong>{hits.hits} {hits.hits === 1 ? 'call' : 'calls'}</strong>{#if hits.unknown}, and maybe
          <strong>{hits.unknown}</strong> more whose arguments were not stored{/if}.
        {#if changed}<strong>{changed}</strong> of the newest {preview.examples.length} were handled differently then.{/if}
      </p>
      {#if preview.examples.length}
        <ul class="rb-examples">
          {#each preview.examples.slice(0, 6) as e}
            <li>
              <span class="muted tnum">{fmtTime(e.span.time)}</span>
              <span class="mono">{e.span.server || e.span.provider} › {targetOf(e.span)}</span>
              <span class="muted">{e.was.action} → {e.now.action}</span>
            </li>
          {/each}
        </ul>
      {/if}
      {#if preview.report.mode === 'dry-run'}
        <p class="note">The policy is in dry-run mode: in effect, this rule would only record.</p>
      {/if}
    {:else}
      <p class="muted">Checking the recorded calls…</p>
    {/if}
  </div>
</div>
