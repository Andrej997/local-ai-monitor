// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Small client for the monitor's API. Everything is GET except deciding a
// call that awaits approval, which needs the token from /api/v1/status.

let token = '';
export function setToken(t) {
  token = t || '';
}

// Static install information from /api/v1/status (set by the header).
let info = {};
export function setInfo(i) {
  info = i || {};
}
export function infoOf() {
  return info;
}

export async function post(path, body) {
  const res = await fetch(new URL('/api/v1/' + path, location.origin), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Monitor-Token': token },
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `${res.status} ${res.statusText}`);
  return data;
}

// pretty formats captured content: JSON is indented, other text is kept.
export function pretty(s) {
  if (!s) return '';
  try {
    return JSON.stringify(JSON.parse(s), null, 2);
  } catch {
    return s;
  }
}

export async function get(path, params = {}) {
  const url = new URL('/api/v1/' + path, location.origin);
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') url.searchParams.set(k, v);
  }
  const res = await fetch(url);
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.error || `${res.status} ${res.statusText}`);
  }
  return res.json();
}

// getChanged is get for a response the server tags with an ETag: given the
// tag of the copy the caller has, it returns null when nothing changed, or
// { data, tag } with the new copy.
export async function getChanged(path, tag = '') {
  const url = new URL('/api/v1/' + path, location.origin);
  const res = await fetch(url, { headers: tag ? { 'If-None-Match': tag } : {}, cache: 'no-store' });
  if (res.status === 304) return null;
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.error || `${res.status} ${res.statusText}`);
  }
  return { data: await res.json(), tag: res.headers.get('ETag') || '' };
}

// stream calls onSpan for each new request, onUpdate when a request it
// already sent changed (a tool call completed, its destination was
// resolved), and onState('open' | 'reconnecting'). It returns a function
// that closes the stream.
export function stream(params, onSpan, onState, onUpdate) {
  const url = new URL('/api/v1/stream', location.origin);
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') url.searchParams.set(k, v);
  }
  const es = new EventSource(url);
  es.addEventListener('span', (e) => onSpan(JSON.parse(e.data)));
  if (onUpdate) es.addEventListener('update', (e) => onUpdate(JSON.parse(e.data)));
  es.onopen = () => onState('open');
  es.onerror = () => onState('reconnecting');
  return () => es.close();
}

const plain = new Intl.NumberFormat(undefined);
const compact = new Intl.NumberFormat(undefined, { notation: 'compact', maximumFractionDigits: 1 });

export function fmtCount(n) {
  if (n === undefined || n === null) return '–';
  return n >= 10000 ? compact.format(n) : plain.format(n);
}

export function fmtMs(ms) {
  if (ms === undefined || ms === null) return '–';
  // A no-break space keeps the number and its unit on one line.
  if (ms < 1) return '<1\u00a0ms';
  if (ms < 1000) return `${Math.round(ms)}\u00a0ms`;
  return `${(ms / 1000).toFixed(ms < 10000 ? 1 : 0)}\u00a0s`;
}

export function fmtTime(t) {
  const d = new Date(t);
  const now = new Date();
  const time = d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
  if (d.toDateString() === now.toDateString()) return time;
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }) + ' ' + time;
}

export function ago(t) {
  const s = Math.max(0, (Date.now() - new Date(t).getTime()) / 1000);
  if (s < 10) return 'just now';
  if (s < 60) return `${Math.floor(s)} s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return new Date(t).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

export function fmtTokens(n) {
  if (!n) return '0';
  return n >= 1000 ? compact.format(n) : plain.format(n);
}

// Short label for what a span targets: tool, resource, model or method.
export function targetOf(s) {
  return s.tool || s.resource || s.model || '';
}

// shownStatus: a call handed to Claude Code's own prompt that never
// reported a result did not run. In dry-run an ask rule is only recorded, so
// the call went through without asking.
export function shownStatus(s) {
  if (s.attrs?.approval === 'asked_in_claude') return 'not-run';
  if (s.status === 'ok' && s.policy_action === 'ask' && !s.policy_enforced) return 'would-ask';
  return s.status;
}

// redactionsOf counts the "[REDACTED:kind]" marks per kind in captured texts.
export function redactionsOf(...texts) {
  const by = {};
  for (const t of texts) {
    for (const m of (t || '').matchAll(/\[REDACTED:([a-z-]+)\]/g)) by[m[1]] = (by[m[1]] || 0) + 1;
  }
  return by;
}

// destIPOf: where a call went, as an IP address. LLM calls carry the
// address of the proxy's own connection (dest_ip); tool calls the answer
// of a lookup the monitor made after the call ran (dest_ip_dns,
// "host=ip ip;host2="). Returns null when the call sent nothing out.
export function destIPOf(s) {
  const a = s.attrs ?? {};
  if (a.dest_ip) {
    return {
      ip: a.dest_ip, kind: 'connection', hosts: [],
      title: a.dest_ip_via === 'proxy'
        ? `${a.dest_ip}: the HTTP proxy the monitor connected through, not ${s.provider} itself`
        : `${a.dest_ip}: the address the monitor connected to for ${s.provider}`,
    };
  }
  if (!a.dest) return null;
  const named = a.dest.split(',').filter((d) => d && d !== '?' && d !== 'web-search' && !d.startsWith('mcp:'));
  if (!named.length) return null;
  if (s.status === 'blocked' || a.approval === 'asked_in_claude') {
    return { ip: '', kind: 'not-run', hosts: [], title: 'Not looked up: the call did not run, so it never reached its destination' };
  }
  if (a.dest_ip_dns === undefined) {
    return { ip: '', kind: 'pending', hosts: [], title: 'Not looked up yet (lookups run only for recent calls, while the monitor service runs)' };
  }
  const hosts = a.dest_ip_dns.split(';').filter(Boolean).map((p) => {
    const i = p.lastIndexOf('=');
    return { host: p.slice(0, i), ips: p.slice(i + 1).split(' ').filter(Boolean) };
  });
  const all = hosts.flatMap((h) => h.ips);
  const lines = hosts.map((h) => `${h.host}: ${h.ips.length ? h.ips.join(', ') : 'did not resolve'}`);
  return {
    ip: all[0] ?? '', more: Math.max(0, all.length - 1), kind: 'dns', hosts,
    title: `${lines.join('\n')}\nLooked up by the monitor after the call; the agent may have used another address of the same host.`,
  };
}

export function isLLM(s) {
  return s.kind?.startsWith('llm.');
}

export function toolCallsOf(s) {
  try {
    return JSON.parse(s.attrs?.tool_calls ?? '[]');
  } catch {
    return [];
  }
}

// editsFiles: a call that can change files (internal/changes.Edits).
export function editsFiles(s) {
  if (!s || isLLM(s)) return false;
  if (s.server === 'claude-code') return ['Write', 'Edit', 'MultiEdit', 'NotebookEdit'].includes(s.tool);
  return ['write_file', 'edit_file', 'create_file', 'str_replace', 'insert', 'apply_patch'].includes((s.tool || '').toLowerCase());
}

// ---- remembered approvals (grants) ----

// The self-protection rule cannot be remembered (internal/approval/grant.go).
export const PROTECT_RULE = 'monitor-self-protection';

// Argument names that hold paths; mirrors isPathKey in internal/approval.
const pathKeys = new Set(['path', 'paths', 'file', 'files', 'filename', 'dir', 'directory', 'folder', 'source', 'destination', 'target', 'uri', 'src', 'dest', 'cwd', 'root']);
const codeKeys = new Set(['command', 'cmd', 'script', 'code', 'commands', 'shell']);
function isPathKey(k) {
  k = k.toLowerCase();
  return pathKeys.has(k) || /(path|paths|_file|_dir|_directory)$/.test(k);
}

// grantFolder suggests the folder for an "only under this folder" grant:
// the deepest folder that holds every path in the arguments, or '' when the
// arguments carry a command or no absolute path (the server would not match).
export function grantFolder(args) {
  let v = args;
  if (typeof v === 'string') {
    try {
      v = JSON.parse(v);
    } catch {
      return '';
    }
  }
  const paths = [];
  let code = false;
  const walk = (x, key, depth) => {
    if (depth > 16 || code) return;
    if (Array.isArray(x)) x.forEach((e) => walk(e, key, depth + 1));
    else if (x && typeof x === 'object') {
      for (const [k, e] of Object.entries(x)) {
        if (codeKeys.has(k.toLowerCase()) && e !== '') code = true;
        walk(e, k, depth + 1);
      }
    } else if (typeof x === 'string' && key && isPathKey(key) && x) {
      paths.push(x.startsWith('file://') ? decodeURIComponent(x.slice(7)) : x);
    }
  };
  walk(v, '', 0);
  if (code || !paths.length || paths.some((p) => !p.startsWith('/') || p.includes('[REDACTED'))) return '';
  // A path to a file: its folder. Common prefix of all, by whole segments.
  const dirs = paths.map((p) => p.replace(/\/+$/, '').split('/').slice(0, -1));
  let common = dirs[0];
  for (const d of dirs.slice(1)) {
    let i = 0;
    while (i < common.length && i < d.length && common[i] === d[i]) i++;
    common = common.slice(0, i);
  }
  return common.join('/'); // '' for the root: the server refuses it

}

// Grant durations the UI offers; the server allows 1m to 24h.
export const GRANT_DURATIONS = [
  ['15m', '15 min'],
  ['1h', '1 hour'],
  ['8h', '8 hours'],
];
