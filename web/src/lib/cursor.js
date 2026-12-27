// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Custom cursor, as on the landing page: an exact dot, and a ring that trails
// it and wraps links and buttons. Over code and text fields it becomes a text
// caret; over a clickable table row the dot shrinks but the ring stays round.
// Only for a mouse: touch screens and people who prefer reduced motion or
// forced colors keep the system cursor.

const WRAP = 'a, button, select, summary, label:has(input[type=checkbox], input[type=radio])';
const ROW = 'tr.clickable, .wf-row.clickable, [role=button]';
const TEXT = 'pre, textarea, input:not([type=checkbox], [type=radio], [type=button], [type=submit])';
const SIZE = 34;
const LARGEST = 360; // wider than this (a whole tile row) the ring does not wrap

export function startCursor() {
  const ok = matchMedia('(hover: hover) and (pointer: fine) and (prefers-reduced-motion: no-preference) and (forced-colors: none)');
  const root = document.documentElement;
  const make = (cls) => {
    const e = document.createElement('div');
    e.className = cls;
    e.setAttribute('aria-hidden', 'true');
    document.body.append(e);
    return e;
  };
  const dot = make('cur-dot');
  const ring = make('cur-ring');
  let mx = 0, my = 0, frame = 0, last = 0, box = null; // box: the ring now, { x, y, w, h, r }

  const wake = () => {
    if (!frame && root.classList.contains('cur')) {
      last = performance.now();
      frame = requestAnimationFrame(tick);
    }
  };
  const hide = () => {
    root.classList.remove('cur');
    cancelAnimationFrame(frame);
    frame = 0;
    box = null;
  };

  function goal() {
    const under = document.elementFromPoint(mx, my);
    const text = under?.closest(TEXT);
    const hit = text ? null : under?.closest(WRAP);
    const row = !hit && !text && under?.closest(ROW);
    root.classList.toggle('cur-text', !!text);
    root.classList.toggle('cur-hit', !!(hit || row));
    const free = { x: mx, y: my, w: SIZE, h: SIZE, r: SIZE / 2 };
    if (!hit) return free;
    const b = hit.getBoundingClientRect();
    if (b.width > LARGEST || b.height > 160) return free;
    const pad = 5;
    const w = b.width + pad * 2, h = b.height + pad * 2;
    const r = parseFloat(getComputedStyle(hit).borderTopLeftRadius) || 8;
    // The ring leans a little towards the pointer.
    return {
      x: b.x + b.width / 2 + (mx - b.x - b.width / 2) * 0.04,
      y: b.y + b.height / 2 + (my - b.y - b.height / 2) * 0.08,
      w, h, r: Math.min(r + pad, h / 2),
    };
  }

  function tick(now) {
    const to = goal();
    const k = 1 - Math.exp(-(now - last) / 55); // same speed at 60 and 120 Hz
    last = now;
    box ??= { ...to };
    let rest = 0;
    for (const p in to) {
      box[p] += (to[p] - box[p]) * k;
      rest = Math.max(rest, Math.abs(to[p] - box[p]));
    }
    if (rest < 0.1) box = { ...to };
    dot.style.transform = `translate(${mx}px, ${my}px)`;
    ring.style.transform = `translate(${box.x - box.w / 2}px, ${box.y - box.h / 2}px)`;
    ring.style.width = box.w + 'px';
    ring.style.height = box.h + 'px';
    ring.style.borderRadius = box.r + 'px';
    frame = rest < 0.1 ? 0 : requestAnimationFrame(tick);
  }

  addEventListener('pointermove', (e) => {
    if (e.pointerType !== 'mouse' || !ok.matches) return hide();
    mx = e.clientX;
    my = e.clientY;
    root.classList.add('cur');
    wake();
  }, { passive: true });
  addEventListener('scroll', wake, { passive: true, capture: true });
  addEventListener('resize', wake);
  // A click often opens or closes the drawer under a still pointer.
  addEventListener('click', () => requestAnimationFrame(wake));
  addEventListener('pointerdown', () => root.classList.add('cur-down'));
  for (const t of ['pointerup', 'pointercancel', 'blur']) addEventListener(t, () => root.classList.remove('cur-down'));
  root.addEventListener('mouseleave', hide);
  ok.addEventListener('change', hide);
}
