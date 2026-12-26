// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Day/night theme. Without a stored choice the system setting applies (CSS
// light-dark()); a choice is kept in localStorage and set on <html>.
const KEY = 'monitor-theme';
const media = matchMedia('(prefers-color-scheme: dark)');

export function storedTheme() {
  try {
    const t = localStorage.getItem(KEY);
    return t === 'light' || t === 'dark' ? t : null;
  } catch {
    return null;
  }
}

export function applyTheme(t) {
  if (t) document.documentElement.dataset.theme = t;
  else delete document.documentElement.dataset.theme;
}

// effectiveTheme is what is shown now: the stored choice, or the system's.
export function effectiveTheme() {
  return storedTheme() ?? (media.matches ? 'dark' : 'light');
}

export function setTheme(t) {
  try {
    localStorage.setItem(KEY, t);
  } catch {
    /* private mode: the choice lasts for this page only */
  }
  applyTheme(t);
}

// onSystemChange calls fn when the system setting changes.
export function onSystemChange(fn) {
  media.addEventListener('change', fn);
  return () => media.removeEventListener('change', fn);
}
