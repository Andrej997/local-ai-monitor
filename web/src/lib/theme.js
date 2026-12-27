// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Day/night theme, set on <html> for CSS light-dark(). Day unless night was
// chosen with the header switch; the choice is kept in localStorage.
const KEY = 'monitor-theme';

export function storedTheme() {
  try {
    const t = localStorage.getItem(KEY);
    return t === 'light' || t === 'dark' ? t : null;
  } catch {
    return null;
  }
}

export function applyTheme(t) {
  document.documentElement.dataset.theme = t ?? 'light';
}

// effectiveTheme is what is shown now: the stored choice, or day.
export function effectiveTheme() {
  return storedTheme() ?? 'light';
}

export function setTheme(t) {
  try {
    localStorage.setItem(KEY, t);
  } catch {
    /* private mode: the choice lasts for this page only */
  }
  applyTheme(t);
}
