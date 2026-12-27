// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

import { mount } from 'svelte';
import './app.css';
import App from './App.svelte';
import { applyTheme, storedTheme } from './lib/theme.js';
import { startCursor } from './lib/cursor.js';

applyTheme(storedTheme());
mount(App, { target: document.getElementById('app') });
startCursor();
