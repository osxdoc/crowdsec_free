/* CrowdSec self-hosted console – no build step, no external dependencies. */

const state = {
  user: null,
  csrf: null,
  session: null,
  route: 'dashboard',
  range: '24h',
  cache: {},
  hash: '',
  filters: { alerts: {}, decisions: {}, blocklist: {} },
};

let viewController = new AbortController();

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[ch]));
}

function fmtDate(iso) {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(lang, {
    year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit',
  });
}

function relTime(iso) {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  const seconds = Math.max(0, Math.round((Date.now() - date.getTime()) / 1000));
  if (seconds < 60) return t('{0}s ago', seconds);
  if (seconds < 3600) return t('{0}m ago', Math.round(seconds / 60));
  if (seconds < 86400) return t('{0}h ago', Math.round(seconds / 3600));
  return t('{0}d ago', Math.round(seconds / 86400));
}

/* ---------------- api ---------------- */

async function api(path, options = {}) {
  const init = { credentials: 'same-origin', headers: { Accept: 'application/json' },
    signal: !options.method || options.method === 'GET' ? viewController.signal : undefined, ...options };

  if (init.body !== undefined && typeof init.body !== 'string') {
    init.body = JSON.stringify(init.body);
    init.headers['Content-Type'] = 'application/json';
  }

  if (init.method && init.method !== 'GET') {
    init.headers['X-CSRF-Token'] = state.csrf || '';
  }

  const response = await fetch(path, init);
  const text = await response.text();
  init.signal?.throwIfAborted();
  let payload = null;

  if (text) {
    try { payload = JSON.parse(text); } catch { payload = text; }
  }

  // A rejected login has its own reason and no session to end.
  if (response.status === 401 && path !== '/api/login') {
    showLogin();
    throw new Error(t('Your session has ended. Sign in again.'));
  }

  if (!response.ok) {
    const message = (payload && payload.message) || response.statusText;
    throw new Error(message);
  }

  return payload;
}

/* ---------------- ui helpers ---------------- */

function toast(message, kind = '', action = null) {
  const el = document.createElement('div');
  el.className = `toast ${kind}`;
  el.textContent = message;
  const modal = $('#modal-root dialog[open] .modal-body');
  if (modal) el.setAttribute('role', kind === 'error' ? 'alert' : 'status');
  const region = modal || $('#toasts');
  const existing = $$('.toast', region);
  if (existing.length >= 3) existing[0].remove();
  const dismiss = document.createElement('button');
  dismiss.className = 'close';
  dismiss.type = 'button';
  dismiss.setAttribute('aria-label', t('Dismiss notification'));
  dismiss.textContent = '×';
  el.appendChild(dismiss);
  region.appendChild(el);

  const remove = () => {
    if (el.isConnected === false) return;
    const reduce = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    if (!el.animate || reduce) { el.remove(); return; }
    el.animate(
      [{ opacity: 1, transform: 'none' }, { opacity: 0, transform: 'translateY(6px) scale(0.98)' }],
      { duration: 160, easing: 'cubic-bezier(0.23, 1, 0.32, 1)' },
    ).onfinish = () => el.remove();
  };
  if (action) {
    el.classList.add('has-action');
    const button = document.createElement('button');
    button.className = 'toast-action';
    button.type = 'button';
    button.textContent = action.label;
    button.addEventListener('click', () => { action.onClick(); remove(); });
    el.appendChild(button);
  }

  let timer = setTimeout(remove, action ? 10000 : 5000);
  dismiss.addEventListener('click', remove);
  // Keep a toast on screen while it is being read or dismissed.
  el.addEventListener('mouseenter', () => { clearTimeout(timer); });
  el.addEventListener('mouseleave', () => { timer = setTimeout(remove, 2500); });
}

let modalReturnFocus = null;

function openModal(title, bodyHtml, onMount) {
  const root = $('#modal-root');
  if (!$('dialog', root)) modalReturnFocus = document.activeElement;
  $('dialog', root)?.close();
  root.innerHTML = `
      <dialog class="modal" aria-labelledby="modal-title">
        <div class="modal-head">
          <h3 id="modal-title">${esc(title)}</h3>
          <button class="close" id="modal-close" aria-label="${t('Close')}">×</button>
        </div>
        <div class="modal-body">${bodyHtml}</div>
      </dialog>`;

  $('#modal-close').addEventListener('click', closeModal);
  const dialog = $('dialog', root);
  dialog.addEventListener('click', (event) => {
    const rect = dialog.getBoundingClientRect();
    if (event.target === dialog && (event.clientX < rect.left || event.clientX > rect.right ||
        event.clientY < rect.top || event.clientY > rect.bottom)) closeModal();
  });
  dialog.addEventListener('cancel', (event) => { event.preventDefault(); closeModal(); });

  if (onMount) onMount(root);
  dialog.showModal();
  document.body?.classList.add('modal-open');
  enhanceTables(root);
}

function closeModal() {
  $('#modal-root dialog')?.close();
  $('#modal-root').innerHTML = '';
  document.body?.classList.remove('modal-open');
  if (modalReturnFocus?.isConnected) modalReturnFocus.focus();
  modalReturnFocus = null;
}

function fmtDuration(value) {
  if (!value) return '—';

  if (value === '0s' || value === '0') return t('permanent');
  if (value.startsWith('-')) return t('expired');

  const match = /^(?:(\d+)h)?(?:(\d+)m)?(?:([\d.]+)s)?$/.exec(value);
  if (!match) return value;

  const [, hours, minutes, seconds] = match.map((part) => Number(part || 0));
  if (hours >= 48) return `${Math.floor(hours / 24)}d${hours % 24 ? ` ${hours % 24}h` : ''}`;
  const parts = [];

  if (hours > 0) parts.push(`${hours}h`);
  if (minutes > 0) parts.push(`${minutes}m`);
  if (parts.length === 0) parts.push(`${Math.round(seconds)}s`);

  return parts.join(' ');
}

function badge(value, cls = '') {
  return `<span class="badge ${cls}">${esc(value)}</span>`;
}

function typeBadge(type) {
  const kind = type || 'ban';
  return badge(t(kind), kind === 'ban' ? 'ban' : kind === 'captcha' ? 'captcha' : '');
}

function spinner() {
  return `<div class="empty" role="status"><span class="spinner" aria-hidden="true"></span><span class="sr-only">${t('Loading…')}</span></div>`;
}

function errorBox(message, retry = false) {
  return `<div class="empty" role="alert"><p class="error-text">${esc(message)}</p>${retry ? `<button class="btn secondary" data-retry type="button">${t('Try again')}</button>` : ''}</div>`;
}

function fmtNum(value) {
  const number = Number(value || 0);
  return number.toLocaleString(lang);
}

function flag(country) {
  if (!country || country.length !== 2) return '';
  return String.fromCodePoint(...[...country.toUpperCase()].map((ch) => 0x1F1E6 + ch.charCodeAt(0) - 65));
}

function statusBadge(active, activeText = t('online'), inactiveText = t('offline')) {
  return active
    ? `<span class="badge ok">${esc(activeText)}</span>`
    : `<span class="badge">${esc(inactiveText)}</span>`;
}

/* ---------------- theme ---------------- */

const THEME_KEY = 'cswebui.theme';

function applyTheme(theme) {
  const root = document.documentElement;
  if (!root) return;
  if (theme) root.dataset.theme = theme;
  else delete root.dataset.theme;
  const icon = $('#theme-toggle use');
  if (icon) icon.setAttribute('href', effectiveTheme(theme) === 'dark' ? '#i-sun' : '#i-moon');
}

function effectiveTheme(theme) {
  if (theme) return theme;
  return window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

let storedTheme = '';
try { storedTheme = localStorage.getItem(THEME_KEY) || ''; } catch { /* storage may be unavailable */ }
applyTheme(storedTheme);

$('#theme-toggle')?.addEventListener('click', () => {
  const next = effectiveTheme(storedTheme) === 'dark' ? 'light' : 'dark';
  storedTheme = next;
  try { localStorage.setItem(THEME_KEY, next); } catch { /* ignore */ }
  applyTheme(next);
});

/* ---------------- sidebar ---------------- */

// The sidebar has three states: full, collapsed to an icon rail, and - while the
// rail is hovered or focused - an overlay that floats over the content without
// reflowing it. The choice is remembered per browser.
const SIDEBAR_KEY = 'cswebui.sidebar';
let sidebarCollapsed = false;
try { sidebarCollapsed = localStorage.getItem(SIDEBAR_KEY) === 'collapsed'; } catch { /* ignore */ }

function applySidebar(collapsed) {
  sidebarCollapsed = collapsed;
  const app = $('#app');
  app?.classList.toggle('rail', collapsed);
  const button = $('#nav-collapse');
  if (button) {
    const label = collapsed ? t('Expand sidebar') : t('Collapse sidebar');
    button.setAttribute('aria-label', label);
    button.title = label;
    button.setAttribute('aria-expanded', String(!collapsed));
    $('use', button)?.setAttribute('href', collapsed ? '#i-expand' : '#i-collapse');
  }
  $$('.nav a').forEach((link) => {
    const label = $('span', link)?.textContent?.trim();
    if (!label) return;
    if (collapsed) link.title = label;
    else link.removeAttribute('title');
  });
}

applySidebar(sidebarCollapsed);

$('#nav-collapse')?.addEventListener('click', () => {
  const next = !sidebarCollapsed;
  try { localStorage.setItem(SIDEBAR_KEY, next ? 'collapsed' : 'expanded'); } catch { /* ignore */ }
  applySidebar(next);
  // The rail opens on hover; after expanding, the pointer is already inside it.
  setRailHover(false);
});

// Only the rail overlays on hover - a full sidebar must not shift the layout.
// Returns true when the overlay was showing, so Escape can consume the event.
function setRailHover(open) {
  const app = $('#app');
  const wasOpen = Boolean(app?.classList.contains('rail-hover'));
  app?.classList.toggle('rail-hover', Boolean(open && sidebarCollapsed));
  return wasOpen;
}

function mountRailOverlay() {
  const sidebar = $('.sidebar');
  if (!sidebar) return;
  const enter = () => { if (sidebarCollapsed) setRailHover(true); };
  const leave = () => setRailHover(false);
  sidebar.addEventListener('pointerenter', enter);
  sidebar.addEventListener('pointerleave', leave);
  sidebar.addEventListener('focusin', enter);
  sidebar.addEventListener('focusout', (event) => {
    if (!sidebar.contains(event.relatedTarget)) leave();
  });
}

mountRailOverlay();

/* ---------------- session ---------------- */

function showLogin() {
  clearTimeout(refreshTimer);
  clearTimeout(freshnessTimer);
  closeModal();
  state.user = null;
  $('#app').classList.add('hidden');
  $('#login').classList.remove('hidden');
  $('#username').focus();
}

function showApp() {
  $('#login').classList.add('hidden');
  $('#app').classList.remove('hidden');
  const user = state.user || '';
  if ($('#current-user')) $('#current-user').textContent = user;
  if ($('#user-avatar')) $('#user-avatar').textContent = user.slice(0, 2) || '—';
  if ($('#version')) $('#version').textContent = `cswebui ${state.session?.version || ''}`.trim();

  if (state.session && !state.session.features?.blocklist) {
    $('#nav-blocklist')?.classList.add('hidden');
  }
}

async function boot() {
  try {
    const session = await api('/api/session');
    state.user = session.user;
    state.csrf = session.csrf;
    state.session = session;
    showApp();
    route();
  } catch {
    showLogin();
  }
}

$('#login-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const button = $('#login-submit');
  button.disabled = true;
  $('#login-error').textContent = '';

  try {
    const result = await api('/api/login', {
      method: 'POST',
      body: { username: $('#username').value, password: $('#password').value },
    });
    state.user = result.user;
    state.csrf = result.csrf;
    const session = await api('/api/session');
    state.session = session;
    $('#password').value = '';
    showApp();
    if (!location.hash) history.replaceState(null, '', '#/dashboard');
    route();
  } catch (error) {
    $('#login-error').textContent = t(error.message);
  } finally {
    button.disabled = false;
  }
});

$('#logout').addEventListener('click', async () => {
  if (!discardConfigChanges()) return;
  try { await api('/api/logout', { method: 'POST' }); } catch { /* ignore */ }
  viewController.abort();
  viewController = new AbortController();
  $('#view').innerHTML = '';
  state.filters = { alerts: {}, decisions: {}, blocklist: {} };
  showLogin();
});

/* ---------------- router ---------------- */

const routes = {
  dashboard: renderDashboard,
  alerts: renderAlerts,
  decisions: renderDecisions,
  inspect: renderInspect,
  geo: renderDashboard,
  infrastructure: renderInfrastructure,
  metrics: renderMetrics,
  allowlists: renderAllowlists,
  blocklist: renderBlocklist,
  hub: renderHub,
  config: renderConfig,
};

// Pages without a menu entry of their own belong to one of these sections.
const navSection = { geo: 'dashboard', infrastructure: 'system', metrics: 'system', config: 'system' };

const pageTitles = {
  dashboard: 'Overview', geo: 'Overview', alerts: 'Alerts', decisions: 'Decisions', inspect: 'IP address',
  allowlists: 'Allowlists', hub: 'Hub', blocklist: 'Shared blocklist',
  infrastructure: 'Health', metrics: 'Metrics', config: 'Configuration',
};

/* ---------------- command palette ---------------- */

const paletteActions = [
  { id: 'dashboard', label: 'Overview', hint: 'Is protection running?', keywords: 'dashboard home start' },
  { id: 'alerts', label: 'Alerts', hint: 'Detected attacks', keywords: 'events detections' },
  { id: 'decisions', label: 'Decisions', hint: 'Active bans', keywords: 'ban captcha unban' },
  { id: 'geo', label: 'Geo', hint: 'Origin map', keywords: 'map countries world' },
  { id: 'blocklist', label: 'Shared blocklist', hint: 'Decisions from the blocklist server', keywords: 'capi community shared' },
  { id: 'hub', label: 'Hub', hint: 'Parsers, scenarios, collections', keywords: 'install upgrade collections' },
  { id: 'allowlists', label: 'Allowlists', hint: 'Values that are never blocked', keywords: 'whitelist exempt allow' },
  { id: 'config', label: 'Configuration', hint: 'Edit files and reload', keywords: 'yaml edit reload' },
  { id: 'inspect', label: 'IP lookup', hint: 'Everything about one address', keywords: 'search ip lookup' },
  { id: 'infrastructure', label: 'Health', hint: 'Machines and bouncers', keywords: 'system infrastructure agents bouncers' },
  { id: 'metrics', label: 'Metrics', hint: 'Parsers, buckets, counters', keywords: 'prometheus stats' },
  { id: 'new-decision', label: 'Add decision', hint: 'Ban or captcha an address', keywords: 'ban block manual' },
  { id: 'theme', label: 'Toggle theme', hint: 'Light or dark', keywords: 'dark light appearance' },
  { id: 'language', label: 'Switch language', hint: 'English or German', keywords: 'deutsch sprache' },
  { id: 'collapse', label: 'Collapse sidebar', hint: 'Icon rail or full width', keywords: 'rail expand sidebar' },
];

// Substring match over label, hint and keywords; every word has to match so
// "ban ip" still finds the manual decision form. Ranking puts label matches
// before keyword matches: typing "ban" should offer "Add decision", not the
// page that merely lists bans.
function matchPaletteActions(query, actions = paletteActions) {
  const words = String(query || '').toLowerCase().split(/\s+/).filter(Boolean);
  if (words.length === 0) return actions;

  const scored = [];

  for (const action of actions) {
    const label = t(action.label).toLowerCase();
    const haystack = `${label} ${t(action.hint)} ${action.label} ${action.hint} ${action.keywords}`.toLowerCase();
    if (!words.every((word) => haystack.includes(word))) continue;

    const labelHits = words.filter((word) => label.includes(word)).length;
    const prefix = label.startsWith(words[0]) ? 1 : 0;
    scored.push({ action, score: labelHits * 2 + prefix });
  }

  // Stable within equal scores: the declaration order stays the tie-breaker.
  return scored
    .map((entry, index) => ({ ...entry, index }))
    .sort((a, b) => b.score - a.score || a.index - b.index)
    .map((entry) => entry.action);
}

let paletteIndex = 0;
let paletteMatches = paletteActions;

function closePalette() {
  const dialog = $('#modal-root dialog');
  if (dialog?.dataset.palette) closeModal();
}

function runPaletteAction(id) {
  const action = paletteMatches.find((candidate) => candidate.id === id);
  closePalette();
  if (action?.run) { action.run(); return; }

  switch (id) {
    case 'new-decision':
      // Stay on the current page: a hash change would close the form again.
      showDecisionForm('local', refreshView);
      return;
    case 'theme':
      $('#theme-toggle')?.click();
      return;
    case 'language':
      $('#lang-toggle')?.click();
      return;
    case 'collapse':
      $('#nav-collapse')?.click();
      return;
    default: {
      const hash = `#/${id}`;
      if (location.hash === hash) route(); else location.hash = hash;
    }
  }
}

function drawPalette(query = '') {
  const list = $('#palette-list');
  if (!list) return;
  const addresses = addressActions(query);
  paletteMatches = addresses.length ? addresses : matchPaletteActions(query);
  paletteIndex = Math.min(paletteIndex, Math.max(0, paletteMatches.length - 1));

  list.innerHTML = paletteMatches.length
    ? paletteMatches.map((action, index) => `<li role="presentation">
        <button class="palette-item${index === paletteIndex ? ' active' : ''}" type="button" role="option"
          data-palette-id="${esc(action.id)}" aria-selected="${index === paletteIndex}">
          <span class="palette-label">${esc(t(action.label))}</span>
          <span class="palette-hint">${esc(t(action.hint))}</span>
        </button>
      </li>`).join('')
    : `<li class="palette-empty">${t('Nothing found. Enter a page name or an IP address.')}</li>`;

  $$('[data-palette-id]', list).forEach((button, index) => {
    button.addEventListener('pointermove', () => {
      if (paletteIndex === index) return;
      paletteIndex = index;
      $$('.palette-item', list).forEach((item, i) => {
        item.classList.toggle('active', i === index);
        item.setAttribute('aria-selected', String(i === index));
      });
    });
    button.addEventListener('click', () => runPaletteAction(button.dataset.paletteId));
  });
}

function openPalette() {
  paletteIndex = 0;
  openModal(t('Search'), `
    <div class="palette">
      <input id="palette-input" type="search" autocomplete="off" spellcheck="false"
        placeholder="${t('IP address, page or command')}" aria-label="${t('IP address, page or command')}"
        aria-controls="palette-list" role="combobox" aria-expanded="true">
      <ul id="palette-list" class="palette-list" role="listbox" aria-label="${t('Results')}"></ul>
    </div>`, (root) => {
    $('dialog', root).dataset.palette = 'true';
    const input = $('#palette-input', root);
    input.addEventListener('input', () => { paletteIndex = 0; drawPalette(input.value); });
    input.addEventListener('keydown', (event) => {
      if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
        event.preventDefault();
        if (paletteMatches.length === 0) return;
        const delta = event.key === 'ArrowDown' ? 1 : -1;
        paletteIndex = (paletteIndex + delta + paletteMatches.length) % paletteMatches.length;
        drawPalette(input.value);
        $('.palette-item.active')?.scrollIntoView({ block: 'nearest' });
      } else if (event.key === 'Enter') {
        event.preventDefault();
        const action = paletteMatches[paletteIndex];
        if (action) runPaletteAction(action.id);
      }
    });
    drawPalette('');
  });
  $('#palette-input')?.focus();
}

window.addEventListener('keydown', (event) => {
  const isPaletteKey = (event.metaKey || event.ctrlKey) && !event.altKey && event.key.toLowerCase() === 'k';
  if (!isPaletteKey || !state.user) return;
  event.preventDefault();
  if ($('#modal-root dialog[data-palette]')) closePalette(); else openPalette();
});

$('#palette-hint')?.addEventListener('click', openPalette);

function discardConfigChanges() {
  return !isDirty() || confirm(t('Discard unsaved changes?'));
}

document.addEventListener('click', handleConsoleAction);

window.addEventListener('beforeunload', (event) => {
  if (isDirty()) { event.preventDefault(); event.returnValue = ''; }
});
window.addEventListener('hashchange', () => { if (state.user) route(); });

function setNavOpen(open) {
  const sidebar = $('.sidebar');
  const wasOpen = sidebar?.classList.contains('nav-open');
  sidebar?.classList.toggle('nav-open', open);
  $('#nav-toggle')?.setAttribute('aria-expanded', String(open));
  $('#nav-toggle')?.setAttribute('aria-label', open ? t('Close navigation') : t('Open navigation'));
  const scrim = $('#nav-scrim');
  if (scrim) {
    scrim.hidden = !open;
    scrim.classList.toggle('visible', open);
  }
  document.body?.classList.toggle('nav-locked', open);
  // Move focus into the drawer so keyboard users land where the eye is.
  if (open && !wasOpen) {
    const current = $('#nav a.active') || $('#nav a');
    current?.focus?.();
  }
}

async function copyText(text) {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      const area = document.createElement('textarea');
      area.value = text;
      area.style.position = 'fixed';
      area.style.opacity = '0';
      document.body.appendChild(area);
      area.select();
      document.execCommand('copy');
      area.remove();
    }
    toast(t('Copied'), 'ok');
  } catch {
    toast(t('Could not copy'), 'error');
  }
}

$('#nav-toggle').addEventListener('click', () => setNavOpen($('#nav-toggle').getAttribute('aria-expanded') !== 'true'));
window.addEventListener('keydown', (event) => {
  if (event.key !== 'Escape') return;
  if (setRailHover(false)) return;
  if (!$('.sidebar')?.classList.contains('nav-open')) return;
  setNavOpen(false);
  $('#nav-toggle').focus();
});
$('.skip-link').addEventListener('click', (event) => { event.preventDefault(); $('#view').focus(); });
$('#nav-scrim')?.addEventListener('click', () => setNavOpen(false));

$('#view').addEventListener('click', (event) => {
  const remove = event.target.closest('[data-remove-filter]');
  if (remove) {
    removeFilter(remove.dataset.filterKind, remove.dataset.removeFilter);
    return;
  }
  const clear = event.target.closest('[data-clear-filters]');
  if (clear) {
    rememberFilters(clear.dataset.filterKind, new URLSearchParams());
    if (state.route === clear.dataset.filterKind) route();
    return;
  }

  if (event.target.closest('[data-retry]')) { route(); return; }
  const copy = event.target.closest('[data-copy]');
  if (copy) { copyText(copy.dataset.copy); return; }
  const alert = event.target.closest('[data-alert-id]');
  if (alert) showAlert(Number(alert.dataset.alertId));
  const allowlist = event.target.closest('[data-allowlist]');
  if (allowlist) showAllowlist(allowlist.dataset.allowlist);
});

function route({ inPlace = false } = {}) {
  if (inPlace && state.reload) { refreshInPlace(); return; }
  if (!discardConfigChanges()) {
    history.replaceState(null, '', state.hash || '#/config');
    return;
  }
  clearTimeout(refreshTimer);
  clearTimeout(freshnessTimer);
  viewController.abort();
  viewController = new AbortController();
  const signal = viewController.signal;
  closeModal();
  state.reload = null;
  state.hash = location.hash || '#/dashboard';
  const name = (location.hash.replace(/^#\/?/, '') || 'dashboard').split('?')[0];
  state.route = routes[name] ? name : 'dashboard';
  state.cache.updatedAt = null;
  const params = new URLSearchParams(location.hash.split('?')[1] || '');
  if (filterFields[state.route] && params.size) {
    state.filters[state.route] = Object.fromEntries([...params].filter(([key]) => filterFields[state.route].includes(key)));
  }
  const navWasOpen = $('#nav-toggle').getAttribute('aria-expanded') === 'true';
  setNavOpen(false);
  if (navWasOpen) $('#nav-toggle').focus();

  const section = navSection[state.route] || state.route;
  $$('#nav a').forEach((link) => {
    link.classList.toggle('active', link.dataset.route === section);
    if (link.dataset.route === section) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  });
  const label = t(pageTitles[state.route]);
  document.title = `${label} · CrowdSec`;
  const mobileTitle = $('#mobile-title');
  if (mobileTitle) mobileTitle.textContent = label;

  routes[state.route]().then(() => {
    if (!signal.aborted) afterRender();
  }).catch((error) => {
    if (signal.aborted) return;
    state.reload = null;
    $('#view').innerHTML = errorBox(error.message, true);
  });
}

function countryName(code) {
  try { return new Intl.DisplayNames([lang], { type: 'region' }).of(code) || code; } catch { return code; }
}

function originName(origin) {
  const names = { CAPI: t('Community'), lists: t('Lists'), crowdsec: t('Local'), cscli: t('Manual') };
  return names[origin] || origin;
}

function kindName(kind) {
  return { crowdsec: t('Logs'), waf: 'WAF', 'bot-detection': t('Bot detection'), cscli: t('Manual'), capi: t('Community') }[kind] || kind || '—';
}

function field(id, label, control) {
  return `<div class="field"><label for="${id}">${label}</label>${control}</div>`;
}

function select(id, options) {
  return `<select id="${id}">${options.map(([value, label, selected]) => `<option value="${esc(value)}"${selected ? ' selected' : ''}>${esc(label)}</option>`).join('')}</select>`;
}

function rangeLabel(range) {
  return { '1h': t('Last hour'), '6h': t('Last 6 hours'), '24h': t('Last 24 hours'), '7d': t('Last 7 days'), '30d': t('Last 30 days') }[range] || range;
}

// One sentence that answers the page's question, then what to do about it.
function statusBlock({ state: kind, title, detail }, actions = '') {
  return `<section class="status status-${kind}" role="status">
      <svg class="status-icon" viewBox="0 0 24 24" aria-hidden="true"><use href="#i-shield"/></svg>
      <div class="status-text"><h3>${esc(title)}</h3>${detail ? `<p>${esc(detail)}</p>` : ''}</div>
      ${actions ? `<div class="status-actions">${actions}</div>` : ''}
    </section>`;
}

// An address in the search box is a question about that address, not a page.
function addressActions(query) {
  const address = parseAddress(query);
  if (!address) return [];
  const { value, scope } = address;
  return [
    scope === 'ip'
      ? { id: 'lookup', label: t('Look up {0}', value), hint: t('Is it blocked, and why?'), run: () => openAddress(value) }
      : { id: 'lookup', label: t('Decisions for {0}', value), hint: t('Covers the whole range'), run: () => { location.hash = `#/decisions?${new URLSearchParams({ range: value })}`; } },
    { id: 'ban', label: t('Ban {0}', value), hint: t('Choose type and duration'), run: () => showDecisionForm('local', refreshView, value) },
    { id: 'allow', label: t('Allow {0}', value), hint: t('Add to an allowlist'), run: () => allowAddress(value, {}) },
  ];
}

function afterRender() {
  enhanceTables();
  mountChartHover();
  mountRefresh(state.cache.updatedAt || new Date().toISOString());
}

// Reload the data under the current page: no blank screen, no lost scroll
// position. A failure replaces the view, so stale data never looks current.
function refreshInPlace() {
  const signal = viewController.signal;
  return Promise.resolve().then(() => state.reload({ inPlace: true })).then(() => {
    if (!signal.aborted) afterRender();
  }).catch((error) => {
    if (signal.aborted) return;
    state.reload = null;
    $('#view').innerHTML = errorBox(error.message, true);
    scheduleRefresh();
  });
}

// After an action from a dialog or the search. The config editor may hold a draft.
function refreshView() {
  if (state.route !== 'config') route({ inPlace: true });
}

function systemHeader(subtitle, toolbar = '') {
  const tabs = ['infrastructure', 'metrics', 'config'];
  return `${pageHeader(t('System'), subtitle, toolbar)}
    <nav class="tabs" aria-label="${t('System')}">${tabs.map((name) => `<a href="#/${name}"${state.route === name ? ' class="active" aria-current="page"' : ''}>${t(pageTitles[name])}</a>`).join('')}</nav>`;
}

// The console logs in as a machine too and its own ping counts as a heartbeat,
// so only machines that reported an engine's details prove that logs are read.
function isEngine(machine) {
  return Boolean(machine.osname || machine.scenarios);
}

function protectionStatus(data) {
  const sources = data.data_sources || {};
  if (!data.lapi_reachable) {
    return { state: 'bad', title: t('Protection is disrupted'), detail: t('The local API does not answer. New attacks are not stored and bouncers get no new decisions.'), link: 'infrastructure', action: t('Check the system') };
  }
  if (sources.machines === false || sources.bouncers === false) {
    return { state: 'unknown', title: t('Protection status is unknown'), detail: t('Engines and bouncers cannot be read. Set data.db_path in webui.yaml to the CrowdSec database.'), link: 'infrastructure', action: t('Check the system') };
  }
  const cutoff = new Date(data.generated_at).getTime() - 5 * 60 * 1000;
  const engines = (data.machines.items || []).filter((machine) => isEngine(machine) && new Date(machine.last_heartbeat || 0).getTime() > cutoff).length;
  if (engines === 0 && !sources.metrics) {
    return { state: 'bad', title: t('Attacks are not being detected'), detail: t('No engine has reported in the last 5 minutes.'), link: 'infrastructure', action: t('Check the system') };
  }
  if (data.bouncers.total === 0) {
    return { state: 'warn', title: t('Attacks are detected but not blocked'), detail: t('No bouncer is connected. Add one with: cscli bouncers add <name>'), link: 'infrastructure', action: t('Check the system') };
  }
  if (data.bouncers.active === 0) {
    return { state: 'warn', title: t('Blocks may not be enforced'), detail: t('No bouncer has fetched decisions in the last 5 minutes.'), link: 'infrastructure', action: t('Check the system') };
  }
  if (data.health?.blocklist?.state === 'unavailable') {
    return { state: 'warn', title: t('Protection is running, the shared blocklist is not'), detail: data.health.blocklist.detail, link: 'infrastructure', action: t('Check the system') };
  }
  return { state: 'ok', title: t('Protection is running'), detail: t('The engine detects attacks. Bouncers active in the last 5 minutes: {0}.', data.bouncers.active) };
}

function changeText(current, before) {
  if (!before) return '';
  const change = Math.round(((current - before) / before) * 100);
  if (change === 0) return t('as many as before');
  return change > 0 ? t('{0}% more than before', change) : t('{0}% fewer than before', -change);
}

function figure(label, value, hint = '', href = '') {
  const body = `<span class="figure-value">${esc(value)}</span><span class="figure-label">${esc(label)}</span>${hint ? `<span class="hint">${esc(hint)}</span>` : ''}`;
  return href ? `<a class="figure" href="${esc(href)}">${body}</a>` : `<div class="figure">${body}</div>`;
}

function dashboardBody(data) {
  const alertsOk = data.data_sources.alerts !== false;
  const decisionsOk = data.data_sources.decisions !== false;
  const unavailable = `<div class="empty">${t('Alert data is unavailable')}</div>`;
  const { alerts } = data;
  const timeline = alerts.timeline || [];
  const status = protectionStatus(data);
  const previous = data.previous_alerts;
  const since = new URLSearchParams({ since: state.range });

  return `
    <div class="watch">
      ${statusBlock(status, status.link ? `<a class="btn secondary" href="#/${status.link}">${esc(status.action)}</a>` : '')}
      <div class="figures">
        ${figure(t('Alerts'), alertsOk ? fmtNum(alerts.total) : '—', alertsOk ? changeText(alerts.total, previous?.Total) : '', `#/alerts?${since}`)}
        ${figure(t('Attacking addresses'), alertsOk ? fmtNum(alerts.unique_sources) : '—', alertsOk ? changeText(alerts.unique_sources, previous?.UniqueSources) : '')}
        ${figure(t('Active decisions'), decisionsOk ? fmtNum(data.decisions.total) : '—', decisionsOk && data.decisions.simulated ? t('{0} simulated', fmtNum(data.decisions.simulated)) : '', '#/decisions')}
      </div>
      <div class="watch-chart">
        ${alertsOk ? renderStackedChart(timeline, alerts.timeline_scenarios) : unavailable}
        ${timeline.length ? `<div class="chart-legend"><span>${chartTime(timeline[0].time)}</span><span>${chartTime(timeline[timeline.length - 1].time)}</span></div>` : ''}
      </div>
    </div>

    ${renderOnboarding(data)}

    <section class="block">
      <h3>${t('Where attacks come from')}</h3>
      <div class="map-split">
        <div class="map-canvas">${alertsOk ? renderWorldMap(alerts.geo, alerts.by_country) : unavailable}</div>
        <div class="map-side">${alertsOk && alerts.by_country?.length ? renderCountryList(alerts.by_country) : ''}</div>
      </div>
    </section>

    <div class="grid-3">
      ${section(t('What attackers try'), renderBarList(alerts.by_scenario, ['alerts', 'scenario']))}
      ${section(t('Networks'), renderBarList(alerts.by_as))}
      ${section(t('Where decisions come from'), renderBarList(data.decisions.by_origin, ['decisions', 'origin'], originName))}
    </div>

    <section class="block">
      <div class="block-head"><h3>${t('Latest alerts')}</h3><a href="#/alerts">${t('Show all')}</a></div>
      <div class="table-wrap">${data.data_sources.recent_alerts === false ? unavailable : renderAlertsTable(data.recent_alerts, true)}</div>
    </section>`;
}

// Common filters stay visible, the rest folds away. The chips below name every
// set filter, so the folded part never hides why a list is short.
function filterBar(id, common, more = '') {
  return `<form class="filter-bar" id="${id}">
      ${common}
      <button class="btn secondary" type="submit">${t('Apply')}</button>
      ${more ? `<details class="more-filters"><summary>${t('More filters')}</summary><div class="form-grid">${more}</div></details>` : ''}
    </form>`;
}

function mountFilterBar(id, load) {
  $(`#${id}`)?.addEventListener('submit', (event) => { event.preventDefault(); load(); });
  $(`#${id}`)?.addEventListener('change', (event) => { if (event.target.tagName === 'SELECT') load(); });
}

function updateFilterChips(kind) {
  const box = $(`#${kind}-chips`);
  if (box) box.innerHTML = filterChips(kind);
}

/* ---------------- shared building blocks ---------------- */

function pageHeader(title, subtitle, toolbar = '') {
  return `<div class="page-header">
      <div><h2>${esc(title)}</h2>${subtitle ? `<p>${esc(subtitle)}</p>` : ''}</div>
      <div class="toolbar">${toolbar}</div>
    </div>`;
}

function section(title, body) {
  return `<section class="block"><h3>${esc(title)}</h3>${body}</section>`;
}

/* ---------------- dashboard ---------------- */

async function renderDashboard() {
  const view = $('#view');

  view.innerHTML = `
    ${pageHeader(t('Overview'), '', `
      <select id="range" aria-label="${t('Period')}">
        ${['1h', '6h', '24h', '7d', '30d'].map((r) => `<option value="${r}" ${r === state.range ? 'selected' : ''}>${rangeLabel(r)}</option>`).join('')}
      </select>`)}
    <div id="dashboard-body">${spinner()}</div>`;

  $('#range').addEventListener('change', (event) => {
    state.range = event.target.value;
    route({ inPlace: true });
  });

  const load = async () => {
    const range = state.range;
    const data = await api(`/api/overview?since=${encodeURIComponent(range)}`);
    // A slower answer for the previous period must not replace the current one.
    if (range !== state.range) return;
    state.cache.updatedAt = data.generated_at;
    $('#dashboard-body').innerHTML = dashboardBody(data);
    $('#onboarding-dismiss')?.addEventListener('click', () => {
      try { localStorage.setItem('cswebui.onboarding.dismissed', '1'); } catch { /* ignore */ }
      $('#onboarding')?.remove();
    });
  };
  state.reload = load;
  await load();
}

const decisionOrigins = ['crowdsec', 'cscli', 'CAPI', 'lists'];

const filterNoise = { alerts: ['limit', 'include_capi'], decisions: ['limit'], blocklist: ['limit'] };

const filterLabels = {
  scenario: 'Scenario', ip: 'IP', value: 'Value', contains: 'Contains', origin: 'Origin',
  kind: 'Kind', since: 'Period', type: 'Type', range: 'Range', scope: 'Scope',
  decision_type: 'Decision type', has_active_decision: 'Active decision',
  include_capi: 'Shared alerts', limit: 'Limit',
};

// Removable chips for whatever is filtered, so a short result set explains
// itself instead of looking like missing data.
function filterChips(kind) {
  const chips = activeFilterChips(kind);
  if (chips.length === 0) return '';
  const shown = (key, value) => (value === 'true' ? t('yes') : value === 'false' ? t('no')
    : key === 'since' ? rangeLabel(value) : key === 'origin' ? originName(value) : value);

  return `<div class="filter-chips">
    ${chips.map(({ key, value }) => `<button class="chip-removable" type="button"
      data-remove-filter="${esc(key)}" data-filter-kind="${esc(kind)}"
      aria-label="${esc(t('Remove filter {0}: {1}', t(filterLabels[key] || key), shown(key, value)))}">
      <span class="chip-key">${esc(t(filterLabels[key] || key))}</span>
      <span class="chip-value">${esc(shown(key, value))}</span>
      <span class="chip-x" aria-hidden="true">×</span>
    </button>`).join('')}
    <button class="chip-clear" type="button" data-filter-kind="${esc(kind)}" data-clear-filters>${t('Clear all')}</button>
  </div>`;
}

// The checklist disappears once every step is done, or when dismissed.
function renderOnboarding(data) {
  let dismissed = false;
  try { dismissed = localStorage.getItem('cswebui.onboarding.dismissed') === '1'; } catch { /* ignore */ }
  const steps = [
    { done: data.lapi_reachable, text: t('Local API reachable'), hint: 'cscli lapi status' },
    { done: (data.machines?.total || 0) > 0, text: t('Engine registered'), hint: 'cscli machines add' },
    { done: (data.bouncers?.total || 0) > 0, text: t('Bouncer connected'), hint: 'cscli bouncers add <name>' },
    { done: !data.alerts?.total || (data.alerts?.by_country?.length || 0) > 0, text: t('Countries are resolved'), hint: 'cscli parsers install crowdsecurity/geoip-enrich' },
  ];
  // Without the database nothing is known about engines and bouncers.
  if (dismissed || data.data_sources?.machines === false || steps.every((step) => step.done)) return '';
  return `<div class="panel onboarding" id="onboarding">
    <div class="panel-head"><h3>${t('Finish the setup')}</h3><button class="close" type="button" id="onboarding-dismiss" aria-label="${t('Dismiss checklist')}">×</button></div>
    <div class="panel-body">
      <ul>${steps.map((step) => `<li class="${step.done ? 'done' : ''}"><span class="tick">${step.done ? '✓' : '○'}</span><span>${esc(step.text)}</span>${step.done ? '' : `<code>${esc(step.hint)}</code>`}</li>`).join('')}</ul>
    </div>
  </div>`;
}

function renderCountryList(items) {
  return renderBarList(items, null, (code) => `${flag(code)}\u2002${countryName(code)}`);
}

function chartTime(iso) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '';
  return date.toLocaleString(lang, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

function renderChart(points) {
  if (!points || points.length === 0) return `<div class="empty">${t('No data')}</div>`;

  const width = 800;
  const height = 170;
  const pad = 8;
  const max = Math.max(1, ...points.map((p) => p.count));
  const step = points.length > 1 ? (width - pad * 2) / (points.length - 1) : 0;

  const coords = points.map((point, index) => {
    const x = pad + index * step;
    const y = height - pad - (point.count / max) * (height - pad * 2);
    return [x, y];
  });

  const line = coords.map(([x, y], index) => `${index === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
  const area = `${line} L${coords[coords.length - 1][0].toFixed(1)},${height - pad} L${coords[0][0].toFixed(1)},${height - pad} Z`;
  const grid = [0.25, 0.5, 0.75].map((ratio) => {
    const y = (height - pad) - ratio * (height - pad * 2);
    return `<line x1="${pad}" y1="${y.toFixed(1)}" x2="${width - pad}" y2="${y.toFixed(1)}" stroke="currentColor" stroke-opacity="0.08" stroke-dasharray="3 4"/>`;
  }).join('');

  return `
    <div class="chart-frame" data-chart>
      <svg class="chart" viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" role="img" aria-label="${t('Alerts over time')}" tabindex="0">
        <defs>
          <linearGradient id="chart-fill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="var(--accent)" stop-opacity="0.28"/>
            <stop offset="100%" stop-color="var(--accent)" stop-opacity="0.01"/>
          </linearGradient>
        </defs>
        ${grid}
        <path d="${area}" fill="url(#chart-fill)"/>
        <path d="${line}" fill="none" stroke="var(--accent)" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round" vector-effect="non-scaling-stroke"/>
        <g class="chart-hover" data-visible="false">
          <line class="chart-crosshair" x1="-10" y1="-10" x2="-10" y2="-10" vector-effect="non-scaling-stroke"/>
          <circle class="chart-point" cx="-10" cy="-10" r="2.4" vector-effect="non-scaling-stroke"/>
        </g>
      </svg>
      <output class="chart-tip" hidden></output>
    </div>
    <script type="application/json" class="chart-data">${JSON.stringify(points.map((point, index) => ({
      x: coords[index][0], y: coords[index][1], count: point.count, time: point.time,
    }))).replace(/</g, '\\u003c')}</script>`;
}

// Nearest sample for a pointer position, so the tooltip never shows invented
// values between buckets.
function chartIndexAt(ratio, count) {
  if (!count) return -1;
  return Math.max(0, Math.min(count - 1, Math.round(ratio * (count - 1))));
}

const TIP_GAP = 10;

// The enclosing panel clips overflow, so the tooltip has to stay inside the
// frame. Prefer above the point, use below when only that fits, and when
// neither side fits (a tall tooltip in a short chart) clamp it into the frame
// rather than letting its edge disappear.
function tooltipTop(pointY, tipHeight, frameHeight) {
  const height = tipHeight || 0;
  if (!frameHeight) return null;

  const above = pointY - height - TIP_GAP;
  if (above >= 0) return above;

  const below = pointY + TIP_GAP;
  if (below + height <= frameHeight) return below;

  const roomAbove = pointY;
  const roomBelow = frameHeight - pointY;
  const preferred = roomAbove >= roomBelow ? above : below;

  return Math.max(0, Math.min(frameHeight - height, preferred));
}

// Which side the tooltip ended up on, for styling hooks and tests.
function tooltipPlacement(pointY, tipHeight, frameHeight) {
  const top = tooltipTop(pointY, tipHeight, frameHeight);
  if (top === null) return 'above';
  return top < pointY ? 'above' : 'below';
}

// Pointer readout for the timeline: snapping to the nearest sample keeps the
// tooltip on real data instead of interpolating between buckets.
function mountChartHover(root = $('#view')) {
  $$('[data-chart]', root).forEach((frame) => {
    const svg = $('svg', frame);
    // The legend may sit between the frame and the payload; look for the script
    // instead of assuming the next sibling.
    const dataNode = (() => {
      let node = frame.nextElementSibling;
      while (node && !node.matches?.('.chart-data')) node = node.nextElementSibling;
      return node;
    })();
    const tip = $('.chart-tip', frame);
    const hover = $('.chart-hover', frame);
    if (!svg || !dataNode || !tip || !hover) return;

    let samples = [];
    try { samples = JSON.parse(dataNode.textContent); } catch { return; }
    if (!samples.length) return;

    const crosshair = $('.chart-crosshair', frame);
    const dot = $('.chart-point', frame);
    const viewWidth = Number(svg.viewBox.baseVal.width) || 800;
    let index = -1;

    const show = (next) => {
      index = Math.max(0, Math.min(samples.length - 1, next));
      const sample = samples[index];
      hover.dataset.visible = 'true';
      crosshair.setAttribute('x1', sample.x);
      crosshair.setAttribute('x2', sample.x);
      crosshair.setAttribute('y1', 0);
      crosshair.setAttribute('y2', svg.viewBox.baseVal.height || 170);
      if (dot) {
        dot.setAttribute('cx', sample.x);
        dot.setAttribute('cy', sample.y);
      }
      tip.hidden = false;
      // Stacked buckets list their bands, biggest first: the total alone hides
      // which scenario caused the spike.
      const bands = Object.entries(sample.breakdown || {})
        .filter(([, count]) => count > 0)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 4)
        .map(([name, count]) => `<span class="tip-band"><span>${esc(name)}</span><strong>${fmtNum(count)}</strong></span>`)
        .join('');
      tip.innerHTML = `<strong>${fmtNum(sample.count)}</strong> ${t('alerts')}<span>${esc(chartTime(sample.time))}</span>${bands ? `<span class="tip-bands">${bands}</span>` : ''}`;
      // Keep the tooltip inside the frame: the panel clips its overflow, so a
      // tooltip above the first row would lose its top edge.
      const ratio = sample.x / viewWidth;
      tip.style.left = `${(ratio * 100).toFixed(2)}%`;
      tip.dataset.edge = ratio < 0.12 ? 'start' : ratio > 0.88 ? 'end' : 'mid';

      const frameHeight = frame.clientHeight || 0;
      const viewHeight = svg.viewBox.baseVal.height || 170;
      const pointY = (sample.y / viewHeight) * frameHeight;
      const top = tooltipTop(pointY, tip.offsetHeight, frameHeight);
      if (top === null) tip.style.removeProperty('top');
      else tip.style.top = `${top.toFixed(1)}px`;
      tip.dataset.place = tooltipPlacement(pointY, tip.offsetHeight, frameHeight);
    };

    const hide = () => {
      index = -1;
      hover.dataset.visible = 'false';
      hover.querySelector('.chart-crosshair')?.setAttribute('x1', -10);
      hover.querySelector('.chart-point')?.setAttribute('cx', -10);
      tip.hidden = true;
    };

    const pick = (clientX) => {
      const rect = svg.getBoundingClientRect();
      if (!rect.width) return;
      show(chartIndexAt((clientX - rect.left) / rect.width, samples.length));
    };

    svg.addEventListener('pointermove', (event) => pick(event.clientX));
    svg.addEventListener('pointerdown', (event) => pick(event.clientX));
    svg.addEventListener('pointerleave', hide);
    svg.addEventListener('focus', () => show(index < 0 ? samples.length - 1 : index));
    svg.addEventListener('blur', hide);
    svg.addEventListener('keydown', (event) => {
      if (event.key === 'ArrowRight') { show(index + 1); event.preventDefault(); }
      else if (event.key === 'ArrowLeft') { show(index - 1); event.preventDefault(); }
      else if (event.key === 'Escape') hide();
    });
  });
}

// Palettes carry meaning only through the legend: never colour-only encoding.
const seriesColors = ['var(--c1)', 'var(--c2)', 'var(--c3)', 'var(--c4)', 'var(--c5)'];

// Rounded stacked bands. Gaps between bands come from the surface colour, so
// the chart reads on both themes without a per-theme asset.
function renderStackedChart(points, series) {
  if (!points || points.length === 0) return `<div class="empty">${t('No data')}</div>`;
  const names = (series || []).map((item) => item.name);
  if (names.length === 0) return renderChart(points);

  // A colour never stands for two scenarios: whatever has none is one grey band.
  const labels = names.filter((name) => name !== 'other').slice(0, seriesColors.length);
  if (names.length > labels.length) labels.push('other');
  const color = (label, index) => (label === 'other' ? 'var(--c-other)' : seriesColors[index]);
  const valueOf = (point, label) => (label !== 'other' ? point.breakdown?.[label] || 0
    : Object.entries(point.breakdown || {}).reduce((sum, [name, count]) => sum + (labels.includes(name) && name !== 'other' ? 0 : count), 0));

  const width = 800;
  const height = 170;
  const pad = 8;
  const totals = points.map((point) => labels.reduce((sum, label) => sum + valueOf(point, label), 0));
  const max = Math.max(1, ...totals, ...points.map((point) => point.count));
  const step = points.length > 1 ? (width - pad * 2) / (points.length - 1) : 0;
  const barWidth = Math.max(1.5, step * 0.62);

  const bars = points.map((point, index) => {
    const x = pad + index * step - barWidth / 2;
    let y = height - pad;

    const segments = labels.map((label, band) => {
      const value = valueOf(point, label);
      if (value <= 0) return '';
      const h = (value / max) * (height - pad * 2);
      y -= h;
      return `<rect x="${x.toFixed(2)}" y="${y.toFixed(2)}" width="${barWidth.toFixed(2)}" height="${h.toFixed(2)}" fill="${color(label, band)}" rx="1"/>`;
    }).join('');

    return segments;
  }).join('');

  const grid = [0.25, 0.5, 0.75].map((ratio) => {
    const y = (height - pad) - ratio * (height - pad * 2);
    return `<line x1="${pad}" y1="${y.toFixed(1)}" x2="${width - pad}" y2="${y.toFixed(1)}" stroke="currentColor" stroke-opacity="0.08" stroke-dasharray="3 4"/>`;
  }).join('');

  return `
    <div class="chart-frame" data-chart>
      <svg class="chart" viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" role="img" aria-label="${t('Alerts over time by scenario')}" tabindex="0">
        ${grid}
        <g class="chart-bars">${bars}</g>
        <g class="chart-hover" data-visible="false">
          <line class="chart-crosshair" x1="-10" y1="-10" x2="-10" y2="-10" vector-effect="non-scaling-stroke"/>
        </g>
      </svg>
      <output class="chart-tip" hidden></output>
    </div>
    <ul class="chart-legend-series">${labels.map((label, index) => `<li><span class="swatch" style="background:${color(label, index)}"></span>${esc(label === 'other' ? t('Other') : label)}</li>`).join('')}</ul>
    <script type="application/json" class="chart-data">${JSON.stringify(points.map((point, index) => ({
      x: pad + index * step, y: height - pad - (point.count / max) * (height - pad * 2),
      count: point.count, time: point.time, breakdown: point.breakdown || {},
    }))).replace(/</g, '\\u003c')}</script>`;
}

// Expiry horizon: how much of the active decision set lapses in the next
// hours, so a silent bouncer is visible before every ban has run out.
const expiryBuckets = [
  { id: 'soon', label: '< 1h', test: (minutes) => minutes < 60 },
  { id: 'today', label: '1–6h', test: (minutes) => minutes >= 60 && minutes < 360 },
  { id: 'day', label: '6–24h', test: (minutes) => minutes >= 360 && minutes < 1440 },
  { id: 'week', label: '1–7d', test: (minutes) => minutes >= 1440 && minutes < 10080 },
  { id: 'later', label: '> 7d', test: (minutes) => minutes >= 10080 },
];

function expiryMinutes(until, now = Date.now()) {
  const timestamp = sortDate(until);
  if (!Number.isFinite(timestamp) || timestamp === Number.MAX_SAFE_INTEGER) return null;
  return (timestamp - now) / 60000;
}

function summarizeExpiry(decisions, now = Date.now()) {
  const buckets = expiryBuckets.map((bucket) => ({ ...bucket, count: 0 }));
  let permanent = 0;

  for (const decision of decisions || []) {
    const minutes = minutesLeft(decision, now);
    if (minutes === null) { permanent += 1; continue; }
    if (minutes <= 0) continue;
    const bucket = buckets.find((candidate) => candidate.test(minutes));
    if (bucket) bucket.count += 1;
  }

  return { buckets, permanent };
}

// An empty bucket draws no bar at all: a 3% stub reads as "a few" and would
// make an empty hour look like data.
function barHeight(count, total) {
  if (!count || !total) return 0;
  return Math.max(3, (count / total) * 100);
}

function renderExpiryHorizon(decisions, now = Date.now()) {
  const { buckets, permanent } = summarizeExpiry(decisions, now);
  const total = buckets.reduce((sum, bucket) => sum + bucket.count, 0) + permanent;

  if (total === 0) return `<div class="empty">${t('No active decisions')}</div>`;

  return `
    <div class="horizon">
      ${buckets.map((bucket) => `<div class="horizon-bar">
        <span class="horizon-label">${esc(t(bucket.label))}</span>
        <span class="horizon-track"><span class="horizon-fill" style="width:${barHeight(bucket.count, total)}%"></span></span>
        <span class="horizon-count">${fmtNum(bucket.count)}</span>
      </div>`).join('')}
      ${permanent ? `<div class="horizon-bar permanent">
        <span class="horizon-label">${t('never')}</span>
        <span class="horizon-track"><span class="horizon-fill" style="width:${barHeight(permanent, total)}%"></span></span>
        <span class="horizon-count">${fmtNum(permanent)}</span>
      </div>` : ''}
    </div>`;
}

function renderBarList(items, drilldown = null, label = (name) => name) {
  if (!items || items.length === 0) return `<div class="empty">${t('No data')}</div>`;

  const max = Math.max(1, ...items.map((item) => item.count));

  return `<div class="bar-list">${items.map((item) => `
    <div class="bar-row">
      ${drilldown ? `<a class="name" title="${esc(item.name)}" href="${esc(filteredLink(drilldown[0], drilldown[1], item.name))}">${esc(label(item.name))}</a>` : `<span class="name" title="${esc(item.name)}">${esc(label(item.name))}</span>`}
      <span class="count">${fmtNum(item.count)}</span>
      <div class="bar-track"><div class="bar-fill" style="width:${Math.max(2, (item.count / max) * 100)}%"></div></div>
    </div>`).join('')}</div>`;
}

function renderAlertsTable(alerts, compact = false) {
  if (!alerts || alerts.length === 0) {
    return `<div class="empty">${t('No alerts')}</div>`;
  }

  const rows = alerts.map((alert) => {
    const source = alert.source_ip || alert.source_value || t('Details');
    return `
    <tr class="clickable" data-alert-id="${alert.id}">
      <td class="nowrap" data-sort="${sortDate(alert.created_at)}" title="${esc(fmtDate(alert.created_at))}">${esc(relTime(alert.created_at))}</td>
      <td class="mono"><button class="table-link" aria-label="${esc(t('Open alert {0}: {1}', alert.id, source))}">${esc(source)}</button></td>
      <td class="wrap-cell">${esc(alert.scenario)}</td>
      <td class="col-country">${alert.source_country ? `<span class="flag">${flag(alert.source_country)}</span> ${esc(countryName(alert.source_country))}` : '—'}</td>
      <td class="col-events num">${alert.events}</td>
      ${compact ? '' : `<td class="col-decisions num">${alert.decisions}</td>
      <td class="col-kind">${esc(kindName(alert.kind))}</td>`}
    </tr>`;
  }).join('');

  return `<table class="list-table"${compact ? ' data-no-export' : ''}>
    <thead><tr>
      <th>${t('When')}</th><th>${t('Address')}</th><th>${t('Scenario')}</th><th class="col-country">${t('Country')}</th><th class="col-events">${t('Events')}</th>${compact ? '' : `<th class="col-decisions">${t('Decisions')}</th><th class="col-kind">${t('Kind')}</th>`}
    </tr></thead>
    <tbody>${rows}</tbody>
  </table>`;
}

/* ---------------- alerts ---------------- */

async function renderAlerts() {
  const view = $('#view');
  const any = ['', t('Any')];
  view.innerHTML = `
    ${pageHeader(t('Alerts'), t('Attacks your scenarios detected.'))}
    ${filterBar('alert-filters', `
      ${field('f-ip', t('Address'), '<input id="f-ip" type="text" placeholder="1.2.3.4">')}
      ${field('f-scenario', t('Scenario'), '<input id="f-scenario" type="text" placeholder="crowdsecurity/ssh-bf">')}
      ${field('f-since', t('Period'), select('f-since', [['', t('Any')], ...['1h', '6h', '24h', '7d', '30d'].map((r) => [r, rangeLabel(r)])]))}`, `
      ${field('f-value', t('Decision value'), '<input id="f-value" type="text" placeholder="1.2.3.0/24">')}
      ${field('f-contains', t('Value matching'), select('f-contains', [['', t('Exact')], ['true', t('Also inside the range')]]))}
      ${field('f-decision_type', t('Decision type'), select('f-decision_type', [any, ['ban', t('ban')], ['captcha', t('captcha')]]))}
      ${field('f-has_active_decision', t('Decision still active'), select('f-has_active_decision', [any, ['true', t('yes')], ['false', t('no')]]))}
      ${field('f-origin', t('Origin'), select('f-origin', [any, ...decisionOrigins.map((origin) => [origin, originName(origin)])]))}
      ${field('f-kind', t('Kind'), select('f-kind', [any, ['crowdsec', t('Logs')], ['waf', 'WAF'], ['bot-detection', t('Bot detection')], ['cscli', t('Manual')]]))}
      ${field('f-include_capi', t('Community alerts'), select('f-include_capi', [['false', t('Hide')], ['true', t('Show')]]))}
      ${field('f-limit', t('Limit'), select('f-limit', [['50', '50'], ['100', '100', true], ['250', '250'], ['500', '500']]))}`)}
    <div id="alerts-chips"></div>
    <div class="panel"><div id="alerts-body">${spinner()}</div></div>`;

  let loadID = 0;
  const load = async ({ inPlace = false } = {}) => {
    const id = ++loadID;
    const body = $('#alerts-body');
    const params = new URLSearchParams();
    filterFields.alerts.filter((key) => key !== 'contains').forEach((key) => {
      const value = $(`#f-${key}`)?.value?.trim();
      if (value) params.set(key, value);
    });
    if (params.has('value') && $('#f-contains')?.value) params.set('contains', 'true');
    rememberFilters('alerts', params);
    updateFilterChips('alerts');

    if (body && !inPlace) body.innerHTML = spinner();

    try {
      const data = await api(`/api/alerts?${params}`);
      if (id !== loadID || !body?.isConnected) return;
      state.cache.updatedAt = data.generated_at;
      body.innerHTML = data.alerts.length
        ? `${resultCount(data.alerts.length, Number(params.get('limit')))}<div class="table-wrap">${renderAlertsTable(data.alerts)}</div>`
        : `<div class="empty">${activeFilterChips('alerts').length ? t('No alerts match these filters.') : t('No alerts. Nothing has attacked you yet.')}</div>`;
      enhanceTables(body);
      mountRefresh(data.generated_at || new Date().toISOString());
    } catch (error) {
      if (id === loadID && body?.isConnected && error.name !== 'AbortError') body.innerHTML = errorBox(error.message, true);
    }
  };

  mountFilterBar('alert-filters', load);
  Object.entries(state.filters.alerts).forEach(([key, value]) => { const input = $(`#f-${key}`); if (input) input.value = value; });
  state.reload = load;
  await load();
}

async function showAlert(id) {
  openModal(t('Alert'), spinner());
  const modal = $('#modal-root dialog');

  try {
    const alert = await api(`/api/alerts/${id}`);
    if (!modal.isConnected) return;
    const maxDecisions = 50;
    const all = alert.decisions || [];
    const decisions = all.slice(0, maxDecisions).map((decision) => `
      <tr>
        <td class="mono">${esc(decision.value)}</td>
        <td>${typeBadge(decision.type)}</td>
        <td>${esc(fmtDuration(decision.duration))}</td>
        <td>${esc(originName(decision.origin))}</td>
      </tr>`).join('');

    const source = alert.source || {};
    const labels = (alert.labels || []).join(', ');
    const address = parseAddress(source.ip)?.scope === 'ip' ? source.ip : '';

    openModal(source.ip || source.value || t('Alert {0}', alert.id), `
      <p>${esc(alert.message || alert.scenario)}</p>
      ${address ? `<div class="ip-actions">${ipActions(address, { lookup: true })}</div>` : ''}
      <dl class="kv">
        <dt>${t('When')}</dt><dd>${esc(fmtDate(alert.created_at))}</dd>
        <dt>${t('Scenario')}</dt><dd>${esc(alert.scenario)}</dd>
        <dt>${t('Country')}</dt><dd>${alert.source_country ? `<span class="flag">${flag(alert.source_country)}</span> ${esc(countryName(alert.source_country))}` : '—'}</dd>
        <dt>${t('Network')}</dt><dd>${esc(alert.source_as_name || '—')}</dd>
        <dt>${t('Events')}</dt><dd>${esc(alert.events_count)}</dd>
        ${labels ? `<dt>${t('Labels')}</dt><dd>${esc(labels)}</dd>` : ''}
      </dl>
      ${decisions ? `<h4 class="modal-section">${t('Decisions')}</h4><div class="table-wrap"><table>
        <thead><tr><th>${t('Address')}</th><th>${t('Type')}</th><th>${t('Expires')}</th><th>${t('Origin')}</th></tr></thead>
        <tbody>${decisions}</tbody></table></div>${all.length > maxDecisions ? `<p class="hint">${t('{0} more', fmtNum(all.length - maxDecisions))}</p>` : ''}` : ''}
      <details class="raw"><summary>${t('Raw events ({0})', (alert.events || []).length)}</summary>
        <pre class="json">${esc(JSON.stringify(alert.events || [], null, 2))}</pre></details>
      <div class="form-actions end">
        <button class="btn danger" id="alert-delete">${t('Delete alert')}</button>
      </div>`);

    $('#alert-delete').addEventListener('click', async (event) => {
      if (!confirm(t('Delete alert {0}? This cannot be undone.', id))) return;
      const button = event.currentTarget;
      const dialog = button.closest('dialog');
      button.disabled = true;

      try {
        await api(`/api/alerts/${id}`, { method: 'DELETE' });
        if (dialog.isConnected) { closeModal(); refreshView(); }
        toast(t('Alert deleted'), 'ok');
      } catch (error) {
        toast(error.message, 'error');
      } finally {
        button.disabled = false;
      }
    });
  } catch (error) {
    if (!modal.isConnected || error.name === 'AbortError') return;
    openModal(t('Alert'), errorBox(error.message));
  }
}

/* ---------------- decisions ---------------- */

async function renderDecisions() {
  const view = $('#view');
  const any = ['', t('Any')];

  view.innerHTML = `
    ${pageHeader(t('Decisions'), t('What your bouncers block right now.'), `
        <button class="btn" id="add-decision"><svg class="btn-icon" viewBox="0 0 24 24"><use href="#i-plus"/></svg>${t('Add decision')}</button>`)}
    <div class="chips" role="group" aria-label="${t('Origin')}">
      ${['', ...decisionOrigins].map((origin) => `<button type="button" class="chip" data-source="${origin}">${origin ? originName(origin) : t('All')}</button>`).join('')}
    </div>
    ${filterBar('decision-filters', `
      ${field('d-ip', t('Address'), '<input id="d-ip" type="text" placeholder="1.2.3.4">')}
      ${field('d-scenario', t('Scenario'), '<input id="d-scenario" type="text">')}
      ${field('d-type', t('Type'), select('d-type', [any, ['ban', t('ban')], ['captcha', t('captcha')]]))}
      <input id="d-origin" type="hidden">`, `
      ${field('d-range', t('Covers the whole range'), '<input id="d-range" type="text" placeholder="1.2.3.0/24">')}
      ${field('d-value', t('Exact value'), '<input id="d-value" type="text">')}
      ${field('d-scope', t('Scope'), select('d-scope', [any, ['ip', t('IP address')], ['range', t('Range')]]))}
      ${field('d-limit', t('Alerts to search'), select('d-limit', [['100', '100'], ['500', '500', true], ['1000', '1000'], ['5000', '5000']]))}`)}
    <div id="decisions-chips"></div>
    <div class="panel"><div id="decisions-body">${spinner()}</div></div>
    <section class="block"><h3>${t('When these decisions expire')}</h3><div id="decisions-horizon"></div></section>`;

  // One CAPI alert carries thousands of decisions, so rendering everything at
  // once cost seconds on every refresh. Page the rows and sort the data, not
  // the DOM, so sorting still covers rows that are not shown yet.
  const pageSize = 100;
  const page = { items: [], visible: pageSize, sortIndex: null, asc: true, limited: false };
  let loadID = 0;

  const sorted = () => (page.sortIndex === null
    ? page.items
    : sortDecisions(page.items, page.sortIndex, page.asc));

  const markSourceChip = (origin) => {
    $$('[data-source]').forEach((chip) => {
      const active = (chip.dataset.source || '') === (origin || '');
      chip.classList.toggle('active', active);
      chip.setAttribute('aria-pressed', String(active));
    });
  };

  const draw = () => {
    const body = $('#decisions-body');
    if (!body) return;
    const items = sorted();
    const slice = items.slice(0, page.visible);
    const byId = new Map(items.map((item) => [item.id, item]));

    body.innerHTML = items.length === 0
      ? `<div class="empty">${activeFilterChips('decisions').length ? t('No decisions match these filters.') : t('Nothing is blocked right now.')}</div>`
      : `<p class="hint result-count" role="status">${t('{0} of {1} shown', fmtNum(slice.length), fmtNum(items.length))}${page.limited ? `. ${t('The search limit is reached, there may be more.')}` : ''}</p>
         ${renderDecisionsTable(slice, true, { sortIndex: page.sortIndex, asc: page.asc })}
         ${slice.length < items.length ? `<div class="table-tools"><button class="btn secondary" id="decisions-more" type="button">${t('Show {0} more', fmtNum(Math.min(pageSize, items.length - slice.length)))}</button></div>` : ''}`;

    $$('#decisions-body th[data-col]', body).forEach((th) => {
      $('button', th)?.addEventListener('click', () => {
        const index = Number(th.dataset.col);
        page.asc = page.sortIndex !== index ? true : !page.asc;
        page.sortIndex = index;
        draw();
      });
    });

    $('#decisions-more')?.addEventListener('click', () => {
      page.visible += pageSize;
      draw();
    });

    $$('#decisions-body tr[data-decision-id]', body).forEach((row) => {
      const button = $('button[data-delete]', row);
      if (!button) return;
      button.addEventListener('click', async (event) => {
        event.stopPropagation();
        await deleteDecision(byId.get(Number(row.dataset.decisionId)), () => load({ inPlace: true }), button);
      });
    });
  };

  const load = async ({ inPlace = false } = {}) => {
    const id = ++loadID;
    const params = new URLSearchParams();
    filterFields.decisions.map((key) => [key, `#d-${key}`]).forEach(([key, sel]) => {
      const value = $(sel)?.value.trim();
      if (value) params.set(key, value);
    });
    rememberFilters('decisions', params);
    updateFilterChips('decisions');
    markSourceChip(params.get('origin'));

    const body = $('#decisions-body');
    if (body && !inPlace) body.innerHTML = spinner();

    try {
      const data = await api(`/api/decisions?${params}`);
      if (id !== loadID || !$('#decisions-body')?.isConnected) return;
      page.items = (data.decisions || []).filter((decision) => isActive(decision) && matchesFilters(decision, params));
      page.limited = Boolean(data.limited);
      if (!inPlace) page.visible = pageSize;
      state.cache.updatedAt = data.generated_at;
      draw();
      const horizon = $('#decisions-horizon');
      if (horizon) horizon.innerHTML = renderExpiryHorizon(page.items);
      mountRefresh(data.generated_at || new Date().toISOString());
    } catch (error) {
      if (id === loadID && error.name !== 'AbortError') {
        const body2 = $('#decisions-body');
        if (body2) body2.innerHTML = errorBox(error.message, true);
        const horizon = $('#decisions-horizon');
        if (horizon) horizon.innerHTML = '';
      }
    }
  };

  mountFilterBar('decision-filters', load);

  $$('[data-source]').forEach((chip) => {
    chip.addEventListener('click', () => {
      $('#d-origin').value = chip.dataset.source;
      load();
    });
  });

  $('#add-decision').addEventListener('click', () => showDecisionForm('local', refreshView));

  Object.entries(state.filters.decisions).forEach(([key, value]) => { const input = $(`#d-${key}`); if (input) input.value = value; });
  state.reload = load;
  await load();
}

// The sort key belongs to the column, so renaming or reordering a column cannot
// silently sort by another field.
const decisionColumns = [
  { label: 'Value', cls: '', key: (d) => d.value },
  { label: 'Type', cls: '', key: (d) => d.type },
  { label: 'Country', cls: 'col-country', key: (d) => d.country || '' },
  { label: 'Network', cls: 'col-as', key: (d) => d.as_name || '' },
  { label: 'Expires', cls: '', key: (d) => minutesLeft(d) ?? Number.MAX_SAFE_INTEGER },
  { label: 'Scenario', cls: 'col-scenario', key: (d) => d.scenario || '' },
  { label: 'Origin', cls: 'col-origin', key: (d) => d.origin || '' },
  { label: 'Alert', cls: 'col-alert', key: (d) => d.alert_id || 0 },
];

function sortDecisions(items, index, ascending) {
  const { key } = decisionColumns[index] || {};
  if (!key) return items;
  const direction = ascending ? 1 : -1;
  return [...items].sort((a, b) => {
    const left = key(a);
    const right = key(b);
    if (typeof left === 'number' && typeof right === 'number') return (left - right) * direction;
    return String(left).localeCompare(String(right), undefined, { numeric: true, sensitivity: 'base' }) * direction;
  });
}

function renderDecisionsTable(decisions, actionable = true, view = {}) {
  if (!decisions || decisions.length === 0) return `<div class="empty">${t('No active decisions')}</div>`;

  const rows = decisions.map((decision) => {
    const isAddress = parseAddress(decision.value)?.scope === 'ip';
    return `
    <tr data-decision-id="${decision.id}" data-origin="${esc(decision.origin)}">
      <td class="mono">${isAddress ? `<button class="table-link" data-inspect-ip="${esc(decision.value)}">${esc(decision.value)}</button>` : `<span>${esc(decision.value)}</span>`}</td>
      <td class="nowrap">${typeBadge(decision.type)}${decision.simulated ? ' ' + badge(t('simulated'), 'sim') : ''}</td>
      <td class="col-country nowrap" title="${esc(decision.country ? countryName(decision.country) : '')}">${decision.country ? `<span class="flag">${flag(decision.country)}</span> ${esc(decision.country)}` : '—'}</td>
      <td class="col-as" title="${esc(decision.as_name || '')}">${esc(decision.as_name || '—')}</td>
      <td class="nowrap" title="${esc(expiryDate(decision))}">${esc(fmtDuration(decision.duration))}</td>
      <td class="wrap-cell col-scenario">${esc(decision.scenario)}</td>
      <td class="col-origin">${esc(originName(decision.origin))}</td>
      <td class="col-alert">${decision.alert_id ? `<button class="table-link" data-alert-id="${decision.alert_id}">#${decision.alert_id}</button>` : '—'}</td>${actionable ? `<td class="cell-action"><button class="btn secondary" data-delete type="button">${t('Unban')}</button></td>` : ''}
    </tr>`;
  }).join('');

  const head = decisionColumns.map(({ label, cls }, index) => {
    const text = esc(t(label));
    if (!actionable) return `<th${cls ? ` class="${cls}"` : ''}>${text}</th>`;
    const active = view.sortIndex === index;
    const sort = active ? (view.asc ? 'ascending' : 'descending') : null;
    return `<th data-col="${index}"${cls ? ` class="${cls}"` : ''}${sort ? ` aria-sort="${sort}"` : ''}><button class="table-sort" type="button" aria-label="${esc(t('Sort by {0}', t(label)))}">${text}</button></th>`;
  }).join('');

  return `<div class="table-wrap"><table class="list-table" data-no-enhance>
    <thead><tr>${head}${actionable ? `<th class="cell-action"><span class="sr-only">${t('Action')}</span></th>` : ''}</tr></thead>
    <tbody>${rows}</tbody></table></div>`;
}

async function deleteDecision(decision, onDone, button) {
  button.disabled = true;

  try {
    await api(`/api/decisions/${decision.id}`, { method: 'DELETE' });
    await onDone();
    toast(t('Decision for {0} removed', decision.value), 'ok', {
      label: t('Undo'),
      onClick: async () => {
        try {
          await api('/api/decisions', {
            method: 'POST',
            body: {
              value: decision.value,
              scope: decision.scope,
              type: decision.type,
              duration: decision.duration || '4h',
              reason: 'undo delete from cswebui',
            },
          });
          toast(t('Decision restored'), 'ok');
          await onDone();
        } catch (error) {
          if (error.name !== 'AbortError') toast(error.message, 'error');
        }
      },
    });
  } catch (error) {
    if (error.name !== 'AbortError') toast(error.message, 'error');
  } finally {
    button.disabled = false;
  }
}

function showDecisionForm(target, onDone, value = '') {
  const title = target === 'local' ? t('Add decision') : t('Share decision');
  const presets = [['1h', t('1 hour')], ['4h', t('4 hours')], ['24h', t('1 day')], ['7d', t('7 days')], ['30d', t('30 days')]];

  openModal(title, `
    <form id="decision-form">
      ${field('n-value', t('IP or range'), `<input id="n-value" type="text" value="${esc(value)}" placeholder="1.2.3.4" autocomplete="off" spellcheck="false" required ${value ? '' : 'autofocus'}>`)}
      ${field('n-type', t('Type'), select('n-type', [['ban', t('Ban: block completely')], ['captcha', t('Captcha: let humans through')]]))}
      ${field('n-duration', t('Duration'), `<input id="n-duration" type="text" value="4h" required>
        <div class="presets">${presets.map(([duration, label]) => `<button type="button" class="chip" data-duration="${duration}">${label}</button>`).join('')}</div>`)}
      ${field('n-reason', t('Reason (optional)'), '<input id="n-reason" type="text">')}
      <div class="form-actions end">
        <button class="btn secondary" type="button" id="n-cancel">${t('Cancel')}</button>
        <button class="btn" type="submit">${title}</button>
      </div>
    </form>`, () => {
    $('#n-cancel').addEventListener('click', closeModal);
    $$('[data-duration]').forEach((preset) => {
      preset.addEventListener('click', () => { $('#n-duration').value = preset.dataset.duration; });
    });

    $('#decision-form').addEventListener('submit', async (event) => {
      event.preventDefault();
      const button = $('button[type="submit"]', event.currentTarget);
      const dialog = event.currentTarget.closest('dialog');
      if (button.disabled) return;
      const address = parseAddress($('#n-value').value);
      if (!address) { toast(t('Enter an IP address or a range such as 1.2.3.0/24.'), 'error'); $('#n-value').focus(); return; }
      button.disabled = true;

      const body = {
        value: address.value,
        scope: address.scope,
        type: $('#n-type').value,
        duration: $('#n-duration').value.trim() || '4h',
        reason: $('#n-reason').value.trim(),
      };

      const path = target === 'local' ? '/api/decisions' : '/api/blocklist/decisions';

      try {
        await api(path, { method: 'POST', body });
        if (dialog.isConnected) closeModal();
        toast(target === 'local' ? t('Decision for {0} added', address.value) : t('Decision for {0} shared', address.value), 'ok');
        if (onDone && (target === 'local' || state.route === 'blocklist')) await onDone();
      } catch (error) {
        if (error.name !== 'AbortError') toast(error.message, 'error');
      } finally {
        button.disabled = false;
      }
    });
  });
}

/* ---------------- allowlists ---------------- */

async function renderAllowlists() {
  const view = $('#view');

  view.innerHTML =
    `${pageHeader(t('Allowlists'), t('Addresses that are never blocked.'), `<button class="btn" data-allowlist-create><svg class="btn-icon" viewBox="0 0 24 24"><use href="#i-plus"/></svg>${t('Create allowlist')}</button>`)}
     <div class="panel"><div id="allowlists-body">${spinner()}</div></div>`;

  let data;
  try {
    data = await api('/api/allowlists');
  } catch (error) {
    if (error.name === 'AbortError') throw error;
    $('#allowlists-body').innerHTML = errorBox(error.message, true);
    return;
  }
  state.cache.updatedAt = data.generated_at;

  if (!data.allowlists.length) {
    $('#allowlists-body').innerHTML = `<div class="empty">${t('No allowlist yet. Create one for your own networks so you never lock yourself out.')}</div>`;
    return;
  }

  $('#allowlists-body').innerHTML = `<div class="table-wrap"><table class="list-table">
      <thead><tr><th>${t('Name')}</th><th class="col-desc">${t('Description')}</th><th>${t('Entries')}</th><th class="col-managed">${t('Managed by')}</th></tr></thead>
      <tbody>${data.allowlists.map((list) => `
        <tr class="clickable" data-allowlist="${esc(list.name)}">
          <td><button class="table-link">${esc(list.name)}</button></td>
          <td class="wrap col-desc">${esc(list.description)}</td>
          <td class="num">${(list.items || []).length}</td>
          <td class="col-managed">${list.console_managed ? 'CrowdSec Console' : t('this server')}</td>
        </tr>`).join('')}</tbody>
    </table></div>`;
}

async function showAllowlist(name) {
  const title = t('Allowlist {0}', name);
  openModal(title, spinner());
  const modal = $('#modal-root dialog');

  try {
    const allowlist = await api(`/api/allowlists/${encodeURIComponent(name)}`);
    if (!modal.isConnected) return;

    const editable = !allowlist.console_managed;
    const items = (allowlist.items || []).map((item) => `
      <tr>
        <td class="mono">${esc(item.value)}</td>
        <td class="wrap">${esc(item.description)}</td>
        <td data-sort="${sortDate(item.expiration)}">${!item.expiration || item.expiration.startsWith('0001') ? t('permanent') : esc(fmtDate(item.expiration))}</td>${editable ? `<td class="cell-action"><button class="btn secondary" data-allowlist-remove data-allowlist-name="${esc(name)}" data-allowlist-value="${esc(item.value)}">${t('Remove')}</button></td>` : ''}
      </tr>`).join('');

    openModal(title, `
      ${allowlist.description ? `<p>${esc(allowlist.description)}</p>` : ''}
      ${items ? `<div class="table-wrap mt-16"><table>
        <thead><tr><th>${t('Address')}</th><th>${t('Comment')}</th><th>${t('Expires')}</th>${editable ? '<th></th>' : ''}</tr></thead>
        <tbody>${items}</tbody></table></div>` : `<div class="empty">${t('No entries')}</div>`}
      ${editable ? `<div class="form-actions"><button class="btn" data-allowlist-add="${esc(name)}">${t('Add entry')}</button><button class="btn danger push" data-allowlist-remove data-allowlist-name="${esc(name)}">${t('Delete allowlist')}</button></div>` : `<p class="hint mt-16">${t('Managed by the CrowdSec Console, so it cannot be edited here.')}</p>`}`);
  } catch (error) {
    if (!modal.isConnected || error.name === 'AbortError') return;
    openModal(title, errorBox(error.message));
  }
}

/* ---------------- shared blocklist ---------------- */

async function renderBlocklist() {
  const view = $('#view');
  const signal = viewController.signal;

  view.innerHTML = `
    ${pageHeader(t('Shared blocklist'), t('Decisions your engines share through your own blocklist server.'), `<button class="btn" id="share-decision"><svg class="btn-icon" viewBox="0 0 24 24"><use href="#i-plus"/></svg>${t('Share decision')}</button>`)}
    ${filterBar('blocklist-filters', `
      ${field('bl-value', t('Address'), '<input id="bl-value" type="text" placeholder="1.2.3.4">')}
      ${field('bl-scenario', t('Scenario'), '<input id="bl-scenario" type="text">')}
      ${field('bl-limit', t('Limit'), select('bl-limit', [['100', '100'], ['200', '200', true], ['500', '500'], ['1000', '1000']]))}`)}
    <div id="blocklist-chips">${filterChips('blocklist')}</div>
    <div class="figures" id="blocklist-stats"></div>
    <div class="panel">
      <div class="panel-head"><h3>${t('Entries')}</h3><span class="hint" id="blocklist-count"></span></div>
      <div id="blocklist-decisions">${spinner()}</div>
    </div>
    <div class="panel">
      <div class="panel-head"><h3>${t('Connected engines')}</h3></div>
      <div id="blocklist-machines">${spinner()}</div>
    </div>`;

  $('#share-decision').addEventListener('click', () => showDecisionForm('blocklist', refreshView));
  Object.entries(state.filters.blocklist || {}).forEach(([key, value]) => { const input = $(`#bl-${key}`); if (input) input.value = value; });
  const filters = new URLSearchParams(state.filters.blocklist || {});
  mountFilterBar('blocklist-filters', () => {
    const params = new URLSearchParams();
    filterFields.blocklist.forEach((key) => { const value = $(`#bl-${key}`).value.trim(); if (value) params.set(key, value); });
    rememberFilters('blocklist', params); route();
  });

  const [stats, decisions, machines] = await Promise.all([
    api('/api/blocklist/stats').catch((error) => ({ error: error.message })),
    api(`/api/blocklist/decisions?${filters}`).catch((error) => ({ error: error.message })),
    api('/api/blocklist/machines').catch((error) => ({ error: error.message })),
  ]);
  signal.throwIfAborted();

  $('#blocklist-stats').innerHTML = stats.error ? errorBox(stats.error, true)
    : `${figure(t('Entries'), fmtNum(stats.active_decisions))}${figure(t('Engines'), fmtNum(stats.machines))}`;

  const entries = (decisions.decisions || []).map((decision) => `
    <tr>
      <td class="mono">${esc(decision.value)}</td>
      <td class="wrap-cell col-scenario">${esc(decision.scenario)}</td>
      <td class="nowrap" data-sort="${sortDate(decision.until)}" title="${esc(fmtDate(decision.until))}">${esc(fmtDuration(decision.duration))}</td>
      <td class="col-origin">${esc(decision.source)}</td>
      <td class="cell-action"><button class="btn secondary" data-blocklist-id="${decision.id}" type="button">${t('Remove')}</button></td>
    </tr>`).join('');

  $('#blocklist-decisions').innerHTML = decisions.error ? errorBox(decisions.error, true) : entries
    ? `<div class="table-wrap"><table class="list-table">
        <thead><tr><th>${t('Address')}</th><th class="col-scenario">${t('Scenario')}</th><th>${t('Expires')}</th><th class="col-origin">${t('Source')}</th><th class="cell-action"></th></tr></thead>
        <tbody>${entries}</tbody></table></div>`
    : `<div class="empty">${t('No shared decisions')}</div>`;

  const count = (decisions.decisions || []).length;
  const limit = Number(filters.get('limit') || 200);
  $('#blocklist-count').textContent = decisions.error ? t('unavailable') : `${t('{0} shown', fmtNum(count))}${count >= limit ? `, ${t('limit reached')}` : ''}`;

  $$('button[data-blocklist-id]').forEach((button) => {
    button.addEventListener('click', async () => {
      if (!confirm(t('Remove this entry from the shared blocklist?'))) return;
      button.disabled = true;

      try {
        await api(`/api/blocklist/decisions/${button.dataset.blocklistId}`, { method: 'DELETE' });
        toast(t('Entry removed'), 'ok');
        if (!signal.aborted) route();
      } catch (error) {
        toast(error.message, 'error');
      } finally {
        button.disabled = false;
      }
    });
  });

  const engineRows = (machines.machines || []).map((machine) => `
    <tr>
      <td>${esc(machine.machine_id)}</td>
      <td class="mono">${esc(machine.last_ip)}</td>
      <td data-sort="${sortDate(machine.last_seen)}">${esc(machine.last_seen && !machine.last_seen.startsWith('0001') ? relTime(machine.last_seen) : t('never'))}</td>
    </tr>`).join('');

  $('#blocklist-machines').innerHTML = machines.error ? errorBox(machines.error, true) : engineRows
    ? `<div class="table-wrap"><table data-no-export><thead><tr><th>${t('Machine')}</th><th>${t('Address')}</th><th>${t('Last seen')}</th></tr></thead><tbody>${engineRows}</tbody></table></div>`
    : `<div class="empty">${t('No engine registered yet')}</div>`;
}

/* ---------------- configuration ---------------- */

let currentConfig = { name: null, content: '' };

async function renderConfig() {
  const view = $('#view');
  const selectedName = currentConfig.name;
  currentConfig = { name: null, content: '' };

  view.innerHTML = `
    ${systemHeader(t('Edit the engine configuration, check it and apply it.'))}
    <div class="split">
      <div class="file-list" id="config-files" aria-label="${t('Files')}">${spinner()}</div>
      <div>
        <div class="block-head">
          <h3 id="config-title">${t('Select a file')}</h3>
          <span class="hint" id="config-meta"></span>
        </div>
        <textarea class="editor" id="config-editor" aria-labelledby="config-title" spellcheck="false" disabled></textarea>
        <p class="hint" id="config-status" role="status"></p>
        <div class="editor-actions">
          <button class="btn secondary" data-config-preview>${t('Review changes')}</button>
          <button class="btn" id="config-save" disabled>${t('Save')}</button>
          <button class="btn secondary push" id="config-check">${t('Check')}</button>
          <button class="btn secondary" id="config-reload">${t('Reload engine')}</button>
        </div>
      </div>
    </div>`;

  const data = await api('/api/config');

  $('#config-files').innerHTML = data.files.map((file) => `
    <button data-file="${esc(file.name)}" class="${file.name === currentConfig.name ? 'active' : ''}">
      <span>${esc(file.name)}</span>
      ${file.exists ? '' : `<span class="missing">${t('missing')}</span>`}
    </button>`).join('');

  $$('#config-files button').forEach((button) => {
    button.addEventListener('click', () => {
      loadConfigFile(button.dataset.file).catch((error) => { if (error.name !== 'AbortError') toast(error.message, 'error'); });
    });
  });

  $('#config-save').addEventListener('click', saveConfigFile);
  $('#config-check').addEventListener('click', checkSavedConfig);
  $('#config-editor').addEventListener('input', () => {
    $('#config-save').disabled = !isDirty();
    $('#config-reload').disabled = isDirty();
    $('#config-check').disabled = isDirty();
    $('#config-status').textContent = isDirty() ? t('Unsaved changes. Save them before you check or reload.') : '';
  });

  $('#config-reload').addEventListener('click', async () => {
    const button = $('#config-reload');
    button.disabled = true;
    try {
      const result = await api('/api/reload', { method: 'POST' });
      toast(result.output || t('Engine reloaded'), 'ok');
    } catch (error) {
      toast(error.message, 'error');
    } finally {
      button.disabled = isDirty();
    }
  });

  if (selectedName && data.files.some((file) => file.name === selectedName)) {
    await loadConfigFile(selectedName);
  } else if (data.files.length > 0) {
    const first = data.files.find((file) => file.exists) || data.files[0];
    await loadConfigFile(first.name);
  }
}

async function loadConfigFile(name) {
  if (!discardConfigChanges()) return;

  const editor = $('#config-editor');
  const buttons = $$('#config-files button');
  editor.disabled = true;
  $('#config-save').disabled = true;
  buttons.forEach((button) => { button.disabled = true; });

  try {
    const file = await api(`/api/config/${encodeURIComponent(name).replace(/%2F/g, '/')}`);
    currentConfig = { name, content: file.content || '' };

    editor.value = currentConfig.content;
    $('#config-title').textContent = name;
    $('#config-meta').textContent = t('Changed {0}', fmtDate(file.modified));
    $('#config-status').textContent = '';
    $('#config-reload').disabled = false;
    if ($('#config-check')) $('#config-check').disabled = false;

    buttons.forEach((button) => { button.classList.toggle('active', button.dataset.file === name); });
  } finally {
    editor.disabled = !currentConfig.name;
    buttons.forEach((button) => { button.disabled = false; });
    if (editor.isConnected) $('#config-save').disabled = !isDirty();
  }
}

function isDirty() {
  const editor = $('#config-editor');
  return editor ? editor.value !== currentConfig.content : false;
}

async function saveConfigFile() {
  if (!currentConfig.name) return;

  const button = $('#config-save');
  const editor = $('#config-editor');
  const name = currentConfig.name;
  const content = editor.value;
  const fileButtons = $$('#config-files button');
  button.disabled = true;
  editor.disabled = true;
  fileButtons.forEach((item) => { item.disabled = true; });
  $('#config-reload').disabled = true;

  try {
    await api(`/api/config/${encodeURIComponent(name).replace(/%2F/g, '/')}`, {
      method: 'PUT',
      body: { content },
    });
    if (!editor.isConnected) return;
    currentConfig.content = content;
    $('#config-status').textContent = t('Saved. Check it, then reload the engine.');
    toast(t('Configuration saved'), 'ok');
  } catch (error) {
    toast(error.message, 'error');
  } finally {
    editor.disabled = false;
    fileButtons.forEach((item) => { item.disabled = false; });
    if (editor.isConnected) {
      button.disabled = !isDirty();
      $('#config-reload').disabled = isDirty();
      if ($('#config-check')) $('#config-check').disabled = isDirty();
    }
  }
}

/* ---------------- geo map ---------------- */

function projectGeo(lat, lon) {
  return [lon + 180, 90 - lat];
}

function mapIntensity(count, max) {
  if (!count || count <= 0) {
    return { fill: 'transparent', opacity: 0 };
  }

  // Any country with data is clearly visible; the busiest one is near opaque.
  const ratio = count / Math.max(1, max);
  return { fill: 'var(--accent)', opacity: (0.18 + 0.62 * ratio).toFixed(3) };
}

function renderWorldMap(geoPoints, byCountry) {
  const counts = {};
  (byCountry || []).forEach((country) => { counts[country.name] = country.count; });

  const values = Object.values(counts);
  const max = Math.max(1, ...values);
  const countriesWithData = values.length;

  if (countriesWithData === 0 && (geoPoints || []).length === 0) {
    return `<div class="empty">${t('No country data yet. Install the crowdsecurity/geoip-enrich parser to see where attacks come from.')}</div>`;
  }

  let countryLayer = '';

  if (typeof COUNTRY_PATHS !== 'undefined' && Object.keys(COUNTRY_PATHS).length > 0) {
    countryLayer = Object.entries(COUNTRY_PATHS).map(([iso, path]) => {
      const count = counts[iso] || 0;
      const title = count > 0 ? `${countryName(iso)}: ${t('{0} alerts', fmtNum(count))}` : countryName(iso);
      const { opacity } = mapIntensity(count, max);
      const className = count > 0 ? 'map-country has-data' : 'map-country';
      const style = count > 0 ? ` style="--intensity:${opacity}"` : '';
      return `<path class="${className}" d="${path}"${style}><title>${esc(title)}</title></path>`;
    }).join('');
  }

  // Small dots keep the exact cluster visible on top of the country shading.
  const dots = (geoPoints || []).map((point) => {
    const [x, y] = projectGeo(point.lat, point.lon);
    const label = point.country ? `${countryName(point.country)}: ${t('{0} alerts', fmtNum(point.count))}` : t('{0} alerts', fmtNum(point.count));
    return `<circle class="map-dot" cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="1.2"><title>${esc(label)}</title></circle>`;
  }).join('');

  const graticule = [];

  for (let lon = -150; lon < 180; lon += 30) {
    const x = lon + 180;
    graticule.push(`<line x1="${x}" y1="0" x2="${x}" y2="180"/>`);
  }

  for (let lat = -60; lat <= 60; lat += 30) {
    const y = 90 - lat;
    graticule.push(`<line x1="0" y1="${y}" x2="360" y2="${y}"/>`);
  }

  return `
    <svg class="worldmap" viewBox="0 0 360 180" preserveAspectRatio="xMidYMid meet" role="img" aria-label="${t('Where attacks come from')}">
      <g class="map-graticule">${graticule.join('')}</g>
      <path class="map-land" d="${WORLD_MAP_PATH}"/>
      <g>${countryLayer}</g>
      <g class="map-dots">${dots}</g>
    </svg>
    <div class="map-legend">
      <span>${t('few')}</span>
      <span class="map-scale"></span>
      <span>${t('many')}</span>
    </div>`;
}

/* ---------------- infrastructure ---------------- */

async function renderInfrastructure() {
  const view = $('#view');

  view.innerHTML = `
    ${systemHeader(t('Is every part running and talking to the others?'))}
    <div id="infra-body">${spinner()}</div>`;

  const [infra, overview] = await Promise.all([
    api('/api/infra'),
    // The tables below stay useful when the overview cannot be built.
    api('/api/overview?since=1h').catch((error) => { if (error.name === 'AbortError') throw error; return null; }),
  ]);
  state.cache.updatedAt = infra.generated_at;
  infra.machines ||= [];
  infra.bouncers ||= [];
  const machinesAvailable = infra.db && infra.available?.machines !== false;
  const bouncersAvailable = infra.db && infra.available?.bouncers !== false;
  const metrics = overview?.metrics;
  const cutoff = Date.now() - 5 * 60 * 1000;
  const recent = (iso) => iso && new Date(iso).getTime() > cutoff;

  const machineRows = infra.machines.map((machine) => `
    <tr>
      <td class="ellipsis" title="${esc(machine.machine_id)}">${esc(machine.machine_id)}</td>
      <td>${isEngine(machine) ? t('Engine') : t('API client')}</td>
      <td data-sort="${sortDate(machine.last_heartbeat)}">${machine.last_heartbeat ? relTime(machine.last_heartbeat) : t('never')}</td>
      <td>${machine.validated ? statusBadge(recent(machine.last_heartbeat), t('online'), t('idle')) : badge(t('not validated'), 'warn')}</td>
      <td class="col-version">${esc(machine.version || '—')}</td>
      <td class="col-os">${esc([machine.osname, machine.osversion].filter(Boolean).join(' ') || '—')}</td>
      <td class="col-ip mono">${esc(machine.ip_address || '—')}</td>
    </tr>`).join('');

  const bouncerRows = infra.bouncers.map((bouncer) => `
    <tr>
      <td>${esc(bouncer.name)}</td>
      <td class="col-type">${esc(bouncer.type || '—')}</td>
      <td data-sort="${sortDate(bouncer.last_pull)}">${bouncer.last_pull ? relTime(bouncer.last_pull) : t('never')}</td>
      <td>${bouncer.revoked ? badge(t('revoked'), 'ban') : statusBadge(recent(bouncer.last_pull), t('active'), t('idle'))}</td>
      <td class="col-version">${esc(bouncer.version || '—')}</td>
      <td class="col-ip mono">${esc(bouncer.ip_address || '—')}</td>
    </tr>`).join('');

  $('#infra-body').innerHTML = `
    <section class="block"><h3>${t('Services')}</h3>
      ${overview ? renderHealth(overview) : errorBox(t('The service status could not be loaded.'), true)}
    </section>

    <div class="panel">
      <div class="panel-head"><h3>${t('Machines')}</h3></div>
      ${!machinesAvailable ? errorBox(infra.errors?.machines || t('Machine data needs a readable SQLite database. Set data.db_path in webui.yaml.')) : infra.machines.length ? `<div class="table-wrap"><table data-no-export>
        <thead><tr><th>${t('Name')}</th><th>${t('Role')}</th><th>${t('Last seen')}</th><th>${t('State')}</th><th class="col-version">${t('Version')}</th><th class="col-os">${t('System')}</th><th class="col-ip">${t('Address')}</th></tr></thead>
        <tbody>${machineRows}</tbody></table></div>` : `<div class="empty">${t('No machines registered')}</div>`}
    </div>

    <div class="panel">
      <div class="panel-head"><h3>${t('Bouncers')}</h3></div>
      ${!bouncersAvailable ? errorBox(infra.errors?.bouncers || t('Bouncer data needs a readable SQLite database. Set data.db_path in webui.yaml.')) : infra.bouncers.length ? `<div class="table-wrap"><table data-no-export>
        <thead><tr><th>${t('Name')}</th><th class="col-type">${t('Type')}</th><th>${t('Last pull')}</th><th>${t('State')}</th><th class="col-version">${t('Version')}</th><th class="col-ip">${t('Address')}</th></tr></thead>
        <tbody>${bouncerRows}</tbody></table></div>` : `<div class="empty"><p>${t('No bouncer connected yet. Without one, decisions are not enforced.')}</p>
        <button class="btn secondary" type="button" data-copy="cscli bouncers add my-bouncer">${t('Copy command: {0}', 'cscli bouncers add my-bouncer')}</button></div>`}
    </div>

    ${metrics ? `<div class="grid-3">
      ${section(t('Requests per route'), renderBarList(metrics.top_routes))}
      ${section(t('Requests per machine'), renderBarList(metrics.top_machines))}
      ${section(t('Requests per bouncer'), renderBarList(metrics.top_bouncers))}
    </div>
    ${metrics.features?.length ? `<section class="block"><h3>${t('Enabled features')}</h3><p>${metrics.features.map((feature) => badge(feature)).join(' ')}</p></section>` : ''}` : ''}`;
}

/* ---------------- metrics ---------------- */

async function renderMetrics() {
  const view = $('#view');

  view.innerHTML = `
    ${systemHeader(t('Counters since the engine started. Some unparsed lines are normal.'))}
    <div id="metrics-body">${spinner()}</div>`;

  let data;

  try {
    data = await api('/api/metrics');
  } catch (error) {
    if (error.name === 'AbortError') throw error;
    $('#metrics-body').innerHTML = errorBox(`${t('Metrics could not be read. Enable prometheus in config.yaml and check data.metrics_url in webui.yaml.')} (${error.message})`, true);
    return;
  }

  state.cache.updatedAt = data.fetched_at;
  const m = data.summary;

  const koRate = m.parser_hits > 0 && (!m.present || m.present.cs_parser_hits_ko_total) ? ((m.parser_ko / m.parser_hits) * 100).toFixed(1) : null;
  const avgParse = m.avg_parse_ms != null ? `${m.avg_parse_ms.toFixed(2)} ms` : '—';
  const lastPull = m.capi_last_pull ? relTime(m.capi_last_pull) : m.present && !m.present.cs_capi_last_pull_timestamp ? '—' : t('never');

  $('#metrics-body').innerHTML = `
    <div class="figures">
      ${figure(t('Lines read'), metricNumber(m, 'acquisition_lines', 'cs_filesource_hits_total'))}
      ${figure(t('Lines parsed'), metricNumber(m, 'parser_ok', 'cs_parser_hits_ok_total'), t('{0} per line', avgParse))}
      ${figure(t('Unparsed lines'), metricNumber(m, 'parser_ko', 'cs_parser_hits_ko_total'), koRate == null ? '' : `${koRate}%`)}
      ${figure(t('Scenarios triggered'), metricNumber(m, 'bucket_overflows', 'cs_bucket_overflowed_total'), t('{0} buckets open', metricNumber(m, 'buckets_current', 'cs_buckets')))}
    </div>

    <div class="panel">
      <div class="panel-head"><h3>${t('Log sources')}</h3><span class="hint">${t('— means not measured')}</span></div>
      ${renderMetricRows(m.sources, [['read', t('Read')], ['parsed', t('Parsed')], ['unparsed', t('Unparsed')], ['poured', t('Sent to scenarios')], ['allowlisted', t('Allowlisted')]])}
    </div>
    ${m.appsec?.length || m.appsec_rules?.length ? `<div class="panel">
      <div class="panel-head"><h3>${t('Web application firewall')}</h3></div>
      ${renderMetricRows(m.appsec, [['processed', t('Processed')], ['blocked', t('Blocked')], ['requested', t('Challenges requested')], ['accepted', t('Challenges accepted')], ['rejected', t('Challenges rejected')]])}
      <div class="panel-body"><h4>${t('Most triggered rules')}</h4>${renderBarList(m.appsec_rules)}</div></div>` : ''}

    <div class="grid-2">
      ${section(t('Parsers by lines'), renderBarList(m.top_nodes))}
      ${section(t('Parsers by unparsed lines'), renderBarList(m.top_nodes_ko))}
      ${section(t('Triggered scenarios'), renderBarList(m.top_overflows))}
      ${section(t('Open buckets'), renderBarList(m.top_buckets))}
      ${section(t('Files and streams'), renderBarList(m.top_sources))}
      ${section(t('Pipeline'), `<dl class="kv">
            <dt>${t('Local API requests')}</dt><dd>${metricNumber(m, 'lapi_requests', 'cs_lapi_route_requests_total')}</dd>
            <dt>${t('Community list fetched')}</dt><dd>${lastPull}</dd>
            <dt>${t('Community list errors')}</dt><dd>${metricNumber(m, 'capi_errors', 'cs_capi_errors_total')}</dd>
            <dt>${t('Postoverflows waiting')}</dt><dd>${metricNumber(m, 'postoverflow_queue', 'cs_postoverflow_queue_depth')}</dd>
            <dt>${t('Postoverflows dropped')}</dt><dd>${metricNumber(m, 'postoverflow_dropped', 'cs_postoverflow_dropped_total')}</dd>
            <dt>${t('Events sent to scenarios')}</dt><dd>${metricNumber(m, 'bucket_poured', 'cs_bucket_poured_total')}</dd>
            <dt>${t('Version')}</dt><dd>${esc(m.version || '—')}</dd>
          </dl>`)}
    </div>`;
}

/* ---------------- hub ---------------- */

const hubFilter = { search: '', category: '', installedOnly: true };

let hubData = null;

function hubBadges(item) {
  const itemState = item.enabled
    ? badge(t('active'), 'ok')
    : item.installed ? badge(t('inactive'), 'warn') : badge(t('not installed'), 'off');

  if (!item.tainted) return itemState;

  return `${itemState} <span class="badge" title="${t('Changed by hand, upgrades leave it alone')}">${t('edited')}</span>`;
}

function hubBundles(item) {
  if (!item.dependencies) return '';

  return Object.entries(item.dependencies).map(([kind, count]) => `${count} ${kind}`).join(', ');
}

function hubActionButton(category, item) {
  const path = item.enabled ? '/api/hub/remove' : '/api/hub/install';
  const label = item.enabled ? t('Remove') : item.installed ? t('Activate') : t('Install');

  return `<button class="btn secondary" data-hub-action data-path="${path}" ` +
    `data-category="${esc(category)}" data-name="${esc(item.name)}">${label}</button>`;
}

function hubFilteredItems() {
  const rows = [];

  for (const category of hubData.categories) {
    for (const item of category.items) rows.push({ ...item, category: category.name });
  }

  for (const item of hubData.collections) rows.push({ ...item, category: 'collections' });

  const search = hubFilter.search.toLowerCase();

  return rows.filter((item) => {
    if (hubFilter.installedOnly && !item.installed) return false;
    if (hubFilter.category && item.category !== hubFilter.category) return false;

    return !search || item.name.toLowerCase().includes(search) || (item.description || '').toLowerCase().includes(search);
  });
}

function renderHubLists() {
  const status = hubData;
  let available = status.collections.length;
  let enabled = 0;
  let updates = 0;

  for (const item of status.collections) {
    if (item.enabled) enabled += 1;
    if (item.update_available) updates += 1;
  }

  for (const category of status.categories) {
    available += category.available;
    enabled += category.enabled;

    for (const item of category.items) {
      if (item.update_available) updates += 1;
    }
  }

  $('#hub-summary').innerHTML = `
    ${figure(t('Active'), fmtNum(enabled), t('of {0} available', fmtNum(available)))}
    ${figure(t('Updates available'), fmtNum(updates))}
    ${figure(t('Index updated'), status.index_missing ? t('missing') : relTime(status.index_updated))}`;

  $('#hub-category').innerHTML = [`<option value="">${t('All types')}</option>`]
    .concat([...status.categories.map((category) => category.name), 'collections']
      .map((name) => `<option value="${esc(name)}" ${hubFilter.category === name ? 'selected' : ''}>${esc(name)}</option>`))
    .join('');

  const items = hubFilteredItems();
  const rows = items.map((item) => `
    <tr>
      <td class="hub-description"><strong>${esc(item.name)}</strong><div class="hub-inline">${hubBadges(item)}</div>${item.description ? `<div class="hint">${esc(item.description)}</div>` : ''}${item.dependencies ? `<div class="hint">${hubBundles(item)}</div>` : ''}</td>
      <td class="col-type">${esc(item.category)}</td>
      <td class="col-version">${esc(item.local_version || item.version || '—')}${item.update_available ? ` ${badge(t('{0} available', item.version), 'sim')}` : ''}</td>
      <td class="col-state">${hubBadges(item)}</td>
      <td class="cell-action"><div class="row-actions">${item.update_available ? `<button class="btn" data-hub-action data-path="/api/hub/upgrade" data-category="${esc(item.category)}" data-name="${esc(item.name)}">${t('Upgrade')}</button>` : ''}${hubActionButton(item.category, item)}</div></td>
    </tr>`).join('');

  $('#hub-items').innerHTML = rows
    ? `<div class="table-wrap hub-table"><table class="hub-list">
        <thead><tr><th>${t('Name')}</th><th class="col-type">${t('Type')}</th><th class="col-version">${t('Version')}</th><th class="col-state">${t('State')}</th><th class="cell-action"></th></tr></thead>
        <tbody>${rows}</tbody></table></div>`
    : `<div class="empty">${t('Nothing matches. Clear "Installed only" to browse the whole hub.')}</div>`;

  $('#hub-count').textContent = t('{0} shown', fmtNum(items.length));
  enhanceTables($('#hub-items'));

  const locals = status.local_only || [];

  $('#hub-local').innerHTML = locals.length
    ? `<ul class="plain-list">${locals.map((file) => `<li class="mono">${esc(file)}</li>`).join('')}</ul>`
    : `<p class="hint">${t('None. Every file comes from the hub.')}</p>`;

  $$('button[data-hub-action]').forEach((button) => {
    button.addEventListener('click', () => {
      const body = { category: button.dataset.category, name: button.dataset.name };

      if (button.dataset.path === '/api/hub/upgrade' && !confirm(t('Upgrade {0} and reload the engine?', body.name))) return;

      if (button.dataset.path === '/api/hub/remove' && !confirm(t('Remove {0} and reload the engine?', body.name))) return;

      hubAction(button.dataset.path, body, button);
    });
  });
}

let hubBusy = false;

async function hubAction(path, body, button) {
  if (hubBusy) return;
  hubBusy = true;
  const controls = $$('button, input, select', $('#view')).map((item) => [item, item.disabled]);
  controls.forEach(([item]) => { item.disabled = true; });

  if (button) button.textContent = t('Working…');

  try {
    const result = await api(path, { method: 'POST', body });

    if (result.reload_error) {
      toast(t('{0}. The engine was not reloaded: {1}', result.message, result.reload_error), 'error');
    } else {
      toast(result.reload ? `${result.message} · ${result.reload}` : result.message, 'ok');
    }
  } catch (error) {
    toast(error.message, 'error');
  } finally {
    hubBusy = false;
    controls.forEach(([item, disabled]) => { item.disabled = disabled; });
  }

  if (state.route === 'hub' && state.user) route();
}

async function renderHub() {
  const view = $('#view');

  view.innerHTML = `
    ${pageHeader(t('Hub'), t('The parsers and scenarios your engine detects attacks with.'), `
        <button class="btn secondary" data-hub-update>${t('Refresh index')}</button>
        <button class="btn secondary" data-hub-upgrade>${t('Upgrade all')}</button>`)}
    <div class="figures" id="hub-summary">${spinner()}</div>
    <div class="filter-bar">
      ${field('hub-search', t('Search'), `<input type="search" id="hub-search" placeholder="${t('Name or description')}" value="${esc(hubFilter.search)}">`)}
      ${field('hub-category', t('Type'), '<select id="hub-category"></select>')}
      <label class="checkbox"><input type="checkbox" id="hub-installed" ${hubFilter.installedOnly ? 'checked' : ''}>${t('Installed only')}</label>
      <span class="hint" id="hub-count" role="status"></span>
    </div>
    <div class="panel"><div id="hub-items">${spinner()}</div></div>
    <section class="block">
      <h3>${t('Your own files')}</h3>
      <div id="hub-local">${spinner()}</div>
    </section>`;

  let status;

  try {
    status = await api('/api/hub');
  } catch (error) {
    if (error.name === 'AbortError') throw error;
    view.innerHTML = `${pageHeader(t('Hub'), '')}${errorBox(error.message, true)}`;

    return;
  }

  state.cache.updatedAt = status.generated_at;
  hubData = status;
  renderHubLists();

  $('#hub-search').addEventListener('input', (event) => {
    hubFilter.search = event.target.value;
    renderHubLists();
  });

  $('#hub-installed').addEventListener('change', (event) => {
    hubFilter.installedOnly = event.target.checked;
    renderHubLists();
  });

  $('#hub-category').addEventListener('change', (event) => {
    hubFilter.category = event.target.value;
    renderHubLists();
  });

  $('[data-hub-update]').addEventListener('click', (event) => hubAction('/api/hub/update', {}, event.currentTarget));

  $('[data-hub-upgrade]').addEventListener('click', (event) => {
    if (!confirm(t('Upgrade every installed item and reload the engine?'))) return;

    hubAction('/api/hub/upgrade', {}, event.currentTarget);
  });
}

// Static texts in index.html are English; swap them once at startup.
function translatePage() {
  if (document.documentElement) document.documentElement.lang = lang;
  if (lang === 'en') return;
  $$('[data-i18n]').forEach((el) => { el.textContent = t(el.textContent.trim()); });
  $$('[data-i18n-label]').forEach((el) => {
    el.setAttribute('aria-label', t(el.getAttribute('aria-label')));
    if (el.title) el.title = t(el.title);
  });
}

translatePage();
applySidebar(sidebarCollapsed);

// Every view is rendered from strings, so a reload is the whole switch. The
// beforeunload guard still protects unsaved configuration edits.
$('#lang-toggle')?.addEventListener('click', () => {
  try { localStorage.setItem(LANG_KEY, lang === 'de' ? 'en' : 'de'); } catch { /* ignore */ }
  location.reload();
});

boot();
