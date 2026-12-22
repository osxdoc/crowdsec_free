/* Console actions shared by the dashboard and list views. */

// English is the key and the fallback; assets/de.js holds the German texts.
const LANG_KEY = 'cswebui.lang';
let lang = '';
try { lang = localStorage.getItem(LANG_KEY) || ''; } catch { /* storage may be unavailable */ }
if (!['en', 'de'].includes(lang)) lang = typeof navigator !== 'undefined' && navigator.language?.startsWith('de') ? 'de' : 'en';

function t(text, ...values) {
  const translated = (lang === 'de' && typeof DE !== 'undefined' && DE[text]) || text;
  return translated.replace(/\{(\d)\}/g, (_, index) => values[index] ?? '');
}

const filterFields = {
  alerts: ['scenario', 'ip', 'value', 'contains', 'decision_type', 'has_active_decision', 'limit', 'since', 'origin', 'include_capi', 'kind'],
  decisions: ['ip', 'range', 'value', 'type', 'origin', 'scope', 'scenario', 'limit'],
  blocklist: ['value', 'scenario', 'limit'],
};

// A filter that is set has to be visible and removable without opening the
// panel: otherwise a short list is a dead end.
function activeFilterChips(kind) {
  const noise = filterNoise[kind] || [];
  const params = state.filters[kind] || {};

  return Object.entries(params)
    .filter(([key, value]) => value !== '' && value != null && !noise.includes(key))
    .map(([key, value]) => ({ key, value: String(value) }));
}

function removeFilter(kind, key) {
  const params = new URLSearchParams(state.filters[kind] || {});
  params.delete(key);
  if (kind === 'alerts' && key === 'value') params.delete('contains');
  rememberFilters(kind, params);
  if (state.route === kind) route();
}
let refreshTimer = null;
let refreshInterval = 0;
let freshnessTimer = null;

function rememberFilters(kind, params) {
  state.filters[kind] = Object.fromEntries(params);
  state.hash = `#/${kind}?${params}`;
  history.replaceState(null, '', state.hash);
}

function filteredLink(kind, key, value) {
  const params = new URLSearchParams({ [key]: value });
  if (kind === 'alerts') params.set('since', state.range);
  return `#/${kind}?${params}`;
}

function freshness(iso) {
  return iso ? t('Updated {0}', relTime(iso)) : t('Timestamp unavailable');
}

function mountRefresh(iso) {
  clearTimeout(refreshTimer);
  clearTimeout(freshnessTimer);
  const toolbar = $('.page-header .toolbar') || $('.page-header');
  if (!toolbar || state.route === 'config' || state.route === 'inspect') return;
  $('.refresh-controls', toolbar)?.remove();
  const controls = document.createElement('div');
  controls.className = 'refresh-controls';
  controls.innerHTML = `
    <span class="hint" data-freshness title="${esc(fmtDate(iso))}">${esc(freshness(iso))}</span>
    <button class="icon-btn" data-refresh type="button" title="${t('Refresh now')}" aria-label="${t('Refresh now')}">
      <svg viewBox="0 0 24 24"><use href="#i-refresh"/></svg>
    </button>
    <details class="menu" data-auto-menu>
      <summary class="icon-btn" title="${t('Auto refresh')}" aria-label="${t('Auto refresh')}">
        <svg viewBox="0 0 24 24"><use href="#i-clock"/></svg>
      </summary>
      <div class="menu-body">
        <span class="menu-title">${t('Auto refresh')}</span>
        <div class="menu-options">
          ${[[0, t('Off')], [30, '30s'], [60, '1m'], [300, '5m']].map(([value, label]) => `<button type="button" data-interval="${value}" class="${refreshInterval === value ? 'active' : ''}">${label}</button>`).join('')}
        </div>
      </div>
    </details>`;
  toolbar.appendChild(controls);
  const updateTime = () => {
    if (!controls.isConnected || !state.user) return;
    $('[data-freshness]', controls).textContent = freshness(iso);
    freshnessTimer = setTimeout(updateTime, 10000);
  };
  updateTime();
  $('[data-refresh]', controls).addEventListener('click', () => route({ inPlace: true }));
  $$('[data-interval]', controls).forEach((option) => {
    option.addEventListener('click', () => {
      refreshInterval = Number(option.dataset.interval);
      $$('[data-interval]', controls).forEach((item) => item.classList.toggle('active', item === option));
      scheduleRefresh();
      $('[data-auto-menu]', controls).removeAttribute('open');
    });
  });
  scheduleRefresh();
}

function scheduleRefresh() {
  clearTimeout(refreshTimer);
  if (!refreshInterval || !state.user || ['config', 'inspect'].includes(state.route)) return;
  refreshTimer = setTimeout(() => {
    if (!state.user) return;
    const active = document.activeElement;
    if (!document.hidden && !$('#modal-root dialog') && !active?.closest('input, select, textarea, form') && !hubBusy) route({ inPlace: true });
    else scheduleRefresh();
  }, refreshInterval * 1000);
}

function csvCell(value) {
  let text = String(value ?? '').trim();
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return `"${text.replace(/"/g, '""')}"`;
}

function sortDate(iso) {
  const timestamp = iso && !iso.startsWith('0001') ? Date.parse(iso) : NaN;
  return Number.isFinite(timestamp) ? timestamp : Number.MAX_SAFE_INTEGER;
}

function enhanceTables(root = $('#view')) {
  $$('table', root).forEach((table) => {
    if (table.dataset.tools || table.hasAttribute('data-no-enhance')) return;
    table.dataset.tools = 'true';
    $$('thead th', table).forEach((th, index) => {
      const label = th.textContent.trim();
      if (!label) return;
      const button = document.createElement('button');
      button.className = 'table-sort';
      button.textContent = label;
      button.setAttribute('aria-label', t('Sort by {0}', label));
      button.addEventListener('click', () => {
        const ascending = th.getAttribute('aria-sort') !== 'ascending';
        $$('th', table).forEach((header) => header.removeAttribute('aria-sort'));
        th.setAttribute('aria-sort', ascending ? 'ascending' : 'descending');
        const rows = $$('tbody tr', table);
        rows.sort((a, b) => {
          const left = a.cells[index]?.dataset.sort ?? a.cells[index]?.textContent.trim() ?? '';
          const right = b.cells[index]?.dataset.sort ?? b.cells[index]?.textContent.trim() ?? '';
          const numeric = a.cells[index]?.dataset.sort != null && b.cells[index]?.dataset.sort != null && Number.isFinite(Number(left)) && Number.isFinite(Number(right));
          const result = numeric ? Number(left) - Number(right) : String(left).localeCompare(String(right), undefined, { numeric: true, sensitivity: 'base' });
          return ascending ? result : -result;
        });
        $('tbody', table).replaceChildren(...rows);
      });
      th.replaceChildren(button);
    });
    if (table.closest('dialog') || table.hasAttribute('data-no-export')) return;
    const tools = document.createElement('div');
    tools.className = 'table-tools';
    const exportButton = document.createElement('button');
    exportButton.className = 'btn secondary';
    exportButton.textContent = t('Export CSV');
    exportButton.title = t('Export the {0} displayed rows', $$('tbody tr', table).length);
    exportButton.addEventListener('click', () => {
      const csv = $$('tr', table).map((row) => Array.from(row.cells).map((cell) => csvCell(cell.textContent)).join(',')).join('\r\n');
      const url = URL.createObjectURL(new Blob(['\uFEFF', csv], { type: 'text/csv;charset=utf-8' }));
      const link = document.createElement('a');
      link.href = url; link.download = `crowdsec-${state.route}.csv`; link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
    tools.appendChild(exportButton);
    const anchor = table.closest('.table-wrap') || table;
    anchor.after(tools);
  });
}

function metricNumber(summary, key, metric) {
  return summary.present && !summary.present[metric] ? '—' : fmtNum(summary[key]);
}

function renderMetricRows(rows, columns) {
  if (!rows?.length) return `<div class="empty">${t('No source metrics exported')}</div>`;
  return `<div class="table-wrap"><table><thead><tr><th>${t('Source')}</th>${columns.map(([, label]) => `<th>${esc(label)}</th>`).join('')}</tr></thead>
    <tbody>${rows.map((row) => `<tr><td class="mono wrap">${esc(row.name)}</td>${columns.map(([key]) => `<td${row.values[key] == null ? '' : ` data-sort="${row.values[key]}"`}>${row.values[key] == null ? '—' : fmtNum(row.values[key])}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
}

function renderHealth(data) {
  if (!data.health) return '';
  const names = { lapi: t('Local API'), database: t('Database'), metrics: t('Metrics'), blocklist: t('Blocklist server') };
  const states = { ok: t('running'), unavailable: t('unavailable'), limited: t('limited'), not_configured: t('not set up') };
  return `<div class="health-grid">${Object.entries(data.health).map(([name, health]) => `<div>
      <span class="health-line"><strong>${esc(names[name] || name)}</strong>
      ${badge(states[health.state] || health.state, health.state === 'ok' ? 'ok' : health.state === 'not_configured' ? 'off' : 'warn')}</span>
      ${health.detail ? `<p class="hint">${esc(health.detail)}</p>` : ''}</div>`).join('')}</div>
    ${data.alert_source === 'api' ? `<p class="hint mt-16">${t('Alert figures are based on at most 1,000 alerts because the database is not readable.')}</p>` : ''}`;
}

function resultCount(count, limit, limited = count >= limit) {
  return `<p class="hint result-count" role="status">${t('{0} shown', fmtNum(count))}${limited ? `. ${t('The limit of {0} is reached, narrow the filters to find other entries.', fmtNum(limit))}` : ''}</p>`;
}

function configDiff(before, after) {
  if (before === after) return t('No changes');
  const a = before.split('\n'), b = after.split('\n');
  let start = 0, end = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) start++;
  while (end < a.length - start && end < b.length - start && a[a.length - end - 1] === b[b.length - end - 1]) end++;
  return [
    ...a.slice(Math.max(0, start - 3), start).map((line) => `  ${line}`),
    ...a.slice(start, a.length - end).map((line) => `- ${line}`),
    ...b.slice(start, b.length - end).map((line) => `+ ${line}`),
    ...a.slice(a.length - end, a.length - end + 3).map((line) => `  ${line}`),
  ].join('\n');
}

async function checkSavedConfig() {
  if (isDirty()) { toast(t('Save your changes before checking the configuration.'), 'error'); return; }
  const button = $('#config-check');
  const editor = $('#config-editor');
  button.disabled = true;
  $('#config-reload').disabled = true;
  try {
    const result = await api('/api/config/check', { method: 'POST', body: {} });
    if (!editor.isConnected) return;
    if (!isDirty()) $('#config-status').textContent = t('Configuration is valid. Reload the engine to apply it.');
    openModal(t('Configuration check'), `<p>${esc(result.message)}</p><pre class="json">${esc(result.output || t('Check completed without errors.'))}</pre>`);
    if (editor.isConnected) $('#config-reload').disabled = isDirty();
  } catch (error) {
    if (editor.isConnected) $('#config-status').textContent = t('Check failed. Fix the configuration before reloading.');
    toast(error.message, 'error');
  } finally { button.disabled = editor.isConnected && isDirty(); }
}

async function renderInspect() {
  const ip = new URLSearchParams(location.hash.split('?')[1] || '').get('ip') || '';
  const lookup = `<form id="ip-lookup" class="lookup">
      <input id="inspect-ip" type="text" aria-label="${t('IP address')}" value="${esc(ip)}" placeholder="192.0.2.1" autocomplete="off" spellcheck="false" required>
      <button class="btn">${t('Look up')}</button>
    </form>`;
  $('#view').innerHTML = `${pageHeader(t('IP address'), '', lookup)}
    <div id="inspect-body">${ip ? spinner() : `<div class="empty">${t('Enter an IP address to see whether it is blocked and what it did.')}</div>`}</div>`;
  $('#ip-lookup').addEventListener('submit', (event) => {
    event.preventDefault();
    openAddress($('#inspect-ip').value.trim());
  });
  if (!ip) return;

  const load = async () => {
    const data = await api(`/api/inspect?${new URLSearchParams({ ip })}`);
    const { own, ranges } = decisionsFor(data.decisions, data.ip);
    const verdict = inspectVerdict(data);
    $('#inspect-body').innerHTML = `
      ${statusBlock(verdict, ipActions(data.ip, { unban: own.length > 0 }))}
      ${data.errors.allowlist ? errorBox(data.errors.allowlist) : ''}
      <div class="panel">
        <div class="panel-head"><h3>${t('Active decisions')}</h3></div>
        ${data.errors.decisions ? errorBox(data.errors.decisions, true) : renderDecisionsTable([...own, ...ranges], false)}
      </div>
      <div class="panel">
        <div class="panel-head"><h3>${t('What it did')}</h3></div>
        ${data.errors.alerts ? errorBox(data.errors.alerts, true) : `<div class="table-wrap">${renderAlertsTable(data.alerts)}</div>${data.alerts.length ? resultCount(data.alerts.length, data.limit, data.alerts_limited) : ''}`}
      </div>`;
  };
  state.reload = load;
  await load();
}

// Accepts what a person pastes: an address or a CIDR range. The server still
// validates; this only decides which action to offer.
function parseAddress(text) {
  const value = String(text || '').trim();
  const [address, bits, extra] = value.split('/');
  if (extra !== undefined) return null;
  const v4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(address) && address.split('.').every((part) => Number(part) <= 255);
  const v6 = !v4 && /^[0-9a-f:]*:[0-9a-f:]*:[0-9a-f:.]*$/i.test(address)
    && address.split('::').length <= 2 && addressBits(address).length === 128;
  if (!v4 && !v6) return null;
  if (bits === undefined) return { value, scope: 'ip' };
  return /^\d{1,3}$/.test(bits) && Number(bits) <= (v4 ? 32 : 128) ? { value, scope: 'range' } : null;
}

function addressBits(address) {
  const binary = (number, width) => number.toString(2).padStart(width, '0');
  if (!address.includes(':')) return address.split('.').map((part) => binary(Number(part), 8)).join('');
  // An IPv4 tail (::ffff:192.0.2.1) is two more groups.
  const groups = address.replace(/(\d+)\.(\d+)\.(\d+)\.(\d+)$/, (_, a, b, c, d) => `${(a * 256 + Number(b)).toString(16)}:${(c * 256 + Number(d)).toString(16)}`);
  const [head, tail] = groups.split('::').map((side) => side.split(':').filter(Boolean));
  const all = tail ? [...head, ...Array(Math.max(0, 8 - head.length - tail.length)).fill('0'), ...tail] : head;
  return all.map((group) => binary(parseInt(group, 16), 16)).join('');
}

// True when `value` covers every address of `target`, itself an IP or a range.
function addressCovers(value, target) {
  const [outer, inner] = [value, target].map((text) => {
    const parsed = parseAddress(text);
    if (!parsed) return null;
    const [address, bits] = parsed.value.split('/');
    const all = addressBits(address);
    return { size: all.length, prefix: all.slice(0, bits === undefined ? all.length : Number(bits)) };
  });
  return Boolean(outer && inner) && outer.size === inner.size && inner.prefix.startsWith(outer.prefix);
}

// The API filters alerts, not decisions, and returns all decisions of a match.
function matchesFilters(decision, params) {
  const covers = (target) => !target || !parseAddress(decision.value) || addressCovers(decision.value, target);
  return covers(params.get('ip')) && covers(params.get('range'))
    && ['value', 'type', 'origin', 'scenario', 'scope'].every((key) => {
      const wanted = params.get(key);
      return !wanted || String(decision[key] ?? '').toLowerCase() === wanted.toLowerCase();
    });
}

// The local API reports the remaining duration and no end date; `until` only
// comes from the blocklist server. Null means no expiry is known.
function minutesLeft(decision, now = Date.now()) {
  const byDate = expiryMinutes(decision.until, now);
  if (byDate !== null) return byDate;
  const match = /^(-)?(?:(\d+)h)?(?:(\d+)m)?(?:([\d.]+)s)?$/.exec(decision.duration || '');
  if (!match || !decision.duration) return null;
  const minutes = Number(match[2] || 0) * 60 + Number(match[3] || 0) + Number(match[4] || 0) / 60;
  return match[1] ? -minutes : minutes;
}

function isActive(decision) {
  const minutes = minutesLeft(decision);
  return minutes === null || minutes > 0;
}

function expiryDate(decision) {
  const minutes = minutesLeft(decision);
  return minutes === null ? '' : fmtDate(new Date(Date.now() + minutes * 60000).toISOString());
}

// The API returns every decision of a matching alert. One community alert
// carries thousands, so keep only those that really cover the address.
function decisionsFor(decisions, ip) {
  const active = (decisions || []).filter((decision) => isActive(decision) && addressCovers(decision.value, ip));
  return {
    own: active.filter((decision) => parseAddress(decision.value).scope === 'ip'),
    ranges: active.filter((decision) => parseAddress(decision.value).scope === 'range'),
  };
}

function inspectVerdict(data) {
  const { own, ranges } = decisionsFor(data.decisions, data.ip);
  const active = [...own, ...ranges];
  const enforced = active.filter((decision) => !decision.simulated);
  if (data.errors?.decisions) return { state: 'unknown', title: t('Status of {0} is unknown', data.ip), detail: t('The active decisions could not be loaded.') };
  if (data.allowlist?.allowlisted) {
    return { state: 'ok', title: t('{0} is allowed', data.ip),
      detail: [data.allowlist.reason, active.length ? t('{0} decision(s) still exist for it.', active.length) : ''].filter(Boolean).join('. ') };
  }
  if (enforced.length === 0 && data.decisions_limited) {
    return { state: 'unknown', title: t('Status of {0} is unknown', data.ip), detail: t('The search limit is reached, there may be more.') };
  }
  if (enforced.length === 0) {
    return { state: 'neutral', title: t('{0} is not blocked', data.ip),
      detail: data.errors?.allowlist ? t('The allowlists could not be checked.')
        : active.length ? t('Only simulated decisions exist.') : t('No active decision covers this address.') };
  }
  const longest = enforced.reduce((a, b) => ((minutesLeft(b) ?? Infinity) > (minutesLeft(a) ?? Infinity) ? b : a));
  const banned = enforced.some((decision) => decision.type === 'ban');
  return {
    state: 'bad',
    title: banned ? t('{0} is blocked', data.ip) : t('{0} has to solve a captcha', data.ip),
    detail: [expiryDate(longest) ? t('Until {0}', expiryDate(longest)) : t('No expiry'),
      ranges.length ? t('Covered by the range {0}', ranges.map((decision) => decision.value).join(', ')) : ''].filter(Boolean).join('. '),
  };
}

function ipActions(ip, { lookup = false, unban = true } = {}) {
  const value = esc(ip);
  return `${lookup ? `<button class="btn secondary" type="button" data-inspect-ip="${value}">${t('Look up')}</button>` : ''}
    <button class="btn secondary" type="button" data-ip-ban="${value}">${t('Ban')}</button>
    ${unban ? `<button class="btn secondary" type="button" data-ip-unban="${value}">${t('Unban')}</button>` : ''}
    <button class="btn secondary" type="button" data-ip-allow="${value}">${t('Add to allowlist')}</button>`;
}

async function unbanAddress(ip, button) {
  button.disabled = true;
  try {
    const data = await api(`/api/inspect?${new URLSearchParams({ ip })}`);
    if (data.errors?.decisions) throw new Error(data.errors.decisions);
    const { own, ranges } = decisionsFor(data.decisions, ip);
    const rangeNote = ranges.length ? t('{0} stays blocked by the range {1}.', ip, ranges.map((decision) => decision.value).join(', ')) : '';
    if (own.length === 0) { toast(rangeNote || t('There is no active decision for {0}.', ip), 'warn'); return; }
    if (!confirm([t('Remove {0} decision(s) for {1}?', own.length, ip), rangeNote].filter(Boolean).join('\n'))) return;

    let removed = 0;
    let failure = '';
    for (const decision of own) {
      try {
        await api(`/api/decisions/${decision.id}`, { method: 'DELETE' });
        removed += 1;
      } catch (error) { failure = error.message; }
    }
    if (removed) { closeModal(); refreshView(); }
    if (failure) toast(t('Removed {0} of {1} decisions: {2}', removed, own.length, failure), 'error');
    else toast(t('Removed {0} decision(s) for {1}', removed, ip), 'ok');
  } catch (error) {
    if (error.name !== 'AbortError') toast(error.message, 'error');
  } finally { button.disabled = false; }
}

async function allowAddress(ip, button) {
  button.disabled = true;
  try {
    const data = await api('/api/allowlists');
    const lists = (data.allowlists || []).filter((list) => !list.console_managed).map((list) => list.name);
    if (lists.length) { showAllowlistForm(null, { value: ip, lists }); return; }
    showAllowlistForm();
    toast(t('There is no allowlist yet. Create one, then add {0}.', ip), 'warn');
  } catch (error) {
    if (error.name !== 'AbortError') toast(error.message, 'error');
  } finally { button.disabled = false; }
}

function openAddress(ip) {
  const hash = `#/inspect?${new URLSearchParams({ ip })}`;
  if (location.hash === hash) route(); else location.hash = hash;
}

function showAllowlistForm(name = null, { value = '', lists = null } = {}) {
  const adding = Boolean(name || lists);
  openModal(name ? t('Add entry to {0}', name) : adding ? t('Add to allowlist') : t('Create allowlist'), `<form id="allowlist-form">
    ${lists ? `<div class="field"><label for="al-list">${t('Allowlist')}</label><select id="al-list">${lists.map((list) => `<option>${esc(list)}</option>`).join('')}</select></div>` : ''}
    ${adding ? `<div class="field"><label for="al-value">${t('IP or range')}</label><input id="al-value" type="text" value="${esc(value)}" required ${value ? '' : 'autofocus'}></div>
      <div class="field"><label for="al-duration">${t('Duration (empty = permanent)')}</label><input id="al-duration" type="text" placeholder="7d"></div>` : `<div class="field"><label for="al-name">${t('Name')}</label><input id="al-name" type="text" maxlength="128" required autofocus></div>`}
    <div class="field"><label for="al-description">${adding ? t('Comment') : t('Description')}</label><input id="al-description" type="text" maxlength="1024" ${adding ? '' : 'required'}></div>
    ${adding ? `<p class="hint">${t('Existing decisions for this value are removed immediately.')}</p>` : ''}
    <div class="form-actions end"><button class="btn secondary" type="button" data-close-modal>${t('Cancel')}</button><button class="btn" type="submit">${adding ? t('Add to allowlist') : t('Create allowlist')}</button></div></form>`, () => {
    $('[data-close-modal]', $('#modal-root'))?.addEventListener('click', closeModal);
    $('#allowlist-form').addEventListener('submit', async (event) => {
      event.preventDefault();
      const form = event.currentTarget;
      const button = $('button[type="submit"]', form);
      if (button.disabled) return;
      button.disabled = true;
      try {
        const target = name || $('#al-list')?.value;
        const body = { description: $('#al-description').value.trim() };
        if (adding) { body.value = $('#al-value').value.trim(); body.duration = $('#al-duration').value.trim(); }
        else body.name = $('#al-name').value.trim();
        await api(adding ? `/api/allowlists/${encodeURIComponent(target)}/items` : '/api/allowlists', { method: 'POST', body });
        if (form.isConnected) closeModal();
        toast(adding ? t('{0} added to {1}', body.value, target) : t('Allowlist created'), 'ok');
        refreshView();
      } catch (error) { toast(error.message, 'error'); }
      finally { button.disabled = false; }
    });
  });
}

async function removeAllowlistEntry(button) {
  const name = button.dataset.allowlistName;
  const value = button.dataset.allowlistValue;
  if (!confirm(value ? t('Remove {0} from {1}?', value, name) : t('Delete allowlist {0} and all its entries?', name))) return;
  button.disabled = true;
  const modal = button.closest('dialog');
  try {
    await api(`/api/allowlists/${encodeURIComponent(name)}${value ? '/items' : ''}`, { method: 'DELETE', ...(value ? { body: { value } } : {}) });
    if (modal?.isConnected) closeModal();
    toast(value ? t('{0} removed from {1}', value, name) : t('Allowlist deleted'), 'ok');
    if (state.route === 'allowlists') route();
  } catch (error) { toast(error.message, 'error'); }
  finally { button.disabled = false; }
}

function handleConsoleAction(event) {
  const target = event.target.closest('[data-inspect-ip], [data-ip-ban], [data-ip-unban], [data-ip-allow], [data-open-search], [data-allowlist-create], [data-allowlist-add], [data-allowlist-remove], [data-config-preview]');
  if (!target) return;
  if (target.hasAttribute('data-inspect-ip')) openAddress(target.dataset.inspectIp);
  else if (target.hasAttribute('data-ip-ban')) showDecisionForm('local', refreshView, target.dataset.ipBan);
  else if (target.hasAttribute('data-ip-unban')) unbanAddress(target.dataset.ipUnban, target);
  else if (target.hasAttribute('data-ip-allow')) allowAddress(target.dataset.ipAllow, target);
  else if (target.hasAttribute('data-open-search')) openPalette();
  else if (target.hasAttribute('data-allowlist-create')) showAllowlistForm();
  else if (target.hasAttribute('data-allowlist-add')) showAllowlistForm(target.dataset.allowlistAdd);
  else if (target.hasAttribute('data-allowlist-remove')) removeAllowlistEntry(target);
  else if (target.hasAttribute('data-config-preview')) openModal(t('Changes in {0}', currentConfig.name || t('Configuration')), `<p class="hint">${t('− as opened, + your draft')}</p><pre class="json config-diff">${esc(configDiff(currentConfig.content, $('#config-editor').value))}</pre>`);
}
