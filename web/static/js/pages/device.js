/* One device's own page: status, controls (cut off, block an app, its rules), apps with estimated time,
   traffic, top sites, blocked lookups and a live feed of everything it looks up. */
import { $, api, countUp, ctx, fmt, html, icon, isAdmin, poll, sevBadge, timeAgo } from '../core.js';
import { confirmDialog, segmented, toast, withBusy } from '../ui.js';
import { initShell, markUpdated } from '../shell.js';
import { setSeries, trafficChart } from '../charts.js';
import { openDetails } from '../details.js';

const REPORT_MS = 15000;
const LIVE_MS = 4000;
const PAGE = 50;
const MAX_ROWS = 400;

initShell();
const ip = ctx.device;
const chart = trafficChart($('#device-chart'));
const filter = $('#activity-filter');
const feed = $('#activity-body');
let range = '24h';
let report = null;
let rows = [];  // activity shown, newest first
let next = null;  // cursor of the next older page
let appFilter = null;  // {key, name} when the feed shows one app
let live = true;
let feedSeq = 0;
let protectionOn = ctx.protection?.enabled !== false;

const label = () => (report?.hostname ? `${report.hostname} (${ip})` : ip);
const minutes = (value) => {
  if (!value) return '0 min';
  if (value < 60) return `${value} min`;
  return `${Math.floor(value / 60)} h ${value % 60} min`;
};
const catName = (c) => (c ? html`<span style="color:${c.color}">${c.name}</span>` : html`<span class="cell-dim">—</span>`);

/* ---------- report: header, KPIs, apps, chart, top lists, rules ---------- */

function renderHead(data) {
  $('#device-name').textContent = data.hostname || 'Unnamed device';
  document.title = `${data.hostname || ip} · Devices · Sentinel DNS`;
  const status = $('#device-status');
  status.className = `badge ${data.active ? 'badge-green' : 'badge-muted'}`;
  status.innerHTML = data.active ? html`<span class="dot dot-green pulse"></span>Active now` : html`Idle`;
  $('#device-seen').textContent = data.last_seen ? `last lookup ${timeAgo(data.last_seen)}` : 'no lookups yet';
  const input = $('#rename-form')?.elements.name;
  if (input && document.activeElement !== input) input.value = data.hostname || '';
}

function renderKpis(s) {
  countUp($('#kpi-queries'), s.queries, { duration: 700 });
  countUp($('#kpi-blocked'), s.blocked, { duration: 700 });
  $('#kpi-sites').textContent = `${fmt.int(s.domains)} different names`;
  $('#kpi-threats').textContent = `${fmt.int(s.threats)} threats (high or critical)`;
  $('#kpi-time').textContent = minutes(s.minutes);
  $('#kpi-apps').textContent = `${fmt.int(s.apps)} apps and sites`;
  $('#kpi-last').textContent = s.last_seen ? fmt.time(s.last_seen) : '—';
  $('#kpi-first').textContent = s.first_seen ? `first in range ${fmt.dateTime(s.first_seen)}` : 'nothing in this range';
}

function renderApps(apps) {
  const box = $('#app-list');
  if (!apps.length) {
    box.innerHTML = html`<p class="muted-note">No lookups in this range.</p>`;
    return;
  }
  const max = Math.max(...apps.map((a) => a.minutes || 0), 1);
  box.innerHTML = html`${apps.map((app, i) => html`
    <button class="app-row${appFilter?.key === app.key ? ' is-active' : ''}" type="button" data-app="${i}" title="Show only ${app.name} in the live activity">
      <span class="app-name"><span class="app-kind app-kind-${app.kind}">${app.kind === 'site' ? 'site' : app.kind === 'app' ? 'app' : app.kind === 'platform' ? 'app' : 'lab'}</span>${app.name}</span>
      <span class="app-time" title="Estimated time in use">${app.minutes ? `≈ ${minutes(app.minutes)}` : '< 1 min'}</span>
      <span class="app-bar"><span style="width:${Math.max(2, ((app.minutes || 0) / max) * 100)}%"></span></span>
      <span class="app-meta">${fmt.int(app.lookups)} lookups${app.blocked ? html` · <span class="tone-red">${fmt.int(app.blocked)} blocked</span>` : ''} · ${fmt.int(app.domain_count)} names · last ${timeAgo(app.last_seen)}</span>
    </button>`)}`;
}

function bars(items, empty, nameOf) {
  if (!items.length) return html`<p class="muted-note">${empty}</p>`;
  const max = Math.max(...items.map((i) => i.count));
  return html`<div class="mini-list">${items.map((item) => html`
    <div class="mini-row${item.domain ? ' row-click' : ''}" ${item.domain ? html`data-domain="${item.domain}" title="Click for its real IP addresses"` : ''}>
      <div class="mini-head"><span class="cell-wrap">${nameOf(item)}</span><span class="cell-dim">${fmt.int(item.count)}</span></div>
      <div class="mini-bar"><span style="width:${(item.count / max) * 100}%;${item.category ? `background:${item.category.color}` : ''}"></span></div>
    </div>`)}</div>`;
}

function renderLists(data) {
  $('#top-sites').innerHTML = bars(data.top_sites, 'No allowed lookups in this range.', (i) => i.domain);
  $('#blocked-categories').innerHTML = bars(data.categories, 'Nothing was blocked for this device.', (i) => catName(i.category));
  $('#blocked-sites').innerHTML = bars(data.blocked_sites, 'Nothing was blocked for this device.',
    (i) => html`<span${i.category ? html` style="color:${i.category.color}"` : ''}>${i.domain}</span>`);
}

function ruleText(rule) {
  if (rule.domain === '*') return html`<span class="tone-red">the whole Internet</span>`;
  return rule.domain;
}

function renderRules(rules) {
  const box = $('#device-rules');
  if (!box) return;
  const cut = rules.find((r) => r.own && r.domain === '*' && r.action === 'block');
  $('#net-state').innerHTML = cut
    ? html`<span class="badge badge-red">${icon('ban', 'icon-sm')}CUT OFF</span> Only the lab's own names work for this device.`
    : html`<span class="badge badge-green">${icon('circle-check', 'icon-sm')}ALLOWED</span> This device can use the Internet (with the normal firewall).`;
  $('#cut-off').hidden = Boolean(cut);
  $('#restore').hidden = !cut;
  $('#rules-paused').hidden = protectionOn || !rules.length;
  if (!rules.length) {
    box.innerHTML = html`<p class="muted-note">No rules just for this device: it gets the same firewall as everyone.</p>`;
    return;
  }
  box.innerHTML = html`<div class="table-wrap"><table class="table">
    <thead><tr><th>Action</th><th>Domain</th><th>For</th><th>Note</th><th>Added</th><th class="actions"></th></tr></thead>
    <tbody>${rules.map((rule) => html`<tr>
      <td><span class="badge ${rule.action === 'allow' ? 'badge-green' : 'badge-red'}">${rule.action === 'allow' ? 'ALLOW' : 'BLOCK'}</span></td>
      <td class="cell-strong cell-wrap">${ruleText(rule)}</td>
      <td class="cell-dim">${rule.own ? 'this device' : `subnet ${rule.client}`}</td>
      <td class="cell-dim cell-wrap">${rule.note || '—'}</td>
      <td class="cell-dim">${fmt.dateTime(rule.created_at)}</td>
      <td class="actions">${rule.own ? html`<button class="btn btn-ghost" type="button" data-rule="${rule.id}">${icon('trash-2', 'icon-sm')}<span>Remove</span></button>`
        : html`<a class="btn btn-ghost" href="/policies">${icon('shield', 'icon-sm')}<span>Firewall</span></a>`}</td>
    </tr>`)}</tbody></table></div>`;
}

function fillServices(services) {
  const select = $('#service-select');
  if (!select || select.options.length) return;
  select.innerHTML = html`${services.map((s) => html`<option value="${s.key}">${s.name}</option>`)}`;
}

async function loadReport() {
  const { data } = await api(`/api/clients/detail?ip=${encodeURIComponent(ip)}&range=${range}`);
  report = data;
  renderHead(data);
  renderKpis({ ...data.summary, last_seen: data.last_seen });
  renderApps(data.apps);
  setSeries(chart, data.traffic.labels, [data.traffic.allowed, data.traffic.blocked]);
  renderLists(data);
  if (isAdmin) {
    fillServices(data.services);
    renderRules(data.rules);
  }
  markUpdated();
}

/* ---------- live activity ---------- */

function activityRow(item, fresh) {
  const blocked = item.action === 'blocked';
  return html`
    <tr class="row-click${fresh ? ' row-enter' : ''}" data-id="${item.id}" title="Click for details and real IP addresses">
      <td class="cell-dim" title="${new Date(item.ts * 1000).toLocaleString('en-US')}">${fmt.time(item.ts)}</td>
      <td class="cell-strong cell-wrap">${item.domain}</td>
      <td class="cell-dim cell-wrap">${item.app}</td>
      <td><span class="rtype rtype-${item.qtype}">${item.qtype}</span></td>
      <td>${blocked ? html`<span class="badge badge-red">BLOCKED</span>${item.category ? html` <span class="cell-dim">${item.category.name}</span>` : ''}`
        : html`<span class="badge badge-green">ALLOWED</span>`}</td>
    </tr>`;
}

function renderFeed(freshIds = new Set()) {
  if (!rows.length) {
    const what = appFilter ? `for ${appFilter.name} ` : '';
    feed.innerHTML = html`<tr><td colspan="5" class="empty">No lookups ${what}match these filters yet.</td></tr>`;
  } else {
    feed.innerHTML = html`${rows.map((item) => activityRow(item, freshIds.has(item.id)))}`;
  }
  $('#older').hidden = !next;
}

function feedQuery(extra = {}) {
  const params = new URLSearchParams({ ip, limit: String(PAGE) });
  new FormData(filter).forEach((value, key) => { if (value) params.set(key, String(value).trim()); });
  if (appFilter) params.set('app', appFilter.key);
  Object.entries(extra).forEach(([key, value]) => params.set(key, value));
  return params.toString();
}

async function loadFeed() {
  const seq = ++feedSeq;
  const { data } = await api(`/api/clients/activity?${feedQuery()}`);
  if (seq !== feedSeq) return;
  rows = data.items;
  next = data.next;
  renderFeed();
}

async function pollFeed() {
  if (!live) return;
  if (!rows.length) {
    await loadFeed();
    return;
  }
  const seq = feedSeq;
  const { data } = await api(`/api/clients/activity?${feedQuery({ after: String(rows[0].id), limit: '200' })}`);
  if (seq !== feedSeq || !data.items.length) return;
  rows = [...data.items, ...rows].slice(0, MAX_ROWS);
  if (rows.length >= MAX_ROWS) next = [rows[rows.length - 1].ts, rows[rows.length - 1].id];
  renderFeed(new Set(data.items.map((item) => item.id)));
}

async function loadOlder() {
  if (!next) return;
  const seq = feedSeq;
  const { data } = await api(`/api/clients/activity?${feedQuery({ before: next.join(',') })}`);
  if (seq !== feedSeq) return;
  rows = [...rows, ...data.items];
  next = data.next;
  renderFeed();
}

function setAppFilter(app) {
  appFilter = app && appFilter?.key !== app.key ? { key: app.key, name: app.name } : null;
  const chip = $('#app-filter');
  chip.hidden = !appFilter;
  chip.innerHTML = appFilter ? html`${appFilter.name} ${icon('x', 'icon-sm')}` : '';
  if (report) renderApps(report.apps);
  loadFeed().catch((error) => toast(error.message, 'error'));
  if (appFilter) $('#activity-panel').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function showLookup(item) {
  const blocked = item.action === 'blocked';
  openDetails({
    title: item.domain,
    domain: item.domain,
    incoming: [['Device', label()], ['Asked for', item.domain], ['Time', new Date(item.ts * 1000).toLocaleString('en-US')],
      ['Record type', item.qtype], ['App / site', item.app]],
    outgoing: blocked
      ? [['Result', html`<span class="tone-red">BLOCKED</span>`], ['Answer sent', `${item.rcode}, from the response policy zone`],
        ['Category', catName(item.category)], ['Blocked by', item.source_label || '—'], ['Severity', sevBadge(item.severity)]]
      : [['Result', html`<span class="tone-green">ALLOWED</span>`], ['Answer sent', item.rcode]],
  });
}

function showDomain(domain) {
  openDetails({
    title: domain,
    domain,
    incoming: [['Device', label()], ['Asked for', domain]],
    outgoing: [['Result', 'see the current verdict below']],
  });
}

/* ---------- controls (admin) ---------- */

async function change(task, success) {
  try {
    await task();
    toast(success, 'success');
  } catch (error) {
    toast(error.message, 'error');
  }
  await loadReport().catch(() => {});
}

function setupControls() {
  $('#rename-form')?.addEventListener('submit', async (event) => {
    event.preventDefault();
    const name = event.target.elements.name.value.trim();
    await change(() => api('/api/clients/name', { method: 'PUT', body: { ip, name } }),
      name ? `${ip} is now "${name}"` : `Name removed from ${ip}`);
  });
  $('#cut-off')?.addEventListener('click', async (event) => {
    const button = event.currentTarget;  // gone from the event after the dialog
    const confirmed = await confirmDialog({
      title: `Cut ${label()} off the Internet?`,
      message: 'Every name is blocked for this device only (other devices are not affected). The lab\'s own names keep working. You can give the Internet back with one click.',
      confirmLabel: 'Cut off',
      confirmIcon: 'ban',
      danger: true,
    });
    if (!confirmed) return;
    await withBusy(button, () => change(
      () => api('/api/policies/device-rules', { method: 'POST', body: { client: ip, action: 'block', everything: true, note: 'Cut off from the device page' } }),
      `${label()} is cut off the Internet`));
  });
  $('#restore')?.addEventListener('click', async (event) => {
    const button = event.currentTarget;
    const cut = report.rules.filter((r) => r.own && r.domain === '*' && r.action === 'block');
    await withBusy(button, () => change(
      () => Promise.all(cut.map((r) => api(`/api/policies/device-rules/${r.id}`, { method: 'DELETE' }))),
      `${label()} has the Internet back`));
  });
  $('#service-form')?.addEventListener('submit', async (event) => {
    event.preventDefault();
    const action = event.submitter?.dataset.action || 'block';
    const select = $('#service-select');
    const name = select.selectedOptions[0]?.textContent || select.value;
    const body = { service: select.value, client: ip };
    if (action === 'remove') {
      await change(() => api('/api/policies/services/remove', { method: 'POST', body }), `${name}: rules for this device removed`);
    } else {
      await change(() => api('/api/policies/services', { method: 'POST', body: { ...body, action } }),
        action === 'block' ? `${name} is blocked on ${label()}` : `${name} is always allowed on ${label()}`);
    }
  });
  $('#device-rules')?.addEventListener('click', async (event) => {
    const id = event.target.closest('[data-rule]')?.dataset.rule;
    if (!id) return;
    await change(() => api(`/api/policies/device-rules/${id}`, { method: 'DELETE' }), 'Rule removed');
  });
}

/* ---------- wiring ---------- */

$('#app-list').addEventListener('click', (event) => {
  const app = report?.apps[Number(event.target.closest('[data-app]')?.dataset.app)];
  if (app) setAppFilter(app);
});
$('#app-filter').addEventListener('click', () => setAppFilter(null));
['#top-sites', '#blocked-sites'].forEach((selector) => $(selector).addEventListener('click', (event) => {
  const domain = event.target.closest('[data-domain]')?.dataset.domain;
  if (domain) showDomain(domain);
}));
feed.addEventListener('click', (event) => {
  const id = Number(event.target.closest('[data-id]')?.dataset.id);
  const item = rows.find((r) => r.id === id);
  if (item) showLookup(item);
});
let typing = null;
filter.addEventListener('input', () => {
  clearTimeout(typing);
  typing = setTimeout(() => loadFeed().catch(() => {}), 300);
});
filter.addEventListener('submit', (event) => event.preventDefault());
$('#older').addEventListener('click', (event) => withBusy(event.currentTarget, loadOlder));
$('#live-toggle').addEventListener('click', (event) => {
  live = !live;
  event.currentTarget.classList.toggle('is-on', live);
  event.currentTarget.setAttribute('aria-pressed', String(live));
});
segmented($('#range-switch'), (value) => {
  range = value;
  loadReport().catch((error) => toast(error.message, 'error'));
});
document.addEventListener('sentinel:protection', (event) => {
  protectionOn = event.detail.enabled !== false;
  if (report && isAdmin) renderRules(report.rules);
});

if (isAdmin) setupControls();
poll(loadReport, REPORT_MS, (error) => {
  if (!report) $('#app-list').innerHTML = html`<p class="muted-note">${error.message}</p>`;
});
loadFeed().catch((error) => { feed.innerHTML = html`<tr><td colspan="5" class="empty">${error.message}</td></tr>`; });
poll(pollFeed, LIVE_MS);
