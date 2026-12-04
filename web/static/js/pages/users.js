/* Users: every device that uses Sentinel, with a per-user traffic report (graph, categories, sites, threats). */
import { $, api, countUp, fmt, html, icon, poll, sevBadge, timeAgo } from '../core.js';
import { openModal, toast } from '../ui.js';
import { initShell, markUpdated } from '../shell.js';
import { setSeries, trafficChart } from '../charts.js';
import { openDetails } from '../details.js';

const REFRESH_MS = 10000;
initShell();
const body = $('#clients-body');
const rangeSelect = $('#range');
let clients = [];

const name = (c) => c.hostname ? html`<span class="cell-strong">${c.hostname}</span> <span class="cell-dim">${c.client_ip}</span>`
  : html`<span class="cell-strong">${c.client_ip}</span>`;
const catLabel = (c) => c ? html`<span style="color:${c.color}">${c.name}</span>` : html`<span class="cell-dim">—</span>`;

function row(c, i) {
  return html`
    <tr class="row-click" data-index="${i}" tabindex="0" title="Click for this user's traffic report">
      <td><span class="user-cell"><span class="avatar">${icon('router', 'icon-sm')}</span>${name(c)}</span></td>
      <td>${fmt.int(c.queries)}</td>
      <td class="${c.blocked ? 'tone-amber' : 'cell-dim'}">${fmt.int(c.blocked)}</td>
      <td class="${c.threats ? 'tone-red' : 'cell-dim'}">${fmt.int(c.threats)}</td>
      <td class="cell-dim">${fmt.int(c.domains)}</td>
      <td>${catLabel(c.top_category)}</td>
      <td class="cell-dim" title="${fmt.dateTime(c.last_seen)}">${timeAgo(c.last_seen)}</td>
    </tr>`;
}

async function load() {
  const { data } = await api(`/api/clients?range=${rangeSelect.value}`);
  clients = data.clients;
  Object.entries(data.summary).forEach(([key, value]) => countUp($(`#kpi-${key}`), value, { duration: 700 }));
  body.innerHTML = clients.length ? html`${clients.map(row)}`
    : html`<tr><td colspan="7"><div class="empty-state">${icon('users', 'empty-icon')}<p>No device has used Sentinel in this period.</p></div></td></tr>`;
  markUpdated();
}

const stat = (label, value, tone = '') => html`
  <div class="metric"><div class="metric-label">${label}</div><div class="metric-value ${tone}">${value}</div></div>`;

function bars(items, empty) {
  if (!items.length) return html`<p class="muted-note">${empty}</p>`;
  const max = Math.max(...items.map((i) => i.count));
  return html`<div class="mini-list">${items.map((i) => html`
    <div class="mini-row${i.domain ? ' row-click' : ''}" ${i.domain ? html`data-domain="${i.domain}"` : ''}>
      <div class="mini-head"><span class="cell-wrap" style="${i.category ? `color:${i.category.color}` : ''}">${i.domain || i.category.name}</span>
        <span class="cell-dim">${fmt.int(i.count)}</span></div>
      <div class="mini-bar"><span style="width:${(i.count / max) * 100}%;${i.category ? `background:${i.category.color}` : ''}"></span></div>
    </div>`)}</div>`;
}

function threatTable(threats) {
  if (!threats.length) return html`<p class="muted-note">No blocked lookups for this user.</p>`;
  return html`<div class="table-wrap"><table class="table">
    <thead><tr><th>Time</th><th>Domain</th><th>Category</th><th>Severity</th></tr></thead>
    <tbody>${threats.map((t, i) => html`
      <tr class="row-click" data-threat="${i}"><td class="cell-dim">${fmt.dateTime(t.ts)}</td><td class="cell-strong cell-wrap">${t.domain}</td>
        <td>${catLabel(t.category)}</td><td>${sevBadge(t.severity)}</td></tr>`)}</tbody></table></div>`;
}

async function openReport(client) {
  const range = rangeSelect.value;
  const modal = openModal({
    title: `${client.hostname || client.client_ip} · traffic report (${range === '7d' ? 'last 7 days' : 'last 24 hours'})`,
    wide: true,
    body: html`<div id="report"><p class="muted-note">Loading…</p></div>`,
    actions: [{ label: 'Close', variant: 'ghost' }],
  });
  try {
    const { data } = await api(`/api/clients/detail?ip=${encodeURIComponent(client.client_ip)}&range=${range}`);
    const box = $('#report');
    if (!box) return;
    const s = data.summary;
    box.innerHTML = html`
      <div class="metrics">
        ${stat('Queries', fmt.int(s.queries))}
        ${stat('Blocked', fmt.int(s.blocked), s.blocked ? 'tone-amber' : '')}
        ${stat('Threats', fmt.int(s.threats), s.threats ? 'tone-red' : '')}
        ${stat('Sites visited', fmt.int(s.domains))}
      </div>
      <h3 class="kv-heading">${icon('chart-column', 'icon-sm')} Query traffic</h3>
      <div class="report-chart"><canvas id="report-chart"></canvas></div>
      <div class="report-grid">
        <div><h3 class="kv-heading">${icon('circle-x', 'icon-sm')} Blocked categories</h3>${bars(data.categories, 'Nothing blocked.')}</div>
        <div><h3 class="kv-heading">${icon('shield-off', 'icon-sm')} Most blocked domains</h3>${bars(data.blocked_sites, 'Nothing blocked.')}</div>
        <div><h3 class="kv-heading">${icon('globe', 'icon-sm')} Top sites</h3>${bars(data.top_sites, 'No allowed lookups.')}</div>
      </div>
      <h3 class="kv-heading">${icon('triangle-alert', 'icon-sm')} Recent blocked lookups</h3>
      ${threatTable(data.threats)}
      <p class="muted-note">First seen ${fmt.dateTime(s.first_seen)} · last seen ${fmt.dateTime(s.last_seen)}. Click a domain for its details and IP addresses.</p>`;
    const chart = trafficChart($('#report-chart'));
    setSeries(chart, data.traffic.labels, [data.traffic.allowed, data.traffic.blocked]);
    box.addEventListener('click', (event) => {
      const t = data.threats[Number(event.target.closest('[data-threat]')?.dataset.threat)];
      const domain = t?.domain || event.target.closest('[data-domain]')?.dataset.domain;
      if (!domain) return;
      modal.close();
      openDetails({
        title: domain,
        domain,
        incoming: [['Device (client IP)', data.client_ip], ['Asked for', domain],
          t && ['Time', new Date(t.ts * 1000).toLocaleString('en-US')], t && ['Record type', t.qtype]],
        outgoing: t ? [['Result', html`<span class="tone-red">BLOCKED</span>`], ['Answer sent', 'NXDOMAIN, from the response policy zone'],
          ['Category', catLabel(t.category)], ['Blocked by', t.source_label], ['Severity', sevBadge(t.severity)]]
          : [['Result', 'see the verdict below']],
      });
    });
  } catch (error) {
    const box = $('#report');
    if (box) box.innerHTML = html`<p class="muted-note">${error.message}</p>`;
  }
}

body.addEventListener('click', (event) => {
  const tr = event.target.closest('tr[data-index]');
  if (tr) openReport(clients[Number(tr.dataset.index)]);
});
body.addEventListener('keydown', (event) => {
  const tr = event.target.closest('tr[data-index]');
  if (tr && event.key === 'Enter') openReport(clients[Number(tr.dataset.index)]);
});
rangeSelect.addEventListener('change', () => load().catch((e) => toast(e.message, 'error')));
poll(load, REFRESH_MS, (e) => toast(e.message, 'error'));
