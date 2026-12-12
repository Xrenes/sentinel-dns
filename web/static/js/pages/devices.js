/* Devices: every client that uses Sentinel as its DNS server, with live status. A row opens the device's own page. */
import { $, api, countUp, fmt, html, icon, poll, timeAgo } from '../core.js';
import { segmented } from '../ui.js';
import { initShell, markUpdated } from '../shell.js';

const REFRESH_MS = 10000;

initShell();
const body = $('#device-body');
const search = $('#device-filter').elements.q;
let range = '24h';
let devices = [];

const deviceHref = (ip) => `/devices/${encodeURIComponent(ip)}`;

function status(device) {
  return device.active
    ? html`<span class="badge badge-green"><span class="dot dot-green pulse"></span>Active now</span>`
    : html`<span class="badge badge-muted">Idle</span>`;
}

function row(device) {
  const href = deviceHref(device.client_ip);
  return html`
    <tr class="row-click" data-href="${href}" title="Open ${device.hostname || device.client_ip}">
      <td><a class="device-link" href="${href}">${icon('monitor-smartphone', 'icon-sm')}<span class="cell-strong">${device.hostname || 'Unnamed device'}</span></a>
        <div class="cell-dim device-ip">${device.client_ip}</div></td>
      <td>${status(device)}</td>
      <td class="num">${fmt.int(device.queries)}</td>
      <td class="num ${device.blocked ? 'tone-amber' : 'cell-dim'}">${fmt.int(device.blocked)}</td>
      <td class="num ${device.threats ? 'tone-red' : 'cell-dim'}">${fmt.int(device.threats)}</td>
      <td class="num">${fmt.int(device.domains)}</td>
      <td>${device.top_category ? html`<span style="color:${device.top_category.color}">${device.top_category.name}</span>` : html`<span class="cell-dim">—</span>`}</td>
      <td class="cell-dim" title="${new Date(device.last_seen * 1000).toLocaleString('en-US')}">${timeAgo(device.last_seen)}</td>
      <td class="actions">${icon('chevron-right', 'icon-sm')}</td>
    </tr>`;
}

function render() {
  const term = search.value.trim().toLowerCase();
  const shown = devices.filter((d) => !term || d.client_ip.includes(term) || (d.hostname || '').toLowerCase().includes(term));
  if (!devices.length) {
    body.innerHTML = html`<tr><td colspan="9" class="empty">No device has used Sentinel in this time range yet.</td></tr>`;
  } else if (!shown.length) {
    body.innerHTML = html`<tr><td colspan="9" class="empty">No device matches "${search.value.trim()}".</td></tr>`;
  } else {
    body.innerHTML = html`${shown.map(row)}`;
  }
}

async function load() {
  const { data } = await api(`/api/clients?range=${range}`);
  devices = data.clients;
  const s = data.summary;
  countUp($('#kpi-devices'), s.users, { duration: 700 });
  countUp($('#kpi-active'), s.active, { duration: 700 });
  countUp($('#kpi-queries'), s.queries, { duration: 700 });
  countUp($('#kpi-blocked'), s.blocked, { duration: 700 });
  $('#kpi-threats').textContent = `${fmt.int(s.threats)} threats`;
  $('#kpi-devices-note').textContent = `used Sentinel in the last ${range === '7d' ? '7 days' : '24 hours'}`;
  render();
  markUpdated();
}

body.addEventListener('click', (event) => {
  if (event.target.closest('a')) return;  // the name link navigates by itself (and opens in a new tab with Ctrl)
  const href = event.target.closest('[data-href]')?.dataset.href;
  if (href) window.location.href = href;
});
search.addEventListener('input', render);
$('#device-filter').addEventListener('submit', (event) => event.preventDefault());
segmented($('#range-switch'), (value) => {
  range = value;
  load().catch(() => {});
});
poll(load, REFRESH_MS, () => {
  if (!devices.length) body.innerHTML = html`<tr><td colspan="9" class="empty">Could not load the devices.</td></tr>`;
});
