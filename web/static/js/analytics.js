/* Dashboard → traffic analysis (range-based): KPIs, traffic, latency and top lists. */
import { $, animateBars, api, countUp, fmt, html, poll } from './core.js';
import { segmented, toast } from './ui.js';
import { markUpdated } from './shell.js';
import { COLORS, latencyChart, setSeries, trafficChart } from './charts.js';

const REFRESH_MS = 30000;
const RANGE_NOTES = { '24h': 'Last 24 hours, hourly buckets', '7d': 'Last 7 days, daily buckets' };

const charts = {
  traffic: trafficChart($('#traffic-chart')),
  latency: latencyChart($('#latency-chart')),
};
let range = '24h';
let stopPolling = null;
let clients = [];
let requestSeq = 0;  // only the newest request may render (range switches race slow responses)

function renderKpis(kpis) {
  countUp($('#kpi-total'), kpis.total);
  countUp($('#kpi-block-rate'), kpis.block_rate, { decimals: 1, suffix: '%' });
  countUp($('#kpi-latency'), kpis.avg_ms, { decimals: 1, suffix: 'ms' });
  countUp($('#kpi-clients'), kpis.clients);
  $('#kpi-domains').textContent = `${fmt.int(kpis.domains)} unique domains`;
  $('#kpi-blocked').textContent = `${fmt.int(kpis.blocked)} blocked`;
  $('#kpi-cache').textContent = `${fmt.pct(kpis.cache_rate)} cache hit rate`;
}

function renderTopList(el, rows, { name, note, color, clickable = false }) {
  if (!rows.length) {
    el.innerHTML = html`<p class="empty">No data in this window.</p>`;
    return;
  }
  const max = Math.max(...rows.map((row) => row.count));
  el.innerHTML = html`${rows.map((row, i) => html`
    <div class="top-row fade-in${clickable ? ' row-click' : ''}" style="animation-delay:${i * 45}ms" data-row="${i}">
      <span class="top-name" title="${name(row)}">${name(row)}${note(row) ? html`<small>${note(row)}</small>` : ''}</span>
      <span class="top-count">${fmt.int(row.count)}</span>
      <span class="top-bar"><span data-scale="${(row.count / max) * 100}" style="--bar:${color(row)}"></span></span>
    </div>`)}`;
  animateBars(el);
}

async function load() {
  const seq = ++requestSeq;
  const { data } = await api(`/api/analytics?range=${range}`);
  if (seq !== requestSeq) return;
  renderKpis(data.kpis);
  setSeries(charts.traffic, data.traffic.labels, [data.traffic.allowed, data.traffic.blocked]);
  setSeries(charts.latency, data.traffic.labels, [data.traffic.avg_ms, data.traffic.cache_rate]);
  renderTopList($('#top-domains'), data.top_domains, { name: (r) => r.domain, note: () => '', color: () => COLORS.blue });
  renderTopList($('#top-blocked'), data.top_blocked, {
    name: (r) => r.domain, note: (r) => r.category?.name || '', color: (r) => r.category?.color || COLORS.red,
  });
  renderTopList($('#top-clients'), data.top_clients, {
    name: (r) => r.hostname || r.client_ip,
    note: (r) => (r.hostname ? r.client_ip : 'unnamed device'),
    color: (r) => (r.blocked / r.count > 0.3 ? COLORS.red : COLORS.green),
    clickable: true,
  });
  clients = data.top_clients;
  markUpdated();
}

function start() {
  stopPolling?.();
  stopPolling = poll(load, REFRESH_MS, (error) => toast(error.message, 'error'));
}

segmented($('#range-switch'), (value) => {
  range = value;
  $('#range-note').textContent = RANGE_NOTES[value];
  start();
});
start();

$('#top-clients').addEventListener('click', (event) => {
  const client = clients[Number(event.target.closest('[data-row]')?.dataset.row)];
  if (client) window.location.href = `/devices/${encodeURIComponent(client.client_ip)}`;  // the device's own page
});
