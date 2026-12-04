/* One device's traffic report: totals, graph, blocked categories, top sites and recent blocked lookups. */
import { $, api, fmt, html, icon, isAdmin, sevBadge } from './core.js';
import { openModal, toast } from './ui.js';
import { setSeries, trafficChart } from './charts.js';
import { openDetails } from './details.js';

const catLabel = (c) => c ? html`<span style="color:${c.color}">${c.name}</span>` : html`<span class="cell-dim">—</span>`;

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

/** Open one device's traffic report; client = { client_ip, hostname }, range = "24h" | "7d". */
export async function openReport(client, range = '24h', onRenamed = () => {}) {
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
      <form class="rename-bar" id="rename-form">
        ${icon('router', 'icon-sm')}<span class="cell-dim">${data.client_ip}</span>
        ${isAdmin ? html`<input class="input" name="name" maxlength="40" placeholder="Name this device, e.g. Ali's phone" value="${data.hostname || ''}" aria-label="Device name">
          <button class="btn btn-primary" type="submit">${icon('save', 'icon-sm')}<span>Save name</span></button>`
          : html`<span class="cell-strong">${data.hostname || 'unnamed device'}</span>`}
      </form>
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
    $('#rename-form').addEventListener('submit', async (event) => {
      event.preventDefault();
      const name = event.target.elements.name?.value.trim() ?? '';
      try {
        await api('/api/clients/name', { method: 'PUT', body: { ip: data.client_ip, name } });
        toast(name ? `${data.client_ip} is now "${name}"` : `Name removed from ${data.client_ip}`, 'success');
        $('#modal-title').textContent = $('#modal-title').textContent.replace(/^[^·]*·/, `${name || data.client_ip} ·`);
        onRenamed();
      } catch (error) {
        toast(error.message, 'error');
      }
    });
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
        incoming: [['Device', data.hostname ? `${data.hostname} (${data.client_ip})` : data.client_ip], ['Asked for', domain],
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

