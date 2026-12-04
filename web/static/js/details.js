/* Details window: what came in (the lookup), what went out (Sentinel's answer) and where the name really points. */
import { $, api, html, icon, sevBadge } from './core.js';
import { openModal } from './ui.js';

const row = ([label, value]) => html`<div class="kv-label">${label}</div><div class="kv-value">${value ?? '—'}</div>`;
const section = (heading, rows) => html`
  <h3 class="kv-heading">${heading}</h3>
  <div class="kv">${rows.filter(Boolean).map(row)}</div>`;

/** Real IPv4/IPv6 addresses of a name, asked upstream (past the firewall); as table-cell or panel markup. */
export async function lookupAddresses(domain) {
  const { data } = await api(`/api/lookup?domain=${encodeURIComponent(domain)}`);
  return data;
}

export function addressList(data) {
  if (data.addresses.length) {
    return html`${data.addresses.map((a) => html`<span class="ip-chip"><span class="rtype rtype-${a.type}">${a.type}</span>${a.value}</span>`)}`;
  }
  return html`<span class="muted-note">${data.error || 'No IP address (the name does not exist or has no A/AAAA record)'}</span>`;
}

/**
 * Open the details window.
 * incoming / outgoing: [[label, value], ...] (values are escaped unless built with html``).
 */
export function openDetails({ title, domain, incoming, outgoing }) {
  openModal({
    title,
    wide: true,
    body: html`
      ${section(html`${icon('search', 'icon-sm')} In: the lookup`, incoming)}
      ${section(html`${icon('log-out', 'icon-sm')} Out: Sentinel's answer`, outgoing)}
      <h3 class="kv-heading">${icon('globe', 'icon-sm')} Real IP addresses of ${domain}</h3>
      <div class="ip-list" id="details-ips"><span class="muted-note">Looking up…</span></div>
      <p class="muted-note" id="details-ips-note"></p>`,
    actions: [{ label: 'Close', variant: 'ghost' }],
  });
  lookupAddresses(domain).then((data) => {
    const box = $('#details-ips');
    if (!box) return;
    box.innerHTML = addressList(data);
    const p = data.policy;
    $('#details-ips-note').innerHTML = html`Asked ${data.server} directly, so a blocked name still shows where it points.
      Sentinel's current verdict: <strong>${p.action === 'blocked' ? 'blocked' : 'allowed'}</strong>${p.category ? html` (${p.category.name}${p.severity ? html` ${sevBadge(p.severity)}` : ''})` : ''}.`;
  }).catch((error) => {
    const box = $('#details-ips');
    if (box) box.innerHTML = html`<span class="muted-note">${error.message}</span>`;
  });
}
