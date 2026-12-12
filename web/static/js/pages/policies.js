/* Policies: blocklist categories, custom allow/block rules (for everyone or one device). */
import { $, $$, api, countUp, ctx, debounce, fmt, html, icon, isAdmin, sevBadge, timeAgo } from '../core.js';
import { applyRole, clearFieldErrors, confirmDialog, openModal, showFieldErrors, toast, withBusy } from '../ui.js';
import { addressList, lookupAddresses } from '../details.js';
import { initShell, markUpdated } from '../shell.js';

initShell();
applyRole(isAdmin);
const isBind = !ctx.demo;  // bind mode: changes go to the real BIND server

const MIN_SPIN_MS = 900;
let categories = [];
let rules = [];
let deviceRules = [];
let services = [];
let deviceNames = {};  // client IP -> device name

const categoryByKey = (key) => categories.find((c) => c.key === key);

function renderKpis() {
  const enabled = categories.filter((c) => c.enabled);
  const blockRules = rules.filter((r) => r.action === 'block').length + deviceRules.length;
  const total = rules.length + deviceRules.length;
  countUp($('#kpi-active'), enabled.length);
  countUp($('#kpi-domains'), enabled.reduce((sum, c) => sum + c.domain_count, 0));
  countUp($('#kpi-rules'), total);
  countUp($('#kpi-devices'), new Set(deviceRules.map((r) => r.client)).size);
  $('#kpi-active-sub').textContent = `of ${categories.length} categories`;
  $('#kpi-rules-sub').textContent = `${blockRules} block · ${total - blockRules} allow`;
}

function categoryCard(category, index) {
  return html`
    <article class="cat-card reveal${category.enabled ? '' : ' is-off'}" style="--i:${index};--cat:${category.color}" data-key="${category.key}">
      <div class="cat-head">
        <div class="cat-name">${category.name}</div>
        <label class="switch" title="${category.enabled ? 'Disable' : 'Enable'} ${category.name}">
          <input type="checkbox" data-toggle="${category.key}" aria-label="Enable ${category.name}"
            ${category.enabled ? 'checked' : ''} ${isAdmin ? '' : 'disabled'}>
          <span class="track"></span><span class="thumb"></span>
        </label>
      </div>
      <p class="cat-desc">${category.description}</p>
      <div class="cat-foot">
        <div><div class="cat-count" data-count>${fmt.int(category.domain_count)}</div><span class="muted-note">domains</span></div>
        <div class="cat-feed">${sevBadge(category.severity)}<div>${category.feed}</div></div>
      </div>
      <button class="btn btn-ghost cat-view" type="button" data-view="${category.key}">${icon('list', 'icon-sm')}<span>View list</span></button>
    </article>`;
}

function renderSyncNote() {
  const synced = categories.filter((c) => c.is_feed && c.last_synced_at).map((c) => c.last_synced_at);
  $('#sync-note').textContent = synced.length ? `Last sync ${timeAgo(Math.max(...synced))}` : 'Never synced';
}

function renderCategories() {
  $('#cat-grid').innerHTML = html`${categories.map(categoryCard)}`;
  $('#rule-category').innerHTML = html`${categories.map((c) => html`
    <option value="${c.key}" ${c.key === 'other' ? 'selected' : ''}>${c.name}</option>`)}`;
  renderSyncNote();
}

function updateCategoryCounts() {
  categories.forEach((category) => {
    const count = $(`[data-key="${category.key}"] [data-count]`);
    countUp(count, category.domain_count, { duration: 900 });
  });
  renderSyncNote();
}

const ruleKey = (rule) => `${rule.client ? 'device' : 'all'}:${rule.id}`;

function ruleRow(rule) {
  const category = categoryByKey(rule.category);
  const action = rule.action || 'block';
  return html`
    <tr class="fade-in" data-id="${ruleKey(rule)}">
      <td class="cell-strong">${rule.domain === '*' ? html`<span class="tone-red">Whole Internet</span>` : rule.domain}</td>
      <td><span class="badge ${action === 'block' ? 'badge-red' : 'badge-green'}">${action.toUpperCase()}</span></td>
      <td class="${rule.client ? 'cell-strong' : 'cell-dim'}">${rule.client ? deviceLabel(rule.client) : 'All devices'}</td>
      <td><span style="color:${category?.color || '#d1d5db'}">${category?.name || rule.category}</span></td>
      <td class="cell-dim cell-wrap" title="${rule.note}">${rule.note || '—'}</td>
      <td class="cell-dim" title="${fmt.dateTime(rule.created_at)} by ${rule.created_by}">${timeAgo(rule.created_at)}</td>
      <td class="actions">${isAdmin ? html`
        <button class="icon-btn danger" type="button" data-delete="${ruleKey(rule)}" aria-label="Delete rule for ${rule.domain}">${icon('trash-2', 'icon-sm')}</button>` : ''}</td>
    </tr>`;
}

function renderRules() {
  const all = [...deviceRules, ...rules];
  $('#rules-body').innerHTML = all.length
    ? html`${all.map(ruleRow)}`
    : html`<tr><td colspan="7" class="empty">No custom rules yet.</td></tr>`;
}

$('#cat-grid').addEventListener('change', async (event) => {
  const input = event.target.closest('[data-toggle]');
  if (!input) return;
  const { toggle: key } = input.dataset;
  const enabled = input.checked;
  const card = input.closest('.cat-card');
  // a feed category rewrites BIND's feeds zone (hundreds of thousands of names): several seconds, so the
  // switch waits for the answer instead of taking a second click
  const feed = key !== 'other';
  card.classList.toggle('is-off', !enabled);
  input.disabled = true;
  try {
    const { data } = await api(`/api/policies/categories/${encodeURIComponent(key)}`, { method: 'PATCH', body: { enabled } });
    categories = categories.map((c) => (c.key === key ? data : c));
    renderKpis();
    const when = feed && isBind ? ' · every device within about a minute, while BIND reloads the list' : '';
    toast(`${data.name} ${enabled ? 'enabled' : 'disabled'}${when}`, 'success', feed && isBind ? 7000 : 4000);
  } catch (error) {
    input.checked = !enabled;
    card.classList.toggle('is-off', enabled);
    toast(error.message, 'error');
  } finally {
    input.disabled = !isAdmin;
  }
});

const PAGE = 100;

function openDomainList(key) {
  const category = categoryByKey(key);
  if (!category) return;
  let search = '';
  let offset = 0;
  let request = 0;
  openModal({
    title: `${category.name} · blocked domains`,
    wide: true,
    body: html`
      <span class="input-icon">${icon('search')}<input class="input" id="dl-search" placeholder="Search, e.g. google or .xyz" maxlength="253" autocomplete="off" autofocus></span>
      <div class="muted-note" id="dl-summary">Loading…</div>
      <p class="muted-note">Click a domain to look up its real IP addresses.</p>
      <div class="table-wrap dl-wrap"><table class="table"><thead><tr><th class="dl-num">#</th><th>Domain</th><th>IP addresses</th></tr></thead><tbody id="dl-body"></tbody></table></div>
      <div class="dl-pager">
        <button class="btn btn-ghost" type="button" id="dl-prev">${icon('chevron-left', 'icon-sm')}<span>Previous</span></button>
        <button class="btn btn-ghost" type="button" id="dl-next"><span>Next</span>${icon('chevron-right', 'icon-sm')}</button>
      </div>`,
    actions: [{ label: 'Close', variant: 'ghost' }],
  });

  async function load() {
    const mine = ++request;
    const params = new URLSearchParams({ q: search, offset, limit: PAGE });
    try {
      const { data } = await api(`/api/policies/categories/${encodeURIComponent(key)}/domains?${params}`);
      if (mine !== request || !$('#dl-body')) return;
      const end = offset + data.domains.length;
      $('#dl-summary').textContent = data.total
        ? `${fmt.int(offset + 1)}–${fmt.int(end)} of ${fmt.int(data.total)} domains${search ? ` matching "${search}"` : ''}`
        : `No domains${search ? ` matching "${search}"` : ''}`;
      $('#dl-body').innerHTML = html`${data.domains.map((d, i) => html`
        <tr class="row-click" data-domain="${d}"><td class="cell-dim dl-num">${fmt.int(offset + i + 1)}</td><td class="cell-strong">${d}</td><td class="dl-ips"><span class="muted-note">click to look up</span></td></tr>`)}`;
      $('#dl-prev').disabled = offset === 0;
      $('#dl-next').disabled = end >= data.total;
    } catch (error) {
      if (mine === request && $('#dl-summary')) $('#dl-summary').textContent = error.message;
    }
  }

  $('#dl-search').addEventListener('input', debounce((event) => {
    search = event.target.value.trim().toLowerCase();
    offset = 0;
    load();
  }, 300));
  $('#dl-body').addEventListener('click', async (event) => {
    const tr = event.target.closest('tr[data-domain]');
    if (!tr || tr.dataset.looked) return;
    tr.dataset.looked = '1';
    const cell = $('.dl-ips', tr);
    cell.innerHTML = html`<span class="muted-note">Looking up…</span>`;
    try {
      cell.innerHTML = addressList(await lookupAddresses(tr.dataset.domain));
    } catch (error) {
      delete tr.dataset.looked;
      cell.innerHTML = html`<span class="muted-note">${error.message}</span>`;
    }
  });
  $('#dl-prev').addEventListener('click', () => { offset = Math.max(0, offset - PAGE); load(); });
  $('#dl-next').addEventListener('click', () => { offset += PAGE; load(); });
  load();
}

$('#cat-grid').addEventListener('click', (event) => {
  const button = event.target.closest('[data-view]');
  if (button) openDomainList(button.dataset.view);
});

$('#sync-btn').addEventListener('click', () => {
  const button = $('#sync-btn');
  const spinner = $('.icon', button);
  spinner.classList.add('spin');
  withBusy(button, async () => {
    try {
      const pause = new Promise((resolve) => { setTimeout(resolve, MIN_SPIN_MS); });
      const [{ data }] = await Promise.all([api('/api/policies/sync', { method: 'POST' }), pause]);
      categories = data.categories;
      updateCategoryCounts();
      renderKpis();
      const failed = data.failed || [];  // bind mode: categories whose download failed keep their previous list
      if (!failed.length) toast(`Synced ${data.synced} threat feeds`, 'success');
      else toast(`Synced ${data.synced} threat feeds; not updated: ${failed.join(', ')} (previous lists kept)`,
        data.synced ? 'info' : 'error', 8000);
    } catch (error) {
      toast(error.message, 'error');
    } finally {
      spinner.classList.remove('spin');
    }
  });
});

$('#rule-form').addEventListener('submit', (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const body = Object.fromEntries(new FormData(form));
  body.client = (body.client || '').trim();
  const forDevice = Boolean(body.client);
  if (body.action === 'cutoff') {
    if (!forDevice) {
      showFieldErrors(form, { details: { client: 'Enter the device (or subnet) to cut off' } });
      return;
    }
    Object.assign(body, { action: 'block', everything: true });
    delete body.domain;
  }
  if (!forDevice) delete body.client;
  withBusy(form.querySelector('[type="submit"]'), async () => {
    try {
      const url = forDevice ? '/api/policies/device-rules' : '/api/policies/rules';
      const { data } = await api(url, { method: 'POST', body });
      if (forDevice) deviceRules = [data, ...deviceRules];
      else rules = [data, ...rules];
      clearFieldErrors(form);
      form.reset();
      $('#rule-category').value = 'other';
      renderRules();
      renderKpis();
      const what = data.domain === '*' ? 'the whole Internet' : data.domain;
      toast(`Rule added: ${data.action || 'block'} ${what}${data.client ? ` for ${deviceLabel(data.client)}` : ''}`, 'success');
    } catch (error) {
      if (!showFieldErrors(form, error)) toast(error.message, 'error');
    }
  });
});

$('#rules-body').addEventListener('click', async (event) => {
  const button = event.target.closest('[data-delete]');
  if (!button) return;
  const rule = [...deviceRules, ...rules].find((r) => ruleKey(r) === button.dataset.delete);
  if (!rule) return;
  const action = rule.action || 'block';
  const scope = rule.client ? html` on <strong>${rule.client}</strong>` : '';
  const confirmed = await confirmDialog({
    title: 'Delete rule',
    message: html`Remove the <strong>${action}</strong> rule for <strong>${rule.domain}</strong>${scope}?`,
    confirmLabel: 'Delete',
    danger: true,
  });
  if (!confirmed) return;
  try {
    if (rule.client) {
      await api(`/api/policies/device-rules/${rule.id}`, { method: 'DELETE' });
      deviceRules = deviceRules.filter((r) => r.id !== rule.id);
    } else {
      await api(`/api/policies/rules/${rule.id}`, { method: 'DELETE' });
      rules = rules.filter((r) => r.id !== rule.id);
    }
    renderRules();
    renderKpis();
    toast(`Rule for ${rule.domain} deleted`, 'success');
  } catch (error) {
    toast(error.message, 'error');
  }
});

async function load() {
  const { data } = await api('/api/policies');
  ({ categories, rules } = data);
  deviceRules = data.device_rules || [];
  services = data.services || [];
  renderServices();
  renderCategories();
  renderRules();
  renderKpis();
  markUpdated();
}

load().catch((error) => toast(error.message, 'error'));
$$('[data-admin]').forEach((el) => { if (!isAdmin) el.setAttribute('aria-disabled', 'true'); });

// --- devices (names for IPs) and ready-made services --------------------------------------------------

function deviceLabel(client) {
  const ip = client.replace(/\/(32|128)$/, '');
  return deviceNames[ip] ? `${deviceNames[ip]} (${ip})` : client;
}

async function loadDevices() {
  const { data } = await api('/api/clients?range=7d');
  deviceNames = Object.fromEntries(data.clients.filter((c) => c.hostname).map((c) => [c.client_ip, c.hostname]));
  $('#device-options').innerHTML = html`${data.clients.map((c) => html`<option value="${c.client_ip}">${c.hostname || 'unnamed device'}</option>`)}`;
  renderRules();
}

function renderServices() {
  const select = $('#service-select');
  if (!select) return;
  select.innerHTML = html`${services.map((s) => html`<option value="${s.key}">${s.name}</option>`)}`;
  showServiceDomains();
}

function showServiceDomains() {
  const service = services.find((s) => s.key === $('#service-select').value);
  $('#service-domains').textContent = service ? `Covers ${service.domains.join(', ')} and their subdomains.` : '';
}

function serviceBody() {
  const body = Object.fromEntries(new FormData($('#service-form')));
  body.client = (body.client || '').trim();
  if (!body.client) delete body.client;
  return body;
}

async function afterServiceChange(message) {
  await load();
  toast(message, 'success');
}

$('#service-select')?.addEventListener('change', showServiceDomains);
$('#service-form')?.addEventListener('submit', (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  withBusy(form.querySelector('[type="submit"]'), async () => {
    try {
      const { data } = await api('/api/policies/services', { method: 'POST', body: serviceBody() });
      clearFieldErrors(form);
      const name = services.find((s) => s.key === data.service)?.name;
      const where = data.client ? ` for ${deviceLabel(data.client)}` : ' for every device';
      await afterServiceChange(`${data.action === 'allow' ? 'Allowed' : 'Blocked'} ${name}${where} (${data.added.length} rules${data.skipped.length ? `, ${data.skipped.length} already there` : ''})`);
    } catch (error) {
      if (!showFieldErrors(form, error)) toast(error.message, 'error');
    }
  });
});
$('#service-remove')?.addEventListener('click', (event) => {
  const form = $('#service-form');
  withBusy(event.currentTarget, async () => {
    try {
      const { data } = await api('/api/policies/services/remove', { method: 'POST', body: serviceBody() });
      clearFieldErrors(form);
      const name = services.find((s) => s.key === data.service)?.name;
      await afterServiceChange(data.removed ? `Removed ${data.removed} ${name} rules` : `No ${name} rules to remove there`);
    } catch (error) {
      if (!showFieldErrors(form, error)) toast(error.message, 'error');
    }
  });
});
loadDevices().catch(() => {});
