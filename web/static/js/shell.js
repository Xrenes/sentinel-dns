/* Application shell: sidebar collapse / mobile drawer, live clock, status indicator, the protection
   master switch, "last update" footer, keyboard shortcuts and card hover glow. */
import { $, api, ctx, fmt, iconHref, poll, storage } from './core.js';
import { confirmDialog, toast } from './ui.js';

const COLLAPSE_KEY = 'sentinel.sidebar.collapsed';
const MOBILE = window.matchMedia('(max-width: 760px)');
const NARROW = window.matchMedia('(max-width: 1100px)');
const STATUS_INTERVAL = 15000;

function setToggleIcon(collapsed) {
  $('#sidebar-toggle use')?.setAttribute('href', iconHref(collapsed ? 'panel-left-open' : 'panel-left-close'));
}

function setupSidebar() {
  const app = $('#app');
  const toggle = $('#sidebar-toggle');
  const scrim = $('#sidebar-scrim');
  if (!app || !toggle) return;

  const closeDrawer = () => {
    app.classList.remove('is-drawer-open');
    if (scrim) scrim.hidden = true;
  };
  const apply = () => {
    if (MOBILE.matches) {
      app.classList.remove('is-collapsed');
      setToggleIcon(true);
      return;
    }
    closeDrawer();
    const preference = storage.get(COLLAPSE_KEY, null);
    const collapsed = preference === null ? NARROW.matches : Boolean(preference);
    app.classList.toggle('is-collapsed', collapsed);
    setToggleIcon(collapsed);
  };

  apply();
  requestAnimationFrame(() => requestAnimationFrame(() => app.classList.add('is-ready')));

  toggle.addEventListener('click', () => {
    if (MOBILE.matches) {
      const open = !app.classList.contains('is-drawer-open');
      app.classList.toggle('is-drawer-open', open);
      if (scrim) scrim.hidden = !open;
      return;
    }
    const collapsed = !app.classList.contains('is-collapsed');
    app.classList.toggle('is-collapsed', collapsed);
    setToggleIcon(collapsed);
    storage.set(COLLAPSE_KEY, collapsed);
  });
  scrim?.addEventListener('click', closeDrawer);
  MOBILE.addEventListener('change', apply);
  NARROW.addEventListener('change', apply);
}

function setupClock() {
  const el = $('#clock');
  if (!el) return;
  const tick = () => {
    el.textContent = new Date().toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit', second: '2-digit' });
  };
  tick();
  setInterval(tick, 1000);
}

function setupShortcuts() {
  document.addEventListener('keydown', (event) => {
    if (event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey) return;
    const target = event.target;
    if (target.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName)) return;
    if (event.key === '[') {
      $('#sidebar-toggle')?.click();
    } else if (event.key === '/') {
      const search = $('[data-search]');
      if (search) {
        event.preventDefault();
        search.focus();
      }
    }
  });
}

function setupGlow() {
  document.addEventListener('pointermove', (event) => {
    const card = event.target.closest?.('.stat-card, .kpi');
    if (!card) return;
    const rect = card.getBoundingClientRect();
    card.style.setProperty('--mx', `${event.clientX - rect.left}px`);
    card.style.setProperty('--my', `${event.clientY - rect.top}px`);
  }, { passive: true });
}

/** Reflect server health in the top bar ("● ACTIVE" / "● OFFLINE"). */
export function applyStatus(status) {
  const pill = $('#status-pill');
  if (!pill) return;
  const active = status?.overall === 'active';
  pill.classList.toggle('is-offline', !active);
  const text = $('#status-text');
  if (text) text.textContent = active ? 'ACTIVE' : 'OFFLINE';
}

/* ---------- protection: the master on/off switch in the top bar ---------- */

let protection = ctx.protection || { enabled: true };

/** Show the switch state (top bar + banner); pages listen for "sentinel:protection" to refresh themselves. */
export function applyProtection(state) {
  if (!state) return;
  const changed = (state.enabled !== false) !== (protection.enabled !== false);
  protection = state;
  const on = state.enabled !== false;
  const button = $('#protection-switch');
  if (button) {
    button.classList.toggle('is-off', !on);
    button.setAttribute('aria-checked', String(on));
    $('#protection-state').textContent = `PROTECTION ${on ? 'ON' : 'OFF'}`;
    $('#protection-sub').textContent = on ? 'blocking threats & ads' : 'nothing is blocked';
    if (!button.disabled) button.title = on ? 'Click to turn protection OFF for every device' : 'Click to turn protection back ON';
  }
  const banner = $('#protection-banner');
  if (banner) banner.hidden = on;
  const since = $('#protection-since');
  if (since) since.textContent = !on && state.since ? `Off since ${fmt.dateTime(state.since)}${state.by ? ` (turned off by ${state.by})` : ''}.` : '';
  if (changed) document.dispatchEvent(new CustomEvent('sentinel:protection', { detail: state }));
}

async function switchProtection(enabled) {
  const confirmed = await confirmDialog(enabled ? {
    title: 'Turn protection ON?',
    message: 'Sentinel blocks threats, ads, your rules and cut-off devices again, for every device, within a few seconds.',
    confirmLabel: 'Turn ON',
    confirmIcon: 'shield-check',
  } : {
    title: 'Turn protection OFF?',
    message: 'Every device keeps its Internet and DNS, but Sentinel will block NOTHING: malware, phishing, ads, '
      + 'trackers, your firewall rules and cut-off devices all get through until you turn it back on.',
    confirmLabel: 'Turn OFF',
    confirmIcon: 'shield-off',
    danger: true,
  });
  if (!confirmed) return;
  const button = $('#protection-switch');
  button?.classList.add('is-busy');
  try {
    const { data } = await api('/api/protection', { method: 'PUT', body: { enabled } });
    applyProtection(data);
    toast(enabled ? 'Protection is ON: blocking resumed for every device' : 'Protection is OFF: nothing is blocked until you turn it back on',
      enabled ? 'success' : 'info', 6000);
  } catch (error) {
    toast(error.message, 'error');
  } finally {
    button?.classList.remove('is-busy');
  }
}

function setupProtection() {
  applyProtection(protection);
  $('#protection-switch')?.addEventListener('click', () => switchProtection(protection.enabled === false));
  $('#protection-resume')?.addEventListener('click', () => switchProtection(true));
}

export function markUpdated(date = new Date()) {
  const el = $('#last-update');
  if (el) el.textContent = date.toLocaleString('en-US');
}

export function initShell({ pollStatus = true } = {}) {
  setupSidebar();
  setupClock();
  setupShortcuts();
  setupGlow();
  setupProtection();
  if (pollStatus) {
    poll(async () => {
      const { data } = await api('/api/status');
      applyStatus(data);
      applyProtection(data.protection);
      markUpdated();
    }, STATUS_INTERVAL, () => applyStatus({ overall: 'offline' }));
  }
}
