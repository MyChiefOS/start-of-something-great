// The Edge Functions' outbound allowlist (guardrails round 2, as api/_outbound.js is the site's). Each function names
// the hosts it needs when it starts; every fetch to another host is still sent (the allowlist alerts, never blocks), is
// written to the function's log as a warning (once an hour for each host and instance), and is counted in the
// x-outbound-off-list header of the function's answers, which the daily watch reads (.github/workflows/watch.yml).
// Hosts set by Aaron (MODEL_BACKUP_URL) are added by the functions that use them. Host names only, never a path.
const WARN_EVERY_MS = 3600 * 1000;
const state = { off: 0, warned: new Map(), allow: new Set(), name: '' };

export function hostOf(input) {
  try {
    const raw = typeof input === 'string' ? input : input && typeof input.href === 'string' ? input.href : input && typeof input.url === 'string' ? input.url : null;
    if (!raw) return null;
    const u = new URL(raw);
    return u.protocol === 'https:' || u.protocol === 'http:' ? u.hostname.toLowerCase() : null;
  } catch {
    return null;
  }
}

// The https host of a setting's address, or null.
export function settingHost(value) {
  try { const u = new URL(String(value || '')); return u.protocol === 'https:' ? u.hostname.toLowerCase() : null; } catch { return null; }
}

export function note(input, { log = console.warn, now = Date.now() } = {}) {
  try {
    const host = hostOf(input);
    if (host === null || state.allow.has(host)) return true;
    state.off++;
    const last = state.warned.get(host);
    if (!last || now - last >= WARN_EVERY_MS) {
      state.warned.set(host, now);
      log(JSON.stringify({ alert: 'outbound_off_list', function: state.name, host, off_list_requests: state.off, action: 'sent anyway: the allowlist alerts and never blocks' }));
    }
    return false;
  } catch {
    return true;
  }
}

export function install(name, hosts, g = globalThis) {
  state.name = String(name);
  for (const h of hosts) if (h) state.allow.add(String(h).toLowerCase());
  if (typeof g.fetch !== 'function' || g.fetch.dogOutbound) return;
  const orig = g.fetch;
  const wrapped = function fetch(input, init) {
    note(input);
    return orig.call(this, input, init);
  };
  wrapped.dogOutbound = true;
  g.fetch = wrapped;
}

export const offList = () => state.off;
export function _reset() { state.off = 0; state.warned.clear(); state.allow.clear(); state.name = ''; }
