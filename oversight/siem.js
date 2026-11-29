// 104 (Earned Reach): SIEM export. Security events (app.siem_events: Earned Reach's events and every administrators'
// alert) as OCSF 1.3 Detection Findings (class_uid 2004). Administrators read them at GET /api/feed?siem=1; the timer
// pushes them each minute to SIEM_URL with "Authorization: Bearer SIEM_TOKEN" when both are set in Vercel (a JSON
// array, up to 200 events a push). Nothing pushes without them; the events are kept 90 days either way.
// Only IDs, kinds, severities, titles and the event's own small detail leave: no names, post text or network addresses.
// Never throws.
'use strict';

const { privateHost } = require('./retry');

const SEVERITY = { 1: 'Informational', 2: 'Low', 3: 'Medium', 4: 'High', 5: 'Critical' };
const BATCH = 200;
const TIMEOUT_MS = 8000;

function target(env = process.env) {
  const url = String(env.SIEM_URL || '').trim();
  const token = String(env.SIEM_TOKEN || '').trim();
  if (!url || !token) return null;
  let u;
  try { u = new URL(url); } catch { return null; }
  if (u.protocol !== 'https:' || u.username || u.password || u.port || privateHost(u.hostname)) return null;
  if (token.length < 16 || /\s/.test(token)) return null;
  return { url: u.toString(), token };
}
const state = (env = process.env) => (target(env) ? 'configured' : (env.SIEM_URL || env.SIEM_TOKEN) ? 'invalid' : 'not_configured');

function toOcsf(e) {
  const sev = Math.min(5, Math.max(1, Number(e.severity) || 1));
  const time = new Date(e.created_at).getTime();
  return {
    class_uid: 2004, class_name: 'Detection Finding', category_uid: 2, category_name: 'Findings',
    activity_id: 1, activity_name: 'Create', type_uid: 200401,
    severity_id: sev, severity: SEVERITY[sev], status_id: 1, status: 'New',
    time, message: e.title,
    finding_info: { uid: e.id, title: e.title, types: [e.kind], created_time: time },
    metadata: { version: '1.3.0', uid: e.id, product: { name: 'Day One Great', vendor_name: 'Day One Great', feature: { name: e.source } } },
    ...(e.subject_id ? { resources: [{ type: e.subject_kind || 'subject', uid: e.subject_id }] } : {}),
    unmapped: { source: e.source, kind: e.kind, detail: e.detail || {} }
  };
}

async function push(runTx, { env = process.env, fetchImpl = globalThis.fetch } = {}) {
  const t = target(env);
  if (!t || typeof fetchImpl !== 'function') return { pushed: 0, state: state(env) };
  let rows = [];
  try { rows = await runTx({ actor: 'anon' }, (x) => x`select * from app.siem_claim(${BATCH})`); } catch { return { pushed: 0, state: 'error' }; }
  if (!rows.length) return { pushed: 0, state: 'configured' };
  const ids = rows.map((r) => r.id);
  let ok = false, why = null;
  try {
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), TIMEOUT_MS);
    try {
      const r = await fetchImpl(t.url, { method: 'POST', redirect: 'error', signal: ac.signal,
        headers: { authorization: 'Bearer ' + t.token, 'content-type': 'application/json' }, body: JSON.stringify(rows.map(toOcsf)) });
      ok = r.status >= 200 && r.status < 300;
      if (!ok) why = 'HTTP ' + r.status;
    } finally { clearTimeout(timer); }
  } catch (e) { why = e && e.name === 'AbortError' ? 'timeout' : 'network'; }
  try { await runTx({ actor: 'anon' }, (x) => x`select app.siem_pushed(${ids}::uuid[], ${ok}, ${why})`); } catch { /* claimed; freed in 5 minutes */ }
  return { pushed: ok ? ids.length : 0, state: 'configured', why };
}

module.exports = { toOcsf, push, target, state };
