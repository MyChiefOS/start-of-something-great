// 108 (AL13; DISA STIG V-222481, V-222482, V-222506; Aaron, Nov 8: "Also a private copy on Vercel"): the audit
// records, copied to a private Vercel Blob store at least once a day (every minute while behind), from the timer.
// The database chooses what is due (app.audit_copy_claim) and records the result (app.audit_copy_result), which alerts
// Aaron once a day when a copy fails; the records wait in the database until the next copy.
//   * Two files per range: the records with their chain links ("records", kept), and their request details (network
//     address and headers, "requests"), which are deleted here once a year old, as the database deletes them (AL2).
//   * Private: every file is written with access "private", so no one reads it without the store's credentials.
//   * Credentials: Vercel's short-lived identity token (OIDC), with the store's ID as the database records it (108,
//     app.audit_copy_state.store_id, set by a migration once a store is connected), or BLOB_STORE_ID on the site before
//     then. No long-lived token is read or stored. Without a store, every due copy is reported as failed
//     ("not_configured"), which alerts.
//   * Where it runs (RK178): in its own Edge Function, dog-rt-audit-copy, as its own database role, once that function
//     answers with main's digest (db/components.js); until then on the site, as before.
//   * The HTTP calls are the ones @vercel/blob 3.0.0 makes for put() and del() (API version 13), written out here so the
//     site doesn't take on that package's six dependencies.
// Never throws.
'use strict';

const API = 'https://vercel.com/api/blob';
const API_VERSION = '13';
const TIMEOUT_MS = 20000;
const PREFIX = 'dayonegreat-audit/';

function auth(env = process.env, oidc = null, store = null) {
  const id = String(store || env.BLOB_STORE_ID || '').trim().replace(/^store_/, '');
  if (typeof oidc === 'string' && oidc.length >= 20 && /^[A-Za-z0-9]{1,64}$/.test(id)) return { token: oidc, store: id };
  return null;
}
const state = (env = process.env, oidc = null, store = null) => (auth(env, oidc, store) ? 'configured' : 'not_configured');

const pad = (n) => String(n).padStart(12, '0');
const ndjson = (rows) => rows.map((r) => JSON.stringify(r)).join('\n') + '\n';

async function call(fetchImpl, a, path, init) {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), TIMEOUT_MS);
  try {
    const r = await fetchImpl(API + path, { ...init, redirect: 'error', signal: ac.signal,
      headers: { authorization: 'Bearer ' + a.token, 'x-api-version': API_VERSION, 'x-vercel-blob-store-id': a.store, ...init.headers } });
    let body = null;
    try { body = await r.json(); } catch { /* not JSON */ }
    if (r.status < 200 || r.status >= 300) throw Object.assign(new Error('blob'), { why: 'HTTP ' + r.status });
    return body || {};
  } catch (e) {
    if (e && e.why) throw e;
    throw Object.assign(new Error('blob'), { why: e && e.name === 'AbortError' ? 'timeout' : 'network' });
  } finally {
    clearTimeout(timer);
  }
}

async function put(fetchImpl, a, pathname, text) {
  const body = await call(fetchImpl, a, '/?' + new URLSearchParams({ pathname }).toString(), {
    method: 'PUT', body: text,
    headers: { 'x-vercel-blob-access': 'private', 'x-content-type': 'application/x-ndjson', 'x-add-random-suffix': '0', 'x-allow-overwrite': '1' }
  });
  return typeof body.url === 'string' && body.url.length <= 400 && body.url.startsWith('https://') ? body.url : null;
}

async function run(runTx, { env = process.env, oidc = null, fetchImpl = globalThis.fetch } = {}) {
  let job;
  try {
    [job] = await runTx({ actor: 'anon' }, (t) => t`select app.audit_copy_claim(5000) as c`);
  } catch { return { state: 'error' }; }
  const c = job && job.c;
  if (!c) return { state: 'idle' };
  const a = auth(env, oidc, c.store);
  const report = (ok, why, files, deleted) => runTx({ actor: 'anon' }, (t) => t`select app.audit_copy_result(${c.from}, ${c.to}, ${ok}, ${why},
    ${t.json(files || [])}, ${deleted || []}::uuid[])`).catch(() => {});
  if (!a || typeof fetchImpl !== 'function') { await report(false, 'not_configured', [], []); return { state: 'not_configured' }; }
  // Request files a year old go first; one that can't be deleted is tried again next time.
  const deleted = [];
  if (Array.isArray(c.delete) && c.delete.length) {
    try {
      await call(fetchImpl, a, '/delete', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ urls: c.delete.map((d) => d.url) }) });
      deleted.push(...c.delete.map((d) => d.id));
    } catch { /* tried again on the next run */ }
  }
  if (c.from === null || c.from === undefined) { await report(true, null, [], deleted); return { state: 'configured', copied: 0, deleted: deleted.length }; }
  const range = pad(c.from) + '-' + pad(c.to);
  const files = [];
  try {
    const rp = PREFIX + 'records/' + range + '.ndjson';
    files.push({ kind: 'records', pathname: rp, url: await put(fetchImpl, a, rp, ndjson(c.records || [])), newest: c.newest });
    const np = PREFIX + 'requests/' + range + '.ndjson';
    files.push({ kind: 'requests', pathname: np, url: await put(fetchImpl, a, np, ndjson(c.requests || [])), newest: c.newest });
  } catch (e) {
    await report(false, (e && e.why) || 'failed', [], deleted);
    return { state: 'configured', why: (e && e.why) || 'failed' };
  }
  // The security review of 4dd89d7 (S1): both files must have come back with a URL, or nothing counts as copied.
  if (files.length !== 2 || files.some((f) => !f.url)) {
    await report(false, 'incomplete', [], deleted);
    return { state: 'configured', why: 'incomplete' };
  }
  await report(true, null, files, deleted);
  return { state: 'configured', copied: c.to - c.from + 1, deleted: deleted.length };
}

module.exports = { run, auth, state, ndjson, API, API_VERSION, PREFIX };
