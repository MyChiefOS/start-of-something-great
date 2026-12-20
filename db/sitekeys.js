// Route B (Aaron, Oct 26; harness/PLAN.md fixes 5 and 8): the site gets its database login and its three keys from the
// key broker (supabase/functions/dog-keys), proving itself with the Vercel identity token each production request
// carries (x-vercel-oidc-token). Nothing is pasted into Vercel.
//   * The fallback to Vercel settings (CHARTER.md §2): when the database address is set in Vercel, the broker isn't
//     asked at all and every setting comes from Vercel, exactly as before route B.
//   * The CSO's control 4, site resilience: what the broker gave is kept for this function instance and asked again
//     after 10 minutes; if the broker can't be reached, the last good answer keeps working. A changed password (a
//     rotation) replaces the address and ends the old connection pool (the CSO's review, M1).
//   * Settings Vercel set are never overwritten; only what the broker gave is replaced.
//   * The token is removed from the request as soon as it is read, so no later code can echo or forward it (M3).
//   * The site's settings are written only while the site is open (launch.js stage "public"). The readiness check
//     (/api/ready) can ask the broker while closed, but its answer stays inside the check (L2).
//   * The CSO's controls 2 and 4, a refused password never cuts the site off (027's PR): if the database refuses the
//     site's password (a rotation reached the database before this instance's next refresh), db/index.js calls
//     refetch(), which asks the broker again at once, and retries the request once on the new address. For that, the
//     latest identity token the broker accepted is kept in this file's memory for at most 50 minutes (Vercel's are
//     valid for two hours and meant to be reused); it is sent only to the broker's fixed address, never logged, replied
//     or forwarded. A refetch that gave back the same address isn't repeated for 30 seconds.
// The values are kept only in this function instance's memory (process.env, where the rest of the site already reads
// them; the address through db/index.js, G1), never written to a log, a file or a reply.
'use strict';

const BROKER = 'https://nksagchwpyljvjiwolmp.supabase.co/functions/v1/dog-keys';
// The preview copy (RK141; design/preview-copy.md): the project reference of its one Supabase preview branch, fixed here
// by the pull request that follows the branch's creation (a branch's reference exists only once it is made). Until
// then null: a preview deployment asks no broker at all, and launch.js keeps it closed.
const PREVIEW_REF = null;
const REF = /^[a-z]{20}$/;

// Which broker this deployment asks, from Vercel's own VERCEL_ENV only. Every deployment that isn't a preview
// (production, and outside Vercel) asks production's broker at its fixed address, exactly as before. A preview asks
// only the preview branch's broker, at its address fixed above, or nothing. No address ever comes from a request or
// from any other setting. VERCEL_ENV picks only the address; what a broker hands out is decided by the broker from
// Vercel's signed token (production's refuses every preview token, the branch's every production token).
function brokerFor(env = process.env, previewRef = PREVIEW_REF) {
  const vercel = env.VERCEL_ENV == null ? '' : String(env.VERCEL_ENV).trim().toLowerCase();
  if (vercel !== 'preview') return BROKER;
  if (typeof previewRef !== 'string' || !REF.test(previewRef) || previewRef === 'nksagchwpyljvjiwolmp') return null;
  return 'https://' + previewRef + '.supabase.co/functions/v1/dog-keys';
}
const REFRESH_MS = 10 * 60_000;
const TIMEOUT_MS = 3000;
const TOKEN_KEEP_MS = 50 * 60_000;
const REFETCH_COOL_MS = 30_000;

// The settings of a key rotation's overlap (signin/rotation.js), which the broker sends only during one.
const ROTATION_SETTINGS = ['SESSION_SECRET_PREVIOUS', 'IP_HASH_KEY_PREVIOUS', 'KEY_ROTATION_ENDS'];
// 109: the fingerprint key rotation's end date, which comes and goes on its own (its keys stay: FINGERPRINT_KEY_2 and up
// are added once and kept, below).
const FP_ROTATION_SETTINGS = ['FINGERPRINT_ROTATION_ENDS'];
const COMES_AND_GOES = [...ROTATION_SETTINGS, ...FP_ROTATION_SETTINGS];
// A fingerprint key the broker starts sending after this instance's first answer (a rotation, 109) is taken in then.
const NEW_KEY = /^FINGERPRINT_KEY_[2-5]$/;
let last = null; // { at, body }
let applied = null; // { url, keys: {name: value} } what this instance put in place from the broker
const inflight = new Map(); // token -> promise, so one bad token can't fail another request (L1)
let kept = null; // { token, at }: the latest identity token the broker accepted, only while open, for refetch()
let refetching = null;
let lastRefetch = null; // { at, same }: when the last refetch ran, and whether it gave back the address already set

function urlFor(d, host) {
  const u = new URL('postgres://' + host + ':' + d.port + '/' + d.database);
  u.username = d.user;
  u.password = d.password;
  return u.toString();
}

// Puts the broker's answer where the site reads it. Values Vercel set are left alone; values the broker gave earlier
// are replaced when they change.
function apply(body, env = process.env) {
  const db = require('./index');
  const url = urlFor(body.database, body.database.hosts[0]);
  if (!applied) {
    if (db.hasAddress(env)) return; // Vercel's settings win
    db.setAddress(url, env);
    const keys = {};
    for (const [k, v] of Object.entries(body.keys || {})) if (!COMES_AND_GOES.includes(k) && !env[k]) { env[k] = v; keys[k] = v; }
    applied = { url, keys };
    applyRotation(body.keys || {}, env, ROTATION_SETTINGS);
    applyRotation(body.keys || {}, env, FP_ROTATION_SETTINGS);
    return;
  }
  if (applied.url !== url) { db.replaceAddress(url, env); applied.url = url; }
  const given = body.keys || {};
  for (const [k, v] of Object.entries(given)) {
    if (COMES_AND_GOES.includes(k)) continue;
    if (k in applied.keys && applied.keys[k] !== v) { env[k] = v; applied.keys[k] = v; }
    else if (!(k in applied.keys) && NEW_KEY.test(k) && env[k] === undefined) { env[k] = v; applied.keys[k] = v; }
  }
  applyRotation(given, env, ROTATION_SETTINGS);
  applyRotation(given, env, FP_ROTATION_SETTINGS);
}

// A rotation's settings come and go (Dec 18 review, finding 1), and always from one source together (the confirming
// review, minor c): if Vercel holds any of them, Vercel's are used and the broker's are ignored; otherwise the broker's
// three replace whatever it gave before, and one it no longer gives is removed. Never a previous key from one source
// with an end date from the other.
function applyRotation(given, env, group) {
  const fromVercel = group.some((k) => env[k] !== undefined && !(k in applied.keys));
  if (fromVercel) {
    for (const k of group) if (k in applied.keys) { delete env[k]; delete applied.keys[k]; }
    return;
  }
  for (const k of group) {
    if (k in given) { env[k] = given[k]; applied.keys[k] = given[k]; } else if (k in applied.keys) { delete env[k]; delete applied.keys[k]; }
  }
}

// Second Look (034): the token, read without removing it, for the one other place it may go: Vercel's own AI Gateway
// (secondlook/v1.js's fixed address, never redirected). Vercel issues the token and runs the gateway, so this gives no
// new party anything (an exception to the CSO's control 8 that Aaron approves with the Second Look v1 PR). Read before
// ensure() below takes the token off the request.
function peekToken(req) {
  const h = req && req.headers && req.headers['x-vercel-oidc-token'];
  return typeof h === 'string' && h.length > 20 && h.length <= 8192 ? h : null;
}

// RK134 (Nov 10): the token, only once Vercel's signature and every claim check out (the same check the key broker
// makes: supabase/functions/_shared/vercel-oidc.mjs; our team and project, production only, not expired), before
// Second Look or Third Look hands it to the AI Gateway. The timer's address is open, and Vercel's documents don't say
// whether a caller's own x-vercel-oidc-token header is replaced; a token that fails here is never used, so a forged one
// can't spend a work item's one try with Third Look. Never throws: an unchecked token is no token. At most 2 seconds
// (Vercel's public keys are fetched here, not by the verifier's own fetch: with a 2-second limit, one fetch shared by
// every request waiting on it, kept an hour, and a failure kept 30 seconds so a slow or failing key address isn't asked
// again by every request: the review of #123, F5); a check that runs out of time is no token, and so is a check that
// doesn't hand back the token's claims (F4: the verifier throws on every refusal today, and a later change that only
// returned false must not let a token through). Read without removing it, before ensure() takes it off the request.
// (ensure() still hands the raw header to the key broker, which checks it itself.)
const CHECK_MS = 2000;
const KEYS_MS = 2000;
const keyCache = new Map(); // issuer -> { at, keys, failed }
const keyFetches = new Map(); // issuer -> the fetch in flight
function siteKeys(fetchImpl = (...a) => globalThis.fetch(...a)) {
  return async (issuer, { refresh = false } = {}) => {
    const c = keyCache.get(issuer);
    const age = c ? Date.now() - c.at : Infinity;
    if (c && c.failed && age < 30_000) throw new Error('Vercel keys unavailable');
    if (c && c.keys && age < 3600_000 && !(refresh && age > 60_000)) return c.keys;
    if (!keyFetches.has(issuer)) {
      keyFetches.set(issuer, (async () => {
        try {
          const r = await fetchImpl(issuer + '/.well-known/jwks', { redirect: 'error', signal: AbortSignal.timeout(KEYS_MS) });
          if (!r.ok) throw new Error('Vercel keys unavailable: ' + r.status);
          const body = await r.json();
          const keys = Array.isArray(body && body.keys) ? body.keys : [];
          keyCache.set(issuer, { at: Date.now(), keys });
          return keys;
        } catch (e) {
          keyCache.set(issuer, { at: Date.now(), keys: c && c.keys, failed: true });
          throw e;
        } finally { keyFetches.delete(issuer); }
      })());
    }
    return keyFetches.get(issuer);
  };
}
async function checkToken(token, verify) {
  if (!token) return null;
  let timer;
  try {
    const check = verify || (await import('../supabase/functions/_shared/vercel-oidc.mjs')).verify;
    const late = new Promise((resolve, reject) => { timer = setTimeout(() => reject(new Error('timed out')), CHECK_MS); });
    const claims = await Promise.race([check(token, { keys: siteKeys() }), late]);
    return claims && typeof claims === 'object' ? token : null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}
async function verifiedToken(req, { verify = null } = {}) {
  return checkToken(peekToken(req), verify);
}
// The same, later and only if asked: the token is read now (before ensure() removes it) and checked only when the
// returned function is called, so a request that never uses it (every feed read) never waits on the check.
function tokenCheck(req, { verify = null } = {}) {
  const token = peekToken(req);
  let done = null;
  return () => (done || (done = checkToken(token, verify)));
}

// Reads the token and removes it from the request (M3).
function takeToken(req) {
  const headers = req && req.headers;
  if (!headers) return null;
  const h = headers['x-vercel-oidc-token'];
  delete headers['x-vercel-oidc-token'];
  return typeof h === 'string' && h.length > 20 && h.length <= 8192 ? h : null;
}

async function ask(token, fetchImpl, broker) {
  const r = await fetchImpl(broker, { method: 'POST', headers: { authorization: 'Bearer ' + token }, redirect: 'error',
    signal: AbortSignal.timeout(TIMEOUT_MS) });
  let body = null;
  try { body = await r.json(); } catch { /* not JSON */ }
  if (r.status !== 200 || !body || body.ok !== true || !body.database) {
    const e = new Error('broker ' + r.status + (body && body.error ? ': ' + String(body.error).slice(0, 80) : ''));
    e.status = r.status;
    throw e;
  }
  return body;
}

function askOnce(token, fetchImpl, broker) {
  if (!inflight.has(token)) inflight.set(token, ask(token, fetchImpl, broker).finally(() => inflight.delete(token)));
  return inflight.get(token);
}

// Makes sure this instance has its settings. Returns where they came from: 'vercel', 'broker', 'cached' (the broker
// failed; the last good answer is used), 'closed' (not asked) or 'none' (with the reason). With force (the readiness
// check), it also returns the broker's answer, which is applied only while the site is open.
// previewRef: for the tests only (the branch's reference, as PREVIEW_REF); no route passes it (test/preview-copy.test.js).
async function ensure(req, { fetchImpl = fetch, force = false, env = process.env, stage = () => require('../launch').stage(env), previewRef = PREVIEW_REF } = {}) {
  const token = takeToken(req);
  const open = stage() === 'public';
  if (require('./index').hasAddress(env) && !applied && !last) return { source: 'vercel' };
  if (!open && !force) return { source: 'closed' };
  const use = (body, source, extra = {}) => { if (open) apply(body, env); return { source, body, ...extra }; };
  const broker = brokerFor(env, previewRef);
  if (!broker) return { source: 'none', error: 'no_broker' };
  if (last && Date.now() - last.at < REFRESH_MS) return use(last.body, 'broker');
  if (!token) return last ? use(last.body, 'cached', { error: 'no_token' }) : { source: 'none', error: 'no_token' };
  try {
    const body = await askOnce(token, fetchImpl, broker);
    if (open) {
      last = { at: Date.now(), body }; // while closed, the answer stays inside the check (L2)
      kept = { token, at: Date.now() }; // only a token the broker accepted (the CSO's review, N1)
    }
    return use(body, 'broker');
  } catch (e) {
    return last ? use(last.body, 'cached', { error: e.message }) : { source: 'none', error: e.message };
  }
}

// After the database refused the site's password: asks the broker again at once (ignoring the 10-minute cache) and
// puts its answer in place. True when it got an answer, so the caller retries on whatever address is now set; false
// when there is nothing to ask with (closed, Vercel's settings in use, no recent token) or the broker failed. One ask
// at a time per instance: concurrent refusals share it. A cool-down (the CSO's review, S3): if the last refetch was
// under 30 seconds ago and gave back the address already set, the broker isn't asked again, since it would only give
// the same refused password.
async function refetch({ fetchImpl = fetch, env = process.env, stage = () => require('../launch').stage(env), now = Date.now, previewRef = PREVIEW_REF } = {}) {
  if (stage() !== 'public' || !applied || !kept || now() - kept.at > TOKEN_KEEP_MS) return false;
  const broker = brokerFor(env, previewRef);
  if (!broker) return false;
  if (refetching) return refetching;
  if (lastRefetch && lastRefetch.same && now() - lastRefetch.at < REFETCH_COOL_MS) return false;
  const token = kept.token;
  refetching = (async () => {
    const before = applied.url;
    try {
      const body = await askOnce(token, fetchImpl, broker);
      last = { at: now(), body };
      apply(body, env);
      kept = { token, at: now() };
      lastRefetch = { at: now(), same: applied.url === before };
      return true;
    } catch {
      lastRefetch = { at: now(), same: true };
      return false;
    }
  })().finally(() => { refetching = null; });
  return refetching;
}

// For /api/ready: every pooler address the broker named, each with the login it gave.
function candidates(body = last && last.body) {
  return body ? body.database.hosts.map((h) => ({ host: h, url: urlFor(body.database, h) })) : [];
}

const _reset = () => { last = null; applied = null; inflight.clear(); kept = null; refetching = null; lastRefetch = null; keyCache.clear(); keyFetches.clear(); };

// H0b (105): the layer-pass components' functions (db/components.js) live beside this deployment's broker, at the same
// fixed project address, never one from a request; null when this deployment asks no broker.
function functionsBase(env = process.env) {
  const b = brokerFor(env);
  return b ? b.replace(/\/dog-keys$/, '') : null;
}

module.exports = { functionsBase, ensure, refetch, candidates, peekToken, verifiedToken, tokenCheck, takeToken, siteKeys, BROKER, PREVIEW_REF, brokerFor, _reset };
