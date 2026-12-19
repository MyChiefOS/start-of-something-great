// 099 (PR F): one retry for a model call that failed for a passing reason. Every model call on the site goes through
// Vercel's AI Gateway; a dropped connection, a 429 (the free tier answers it when several calls land in the same
// second) or a 5xx is tried once more after a short wait. Never retried: a timeout (a slow gateway retried would
// double the minute's run), any other answer (a 4xx such as 403 for a model the account can't use), or a first try
// that already used more than half its timeout. Since the review of dee894c: the timer sets a run deadline (about
// 240 s into its 300 s), after which no call is started at all, and each retry is reported (onRetry) so it counts
// against the role's daily call cap. Never throws.
'use strict';

const WAIT_MS = 2000;
const RUN_MS = 240000;
const passing = (status) => status === 429 || status >= 500;
const STALE_MS = 300000;
let deadline = 0;

// The timer's run starts: no model call starts after RUN_MS from now. A deadline from a run that started more than
// 300 s ago (Vercel's limit; a warm function reused for a later request) no longer applies.
function startRun() { deadline = Date.now() + RUN_MS; }
function clearRun() { deadline = 0; }
// A tighter limit for one part of the run (the confirming review, S3: the site's own component steps, db/components.js):
// no call starts after it. Set and cleared around each step; a cap left from an earlier request (older than STALE_MS)
// no longer applies.
let cap = 0;
let capSet = 0;
function capUntil(t) { cap = t; capSet = Date.now(); }
function clearCap() { cap = 0; capSet = 0; }
const capAt = () => cap;
const pastCap = (t) => cap !== 0 && t > cap && t - capSet < STALE_MS;
const pastDeadline = (t) => (deadline !== 0 && t > deadline && t < deadline - RUN_MS + STALE_MS) || pastCap(t);

async function gatewayCall(fetchImpl, url, init, timeoutMs, { waitMs = WAIT_MS, onRetry = null, now = Date.now } = {}) {
  let last = null;
  for (let attempt = 0; attempt < 2; attempt++) {
    if (pastDeadline(now())) return { ...(last || { error: 'run deadline' }), attempts: attempt };
    if (attempt) {
      if (onRetry) { try { await onRetry(); } catch { /* counting is best effort; the retry still goes */ } }
      await new Promise((ok) => setTimeout(ok, waitMs));
    }
    const started = now();
    try {
      const r = await fetchImpl(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
      if (attempt === 0 && passing(r.status) && now() - started <= timeoutMs / 2) { last = { r }; continue; }
      return { r, attempts: attempt + 1 };
    } catch (e) {
      if (e && (e.name === 'TimeoutError' || e.name === 'AbortError')) return { error: 'timeout', attempts: attempt + 1 };
      if (attempt === 0 && now() - started <= timeoutMs / 2) { last = { error: 'network' }; continue; }
      return { error: 'network', attempts: attempt + 1 };
    }
  }
  return { ...last, attempts: 2 };
}

// 100 (Resilience): the failover chain. The AI Gateway was the only path to a model, one model per role. Now each role
// has a ranked list (the database's app.oversight_models: its model, then its backups, all served by the current tier),
// and after gatewayCall's one retry, a 403, a 404, a 5xx or a second 429 moves on to the next model. A dropped
// connection, a timeout or a 401 (the identity token refused) means the gateway itself isn't answering, so no other
// gateway model is tried: the chain goes straight to the second path. Any other answer (a 400) is final.
// The second path is another provider's OpenAI-compatible endpoint, read from three settings (MODEL_BACKUP_URL, an
// https address; MODEL_BACKUP_KEY; MODEL_BACKUP_MODEL). It is on in code: it is used whenever those settings exist.
// They don't yet: a truly separate provider needs an account and a key that only Aaron can create (RISKS.md RK170), so
// until then the ranked gateway list is the whole chain, and /api/ready says "not_configured". Never throws.
const GATEWAY = 'https://ai-gateway.vercel.sh/v1/chat/completions';
const MODEL_ID = /^[a-z0-9-]+\/[a-z0-9.:-]+$/;
const failOver = (status) => status === 403 || status === 404 || status === 429 || status >= 500;
const MAX_CHAIN = 4;

// A host the second path must never be pointed at: an address literal, a local name or a cloud-metadata name.
function privateHost(h) {
  const host = String(h || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!host || !host.includes('.') || host.includes(':')) return true;
  if (/^[0-9.]+$/.test(host)) return true;
  return /(^|\.)(localhost|local|internal|localdomain|home\.arpa)$/.test(host) || host === 'metadata.google.internal';
}
function backupPath(env = process.env) {
  const url = String(env.MODEL_BACKUP_URL || '').trim();
  const key = String(env.MODEL_BACKUP_KEY || '').trim();
  const model = String(env.MODEL_BACKUP_MODEL || '').trim();
  if (!url || !key || !model) return null;
  let u;
  try { u = new URL(url); } catch { return null; }
  if (u.protocol !== 'https:' || u.username || u.password || u.port || privateHost(u.hostname)) return null;
  if (!/^[A-Za-z0-9._:/-]{1,80}$/.test(model) || key.length < 8 || /\s/.test(key)) return null;
  return { url: u.toString(), key, model };
}
// What /api/ready reports about the second path: names and state only, never a value.
const backupState = (env = process.env) => (backupPath(env) ? 'configured'
  : (env.MODEL_BACKUP_URL || env.MODEL_BACKUP_KEY || env.MODEL_BACKUP_MODEL) ? 'invalid' : 'not_configured');

const post = (bearer, payload) => ({ method: 'POST', redirect: 'error',
  headers: { authorization: 'Bearer ' + bearer, 'content-type': 'application/json' }, body: JSON.stringify(payload) });

// models: the ranked list (the first is the role's own). payload(model): the request body for that model.
// Returns { r, used, path, tried } with r the answer to read (200, or a final 4xx), or { error, used: null, tried }.
// tried lists each model that didn't answer and why ({ model, why }), so the caller can record the failover.
// onRetry is PR F's counter: it is called for each retry and, here, before each failover call, so every extra call counts
// against the role's daily cap. A run past its deadline stops the chain at once.
async function modelCall(fetchImpl, { models, token, payload, timeoutMs, waitMs = WAIT_MS, env = process.env, onRetry = null }) {
  // The role's own model goes as the database named it (as before 100); a backup must look like a model ID.
  const given = Array.isArray(models) ? models : [];
  // CWE-1333 false positive: MODEL_ID is anchored with two single character classes split by a literal "/", so it runs in
  // linear time, and each input is at most 80 characters before it is tested.
  // nosemgrep: ajinabraham.njsscan.dos.regex_dos.regex_dos
  const list = [...new Set(given.filter((m, i) => typeof m === 'string' && m.length >= 1 && m.length <= 80 && (i === 0 || MODEL_ID.test(m))))].slice(0, MAX_CHAIN);
  const tried = [];
  if (typeof token === 'string' && token.length >= 20) {
    for (const [i, m] of list.entries()) {
      if (i && onRetry) { try { await onRetry(); } catch { /* best effort */ } }
      const got = await gatewayCall(fetchImpl, GATEWAY, post(token, payload(m)), timeoutMs, { waitMs, onRetry });
      if (got.error === 'run deadline') return { error: got.error, used: null, tried };
      if (got.r && got.r.status === 200) return { r: got.r, used: m, path: 'gateway', tried };
      const why = got.error || 'gateway ' + got.r.status;
      tried.push({ model: m, why });
      if (got.error || got.r.status === 401) break;
      if (!failOver(got.r.status)) return { r: got.r, used: m, path: 'gateway', tried };
    }
  } else {
    tried.push({ model: list[0] || 'none', why: 'no identity token' });
  }
  const b = backupPath(env);
  if (b) {
    const name = 'backup:' + b.model;
    if (tried.length && onRetry) { try { await onRetry(); } catch { /* best effort */ } }
    const body = payload(b.model);
    // OpenRouter (Aaron, Dec 19): ask it to route only to providers that don't keep or train on what we send, so
    // /privacy's promise holds whatever the account's own privacy settings say.
    if (new URL(b.url).hostname === 'openrouter.ai') body.provider = { data_collection: 'deny' };
    const got = await gatewayCall(fetchImpl, b.url, post(b.key, body), timeoutMs, { waitMs, onRetry });
    if (got.error === 'run deadline') return { error: got.error, used: null, tried };
    if (got.r && got.r.status === 200) return { r: got.r, used: name.slice(0, 80), path: 'backup', tried };
    tried.push({ model: name.slice(0, 80), why: got.error || 'backup ' + got.r.status });
  }
  return { error: tried.length ? tried[tried.length - 1].why : 'no model', used: null, tried };
}

module.exports = { gatewayCall, modelCall, backupPath, backupState, privateHost, startRun, clearRun, capUntil, clearCap, capAt, WAIT_MS, RUN_MS, GATEWAY };
