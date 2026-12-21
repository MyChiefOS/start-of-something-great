// GET /api/ready: whether every piece the site's own system needs is in place on this deployment, so route B can be
// proven live while the site is still closed (harness/STATUS.md). It answers only present/absent and which step
// failed: never a value, a key, a password or an address with its login.
//   identity_token  Vercel's identity token reached this function (x-vercel-oidc-token)
//   identity_token_verified  and its signature and claims check out (RK134), as Second and Third Look require: false
//                   here means they can't run, so the check after a deploy reads it, and so does the uptime
//                   monitor's "Identity token" check while the site is open (scripts/uptime.js)
//   broker          the key broker answered with the login and keys ("ok"), or why not
//   keys            the three keys the site signs people in with are present (from Vercel, or in the broker's answer)
//   github_signin   the GitHub sign-in app's settings are present in Vercel, under the names the site reads
//   github_setting_names  the names (never the values) of any GitHub-like settings, so a misnamed one can be fixed by
//                   a PR that reads the right name (the CLJO's review: X's settings turned out misnamed)
//   database        the pooler addresses tried, in order, until one logs dog_web in and runs "select 1" ("reached")
//   stage           the go-live stage, and whether LAUNCH_STAGE is set in Vercel
//   stage_repo      the stage the repository says (launch.json, the go-live release); LAUNCH_STAGE can only close it
//   vercel_env      Vercel's VERCEL_ENV as this function sees it (production, preview, or null when unset): anything
//                   but production keeps the site closed (launch.js), so the check after the go-live merge reads it
//   rules           the same for the hourly never-break checks (032): { last_run_s_ago }, "never", "closed" or "unreadable"
//   healer          the healer's counts (096): incidents, fingerprints active, in shadow and held, rollbacks, active
//                   tightenings and its last run; "closed", "never" or "unreadable" as the heartbeats are. Counts only
//   timers          the heartbeat (R-9): { last_run_s_ago } since the timers last finished, "never", "closed" while
//                   the site is closed (the timers don't run then), or "unreadable". A time, nothing else. The uptime
//                   monitor raises its issue when the site is open and this passes 15 minutes
//   broker          also "stale" when the broker failed and the site is running on its last good answer (control 4),
//                   which the uptime monitor reports while the site is open (control 3)
//   model_backup_path  100: the second model path's settings (MODEL_BACKUP_URL, _KEY, _MODEL): "configured",
//                   "invalid" or "not_configured". A state only, never a value
//   siem_push      104: the SIEM push's settings (SIEM_URL, SIEM_TOKEN): "configured", "invalid" or "not_configured"
//   code_signin_keys  whether code sign-in (023) hashes with the JEVs gate's own key: "same_as_gate" when the keys came
//                   from the broker (route B: the same Vault value), "vercel_settings" when Vercel settings won and may
//                   differ, so every code claim would fail (the CSO's review, finding 3), "none" without keys
//   key_rotation    Dec 18 audit (signin/rotation.js): for SESSION_SECRET and IP_HASH_KEY, whether a previous key is
//                   set ("none", "overlap", "overdue", "no_end_date", "too_long") and this instance's uses of it: in
//                   the overlap, late and refused. States and counts, never a value or a date. 109: FINGERPRINT_KEY,
//                   the same states for a fingerprint key rotation, the newest key's number and how many keys
//   fingerprint_keys  109: one yes/no, { all_on_one_key }: whether every key file and GitHub sign-in method is stored
//                   under one fingerprint key (a rotation has moved everyone over). The counts themselves are for the
//                   administrator only (/admin/controls; the security review of 4dd89d7, minor b). "closed" or
//                   "unreadable" as above
//   signin_rate     110: code, key-file and browser sign-ins over the last 30 days, each step counted (counts only, no
//                   person, no address): started, finished, and the outcomes in between, with each lane's rate and
//                   its 95% lower bound. "closed" or "unreadable" as above
//   outbound        the site's outbound allowlist (api/_outbound.js, guardrails round 2): this instance's requests to
//                   a host on the list and off it, and the hosts off it (names only, never a path or query)
// It changes nothing, and reads one time from one table (the heartbeat), only while the site is open. One check runs at a time per function instance, and its answer, good or bad,
// is kept for a minute, so calling it often costs the database almost nothing (the CSO's review, M2). The pooler
// address that answered is remembered for the instance, so later checks log in once.
'use strict';

const sitekeys = require('../db/sitekeys');
const launch = require('../launch');

let cached = null; // { at, body }
let running = null;
let goodHost = null;

function reply(res, code, body) {
  res.statusCode = code;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(body));
}

// What a failed login says, in a word (never the message itself, which can echo the address).
function why(e) {
  const m = String((e && e.message) || '');
  if (/tenant or user not found/i.test(m)) return 'tenant_not_found';
  if (/password authentication failed/i.test(m)) return 'password_refused';
  if (/timeout|timed out/i.test(m)) return 'timeout';
  return 'error' + (e && e.code ? '_' + String(e.code).replace(/[^A-Za-z0-9_]/g, '').slice(0, 12) : '');
}

async function probe(url, { connect }) {
  try {
    return (await require('../db').ping(url, connect ? { connectImpl: connect } : {})) ? 'reached' : 'error';
  } catch (e) {
    return why(e);
  }
}

const KEY_NAMES = ['SESSION_SECRET', 'IP_HASH_KEY', 'FINGERPRINT_KEY_1'];

// Whether the site's fingerprint keys are the broker's (the gate's own Vault values) or Vercel settings that win over
// them (sitekeys: settings already present are never replaced). 109: every FINGERPRINT_KEY_<n>, since a code is now
// hashed with the newest: a newest key the gate doesn't hold would make every claim fail. Values are compared here and
// never reported.
function codeKeys(got, env) {
  const given = (got.body && got.body.keys) || {};
  const names = [...new Set([...Object.keys(env), ...Object.keys(given)].filter((k) => /^FINGERPRINT_KEY_\d{1,3}$/.test(k)))];
  if (got.source === 'vercel') return env.FINGERPRINT_KEY_1 ? 'vercel_settings' : 'none';
  if (given.FINGERPRINT_KEY_1) return names.every((k) => given[k] && (!env[k] || env[k] === given[k])) ? 'same_as_gate' : 'vercel_settings';
  return env.FINGERPRINT_KEY_1 ? 'vercel_settings' : 'none';
}

async function heartbeat(env, timersAge) {
  if (launch.stage(env) !== 'public') return 'closed';
  try {
    const age = await timersAge();
    return age == null ? 'never' : { last_run_s_ago: age };
  } catch {
    return 'unreadable';
  }
}
const readAge = () => {
  const db = require('../db');
  if (!db.configured()) throw new Error('no database');
  return db.run({ actor: 'anon' }, (t) => require('../db/notify').timersAge(t));
};
// The hourly never-break checks' heartbeat (032), read the same way.
const readRulesAge = () => {
  const db = require('../db');
  if (!db.configured()) throw new Error('no database');
  return db.run({ actor: 'anon' }, (t) => require('../db/notify').rulesAge(t));
};

// The healer's counts (096), read the same way: counts only.
const readHealer = () => {
  const db = require('../db');
  if (!db.configured()) throw new Error('no database');
  return db.run({ actor: 'anon' }, async (t) => (await t`select app.heal_status() as s`)[0].s);
};
async function healer(env, read) {
  if (launch.stage(env) !== 'public') return 'closed';
  try {
    const s = await read();
    return s && s.last_run_s_ago == null && !s.incidents ? 'never' : s;
  } catch {
    return 'unreadable';
  }
}

// 109 and 110: how far a fingerprint key rotation has got, and the sign-in rate, read the same way: counts only.
const readCounts = (q) => () => {
  const db = require('../db');
  if (!db.configured()) throw new Error('no database');
  return db.run({ actor: 'anon' }, async (t) => (await q(t))[0].s);
};
// Only whether everyone is on one key leaves this page, never the counts (the review of 4dd89d7, minor b).
const oneKey = (s) => {
  const versions = new Set();
  for (const v of Object.values(s && typeof s === 'object' ? s : {})) {
    if (v && typeof v === 'object') for (const [k, n] of Object.entries(v)) if (Number(n) > 0) versions.add(k);
  }
  return { all_on_one_key: versions.size <= 1 };
};
const readFingerprintKeys = readCounts((t) => t`select app.fingerprint_key_counts() as s`);
const readSigninRate = readCounts((t) => t`select app.signin_rate(30) as s`);
async function counts(env, read) {
  if (launch.stage(env) !== 'public') return 'closed';
  try { return await read(); } catch { return 'unreadable'; }
}

async function check(req, { env = process.env, connect, fetchImpl, timersAge = readAge, rulesAge = readRulesAge, healerRead = readHealer, verify,
  fingerprintRead = readFingerprintKeys, signinRead = readSigninRate } = {}) {
  // Noted before ensure(), which removes the token from the request (M3).
  const identityToken = Boolean(req.headers && req.headers['x-vercel-oidc-token']);
  const identityTokenVerified = identityToken && Boolean(await sitekeys.verifiedToken(req, verify ? { verify } : {}));
  const got = await sitekeys.ensure(req, { force: true, env, ...(fetchImpl ? { fetchImpl } : {}) });
  const database = {};
  if (got.source === 'vercel') {
    database.vercel = await probe(null, { connect });
  } else {
    const list = sitekeys.candidates(got.body);
    // The address that answered before goes first; stop at the first that answers.
    list.sort((a, b) => (b.host === goodHost) - (a.host === goodHost));
    for (const c of list) {
      const r = await probe(c.url, { connect });
      database[c.host.split('.')[0]] = r;
      if (r === 'reached') { goodHost = c.host; break; }
    }
  }
  const keys = got.body ? KEY_NAMES.every((k) => Boolean(env[k] || (got.body.keys && got.body.keys[k]))) : KEY_NAMES.every((k) => Boolean(env[k]));
  return {
    identity_token: identityToken,
    identity_token_verified: identityTokenVerified,
    broker: got.source === 'broker' ? 'ok' : got.source === 'cached' ? 'stale' : got.source === 'vercel' ? 'not_used' : (got.error || 'none'),
    keys,
    github_signin: Boolean(env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET),
    github_setting_names: Object.keys(env).filter((k) => /git_?hub/i.test(k) && /^[A-Z0-9_]{1,64}$/.test(k)).sort(),
    database,
    code_signin_keys: codeKeys(got, env),
    stage: launch.stage(env),
    stage_repo: launch.repoStage(),
    vercel_env: env.VERCEL_ENV ? String(env.VERCEL_ENV).trim().toLowerCase().slice(0, 20) : null,
    launch_stage_set: Boolean(String(env.LAUNCH_STAGE || '').trim()),
    model_backup_path: require('../oversight/retry').backupState(env),
    siem_push: require('../oversight/siem').state(env),
    timers: await heartbeat(env, timersAge),
    rules: await heartbeat(env, rulesAge),
    healer: await healer(env, healerRead),
    key_rotation: require('../signin/rotation').report(env),
    fingerprint_keys: await counts(env, async () => oneKey(await fingerprintRead())),
    signin_rate: await counts(env, signinRead),
    outbound: require('./_outbound').report()
  };
}

// identity_token_verified is each caller's own: its token is read now and checked for this request, outside the
// minute's shared answer, so the uptime monitor's second look 20 seconds later reads a fresh result, and no caller sets
// the answer others get (the review of #123, F3). The check is cheap (Vercel's keys are kept an hour) and gives up
// after 2 seconds.
async function handle(req, res, deps = {}) {
  if (req.method !== 'GET') { res.setHeader('Allow', 'GET'); return reply(res, 405, { error: 'Method not allowed.' }); }
  const mine = sitekeys.verifiedToken(req, deps.verify ? { verify: deps.verify } : {});
  const own = async (body) => (body && typeof body === 'object' && !body.error
    ? { ...body, identity_token_verified: Boolean(await mine) } : body);
  if (cached && Date.now() - cached.at < 60_000) return reply(res, 200, await own(cached.body));
  if (!running) {
    running = check(req, deps)
      .catch(() => ({ error: 'check_failed' }))
      .then((body) => { cached = { at: Date.now(), body }; return body; })
      .finally(() => { running = null; });
  } else if (req.headers) {
    delete req.headers['x-vercel-oidc-token']; // never left on a request that didn't run the check (M3)
  }
  return reply(res, 200, await own(await running));
}

module.exports = async (req, res) => {
  try {
    await handle(req, res);
  } catch {
    if (!res.headersSent) reply(res, 500, { error: 'Something went wrong.' });
  }
};
module.exports.handle = handle;
module.exports.check = check;
module.exports._reset = () => { cached = null; running = null; goodHost = null; };
// Every database call in this route knows its request, for the audit log (053).
module.exports = require('../db').entry(module.exports);
