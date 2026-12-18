// The only way the site talks to the database.
//   G1: production connections must go through a connection pooler; a direct address is refused.
//   S8: queries are tagged templates, so every value travels to Postgres as a parameter, never as SQL text.
//       Raw SQL is banned outside scripts/migrate.js by a code check (.semgrep/database.yml).
//   S1/S3: every request runs in one transaction as the dog_app role, with who is acting set for that
//       transaction only, so row-level security decides what each request can see and nothing carries over
//       to the next request on a pooled connection.
'use strict';

// Guardrails round 2: every outbound request this function makes is checked against the site's allowlist (alerts only).
require('../api/_outbound');

const postgres = require('postgres');
const { AsyncLocalStorage } = require('async_hooks');
const v = require('./validate');

// Connection poolers we accept, by host name and port. Supabase: its shared pooler (Supavisor) in transaction
// mode on port 6543. (Its dedicated pooler, db.<ref>.supabase.co, is reachable only over IPv6, which Vercel's
// functions don't have.) Neon: the "-pooler" address of an endpoint.
const POOLERS = [
  { host: /^[a-z0-9-]+\.pooler\.supabase\.com$/, ports: ['6543'] },
  { host: /^ep-[a-z0-9-]+-pooler\.[a-z0-9.-]+\.neon\.tech$/, ports: ['', '5432'] }
];

function pooledUrl(url) {
  let u;
  try { u = new URL(url); } catch { throw new Error('DATABASE_URL is not a valid address'); }
  if (u.protocol !== 'postgres:' && u.protocol !== 'postgresql:') throw new Error('DATABASE_URL must be a postgres:// address');
  const ok = POOLERS.some((p) => p.host.test(u.hostname) && p.ports.includes(u.port));
  if (!ok) throw new Error('DATABASE_URL must point at a connection pooler in transaction mode (G1)');
  return url;
}

// Encrypted, with the server's certificate checked against trusted roots: Neon's certificates verify against the
// usual public roots; Supabase's are signed by Supabase's own root, whose certificate (public, not a secret) goes
// in DATABASE_CA. Plain 'require' would encrypt without checking who answers, so it is never used.
function tls(ca) {
  // A given certificate is added to Node's usual roots rather than replacing them, so a publicly signed
  // certificate still verifies.
  return ca ? { rejectUnauthorized: true, ca: [...require('tls').rootCertificates, ca] } : { rejectUnauthorized: true };
}

// Pooler-friendly settings: no named prepared statements (transaction poolers can't keep them), a few connections
// per function instance, and short timeouts so a slow database can't hang a request. Settings written into the
// address itself (such as sslmode or channel_binding) are dropped: the driver would send them to Postgres as
// session settings, and the options below are the ones that count.
// Without a DATABASE_CA setting (route B sets none), Supabase's root certificate from the repository is used: it is
// public, and kept as db/certs/supabase-root.js so it is bundled with every function.
function connect(url, { ssl = tls(process.env.DATABASE_CA || require('./certs/supabase-root')), max = 3 } = {}) {
  const u = new URL(url);
  u.search = '';
  return postgres(u.toString(), {
    prepare: false,
    max,
    ssl,
    idle_timeout: 20,
    connect_timeout: 5,
    max_lifetime: 60 * 30,
    onnotice: () => {}
  });
}

// The site's one shared connection pool, made on first use. It stays inside this file: the rest of the site
// reaches the database only through run(), so every query has an actor and a transaction.
let shared;
function fromEnv() {
  if (!shared) {
    if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is not set');
    shared = connect(pooledUrl(process.env.DATABASE_URL));
  }
  return shared;
}

// Whether Release 2 runs: a database address is set (without reading or checking it here) AND Aaron has opened the
// gate (LAUNCH_STAGE is public, launch.js; "preview" counts as closed). While closed, every route behaves as if there were no
// database, so setting up the database can never open the site by itself.
// Exactly public, never "anything but closed": a stage added later can't open Release 2 by accident (CSO review of
// PR #50, F2).
const configured = () => Boolean(process.env.DATABASE_URL) && require('../launch').stage() === 'public';

// What the site's functions call: db.run({ actor: 'member', memberId }, (t) => members.get(t, id)).
// A refused password (the CSO's controls 2 and 4, 027's PR) never cuts the site off: the key broker is asked again and
// the request is retried once, on the new address (db/sitekeys.js refetch).
const run = async (ctx, fn) => retryRefused(() => tx(fromEnv(), ctx, fn));

// Postgres's "invalid_password" (28P01), or the pooler's wording of it. Refused at sign-in, before any statement runs,
// so trying the whole request again is safe.
const passwordRefused = (e) => Boolean(e) && (e.code === '28P01' || /password authentication failed/i.test(String(e.message || '')));
async function retryRefused(attempt, { env = process.env, refetch = () => require('./sitekeys').refetch() } = {}) {
  const used = env.DATABASE_URL;
  try {
    return await attempt();
  } catch (e) {
    if (!passwordRefused(e)) throw e;
    // Another request may already have the new password in place; otherwise ask the broker.
    if (env.DATABASE_URL === used && !(await refetch())) throw e;
    if (env.DATABASE_URL === used) throw e; // the broker gave the same password: retrying can't help
    return attempt();
  }
}

const ACTORS = ['anon', 'member', 'agent', 'admin', 'system'];

// Checks that the actor makes sense: members and Aaron carry a member ID, agents an agent ID and their owner's
// member ID, and anonymous visitors and the site itself carry neither.
function context(ctx) {
  if (!ctx || typeof ctx !== 'object') throw new Error('every database call needs to say who is acting');
  const actor = v.oneOf('actor', ctx.actor, ACTORS);
  const memberId = ctx.memberId == null ? null : v.uuid('memberId', ctx.memberId);
  const agentId = ctx.agentId == null ? null : v.uuid('agentId', ctx.agentId);
  const needsMember = actor === 'member' || actor === 'admin' || actor === 'agent';
  if (needsMember !== (memberId !== null)) throw new Error(actor + ' calls ' + (needsMember ? 'need' : 'must not have') + ' a member ID');
  if ((actor === 'agent') !== (agentId !== null)) throw new Error(actor + ' calls ' + (actor === 'agent' ? 'need' : 'must not have') + ' an agent ID');
  // Aaron's note for the record, such as why he banned someone (PR 6); the database copies it into the audit log.
  const note = ctx.note == null || ctx.note === '' ? null : v.text('note', ctx.note, { max: 200 });
  if (note !== null && actor !== 'admin') throw new Error('only admin calls carry a note');
  // A fresh sign-in (PR 7): the site checked that this member signed in within the last few minutes, which raising an
  // agent to act on its own requires. Only people's calls carry it.
  const fresh = ctx.fresh === true;
  if (fresh && actor !== 'member' && actor !== 'admin') throw new Error('only member calls can be fresh');
  // The request's own session, by its hash (PR 15's second review, R1): the database reads from it which sign-in
  // method the person signed in with, and records it on the agent keys, rules and links they make, so that unlinking
  // a method undoes what its sessions did. Only people's calls carry one; it proves nothing by itself (the database
  // uses it only if it is the acting member's own current session).
  const session = ctx.session == null ? null : String(ctx.session);
  if (session !== null && !/^[0-9a-f]{64}$/.test(session)) throw new Error('session must be a session hash');
  if (session !== null && actor !== 'member' && actor !== 'admin') throw new Error('only member calls carry a session');
  // Fix 3 (019): the database decides who is acting, from proof. People prove it with their session, agents with their
  // key (by its hash), and the site itself with its own secret (never from a caller). Under route B (Aaron, Oct 26) the
  // timers run through a database-side wrapper and the site never holds that secret; CRON_SECRET from the environment
  // is read here only as route B's fallback to Vercel settings (CHARTER.md §2), so switching routes needs no code change.
  if ((actor === 'member' || actor === 'admin') && session === null) throw new Error(actor + ' calls need the session that proves who is acting');
  const keyHash = ctx.keyHash == null ? null : String(ctx.keyHash);
  if (keyHash !== null && !/^[0-9a-f]{64}$/.test(keyHash)) throw new Error('keyHash must be an agent key hash');
  if ((actor === 'agent') !== (keyHash !== null)) throw new Error(actor + ' calls ' + (actor === 'agent' ? 'need' : 'must not have') + ' the agent key that proves who is acting');
  // 086 review: the wiki's big write is the one statement allowed 60 s instead of 5 s; only the site's own anon
  // timer call can ask for it.
  const timeout = ctx.timeout === 'wiki' && actor === 'anon' ? 'wiki' : null;
  return { actor, memberId: memberId || '', agentId: agentId || '', note: note || '', fresh: fresh ? '1' : '', session: session || '', keyHash: keyHash || '', timeout };
}

// The request behind each database call, for the audit log (053; Aaron, Nov 8: NIST SP 800-53 AU-3 and the DISA
// application STIG, V-222447, V-222448, V-222470): the connecting address, as Vercel itself sets it
// (x-vercel-forwarded-for, which a visitor can't supply), the user agent, the referrer, the method, the path (no query
// string, so no codes or keys in it) and the host. Each API route runs inside withRequest; every transaction then
// hands these to the database, which copies them beside each audit row it writes and keeps them a year.
const requests = new AsyncLocalStorage();
const cut = (x, n) => (typeof x === 'string' ? x.replace(/[\u0000-\u001f\u007f]/g, '').slice(0, n) : '');
// The referring page without its query or fragment: a search's words never reach the audit log (the review of 053, L2).
function origPath(u) {
  if (typeof u !== 'string' || !u) return '';
  try { const x = new URL(u); return x.origin + x.pathname; } catch { return ''; }
}
function requestOf(req) {
  if (!req || !req.headers) return null;
  const h = req.headers;
  let ip = String(h['x-vercel-forwarded-for'] || '').split(',')[0].trim();
  const mapped = ip.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i);
  if (mapped) ip = mapped[1];
  if (!/^(\d{1,3}(\.\d{1,3}){3}|[0-9a-fA-F:]{2,45})$/.test(ip)) ip = '';
  // 100: the firewall let this request through unchecked (middleware.js sets this and removes a visitor's copy).
  const unchecked = ['error', 'body_timeout', 'body_error'].includes(h['x-wall-unchecked']) ? h['x-wall-unchecked'] : '';
  return { ip, ua: cut(h['user-agent'], 512), referer: cut(origPath(h.referer || h.referrer), 512), method: cut(req.method, 10),
    path: cut(String(req.url || '').split('?')[0], 300), host: cut(h.host, 100), unchecked, noted: false };
}
const withRequest = (req, fn) => requests.run(requestOf(req), fn);
// An API route's entry, run inside its request (its other exports, such as handle, are kept on it).
const entry = (fn) => Object.assign(function (req, res) { return withRequest(req, () => fn.call(this, req, res)); }, fn);

// Runs fn inside one transaction as dog_app, acting as the caller only if the database accepts the proof (fix 3, 019):
// app.act_as looks the session or agent key up itself, sets who is acting for this transaction only and stamps it, so
// nothing the site sets by hand counts. Every setting is written every time, including empty ones, so a pooled
// connection never keeps the last caller's.
// 108 (AL11, V-222484, V-222485): a transaction that failed in the audit log's own code (a record that couldn't be
// written, or the halt while the chain is broken) is reported to the administrators from a second, separate
// transaction: an alert written inside the failed one would be undone with it. Only the error's code and a fixed name
// for where it failed leave; never the request or its data. The report never changes what the caller sees.
const AUDIT_TABLES = new Set(['audit_log', 'audit_net', 'audit_chain']);
function auditFailure(e) {
  if (!e || typeof e !== 'object' || typeof e.code !== 'string' || !/^[0-9A-Z]{5}$/.test(e.code)) return null;
  if (e.code === 'AU001') return 'audit_halt';
  if (AUDIT_TABLES.has(e.table_name)) return 'table.' + e.table_name;
  const first = String(e.where || '').split('\n')[0];
  const fn = first.match(/function app\.(audit_[a-z_]+|watch_audit)\(/);
  if (fn) return 'fn.' + fn[1];
  if (/insert into app\.audit_(log|net)\b/i.test(first)) return 'insert.audit';
  return null;
}
async function tx(sql, ctx, fn) {
  try {
    return await txInner(sql, ctx, fn);
  } catch (e) {
    const place = auditFailure(e);
    if (place) {
      try {
        await sql.begin(async (t) => {
          await t`set local role dog_app`;
          await t`select set_config('search_path', 'pg_catalog', true), set_config('statement_timeout', '5s', true)`;
          await t`select app.act_as('anon', null, null, false, null, null, null)`;
          await t`select app.audit_failure_note(${e.code}, ${place})`;
        });
      } catch { /* best effort: the failed change already didn't happen */ }
    }
    throw e;
  }
}
async function txInner(sql, ctx, fn) {
  const c = context(ctx);
  const secret = c.actor === 'system' ? String(process.env.CRON_SECRET || '') : '';
  return sql.begin(async (t) => {
    // Clear anything an earlier request on this pooled connection could have left behind: open cursors and
    // session-level locks. The search path is fixed so no other schema's functions can stand in for Postgres's own.
    await t`close all`;
    await t`set local role dog_app`;
    const r = requests.getStore() || {};
    await t`select set_config('app.req_ip', ${r.ip || ''}, true), set_config('app.req_ua', ${r.ua || ''}, true),
                   set_config('app.req_referer', ${r.referer || ''}, true), set_config('app.req_method', ${r.method || ''}, true),
                   set_config('app.req_path', ${r.path || ''}, true), set_config('app.req_host', ${r.host || ''}, true),
                   set_config('app.req_unchecked', ${r.unchecked || ''}, true)`;
    await t`select set_config('app.note', ${c.note}, true),
                   set_config('app.stamp', '', true),
                   set_config('search_path', 'pg_catalog', true),
                   set_config('statement_timeout', ${c.timeout === 'wiki' ? '60s' : '5s'}, true),
                   pg_advisory_unlock_all()`;
    await t`select app.act_as(${c.actor}, ${c.memberId || null}::uuid, ${c.agentId || null}::uuid, ${c.fresh === '1'},
                              ${c.session || null}, ${c.keyHash || null}, ${secret || null})`;
    // 100: a fail-open is counted once a request (its reason only, never its body), in its own savepoint so it can't
    // fail the request.
    if (r.unchecked && !r.noted) {
      r.noted = true;
      try { await t.savepoint((sp) => sp`select app.wall_failopen_note(${r.unchecked})`); } catch { /* the count is best effort */ }
    }
    return fn(t);
  });
}

// Route B (db/sitekeys.js): the address the key broker made, set only when Vercel set none, and the one place that
// says whether an address is set. G1: DATABASE_URL is still read and written only in this file.
const hasAddress = (env = process.env) => Boolean(env.DATABASE_URL);
function setAddress(url, env = process.env) { if (!env.DATABASE_URL) env.DATABASE_URL = pooledUrl(url); }
// A rotated password (the CSO's review, M1): the new address replaces the old, and the old pool is ended so no new
// connection uses the old password. Requests already running finish on their own connections.
function replaceAddress(url, env = process.env) {
  env.DATABASE_URL = pooledUrl(url);
  if (shared) { const old = shared; shared = null; old.end({ timeout: 5 }).catch(() => {}); }
}
// For /api/ready: "select 1" on one address, or on Vercel's when none is given; a fresh connection, closed after.
async function ping(url, { connectImpl = connect } = {}) {
  const sql = connectImpl(pooledUrl(url || process.env.DATABASE_URL), { max: 1 });
  try { const [r] = await sql`select 1 as one`; return Boolean(r && r.one === 1); } finally { await sql.end({ timeout: 2 }).catch(() => {}); }
}

module.exports = { pooledUrl, connect, tls, tx, run, auditFailure, withRequest, requestOf, entry, configured, ACTORS, hasAddress, setAddress, replaceAddress, ping, retryRefused, passwordRefused };
