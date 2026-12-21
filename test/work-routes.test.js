// Dec 18 audit, H3: GET /api/work/threats answered 404 to everyone, Aaron included, because the route was missing from
// the handler's list of reads. Every signed-in read of /api/work is now named once (SIGNED_READS) and each is driven here
// end to end, through the real handler against a Postgres built from the migrations: signed out, as a member, and as
// the administrator. Needs TEST_DATABASE_URL (skipped without it, required in CI).
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const postgres = require('postgres');
const db = require('../db');
const c = require('../signin/crypto');
const store = require('../db/signin');
const api = require('../api/work.js');
const { migrate } = require('../scripts/migrate');
const { promote, shadowMode, asSignin } = require('./helpers');

// No database needed: the list itself.
test('every signed-in read the handler serves is in SIGNED_READS, and none is also public or a write', () => {
  const src = require('fs').readFileSync(require.resolve('../api/work.js'), 'utf8');
  const used = new Set([...src.matchAll(/route === '([a-z]+)'/g)].map((m) => m[1]).filter((r) => !(r in api.WRITES) || r === 'requests'));
  for (const r of used) assert.ok(api.SIGNED_READS.includes(r) || r in api.PUBLIC, r + ' is handled but not listed');
  for (const r of api.SIGNED_READS) assert.ok(!(r in api.PUBLIC), r + ' is public too');
  assert.ok(api.SIGNED_READS.includes('threats'));
});

const SERVER = process.env.TEST_DATABASE_URL;
if (!SERVER) {
  if (process.env.CI) test('work route tests need TEST_DATABASE_URL in CI', () => assert.fail('TEST_DATABASE_URL is not set'));
  else test('work routes against a database', { skip: 'set TEST_DATABASE_URL to a Postgres server to run them' }, () => {});
  return;
}

const NAME = 'dog_work_routes_' + crypto.randomBytes(4).toString('hex');
const WEB = NAME + '_web';
const PW = crypto.randomBytes(18).toString('base64url');
let server, su, web, aaron, ann;
const at = (base, d, user, password) => { const u = new URL(base); u.pathname = '/' + d; if (user) { u.username = user; u.password = password; } return u.toString(); };
const run = (ctx, fn) => db.tx(web, ctx, fn);
const asOwner = (sql) => su.begin(async (t) => { await t.unsafe('set local role dog_owner'); await t.unsafe(sql); });

test.before(async () => {
  server = postgres(SERVER, { max: 1, ssl: false, onnotice: () => {} });
  await server.unsafe('create database ' + NAME);
  su = postgres(at(SERVER, NAME), { max: 2, ssl: false, onnotice: () => {} });
  await migrate(su);
  await shadowMode(su);
  await asOwner('update app.watch_settings set alert_floor = 1000000, hard_limit_per_hour = 10000000, copy_limit_per_hour = 10000000, repeat_alert_count = 10000000, signup_floor = 1000000');
  await su.unsafe(`create role ${WEB} login noinherit password '${PW}'; grant dog_app to ${WEB}`);
  web = db.connect(at(SERVER, NAME, WEB, PW), { ssl: false, max: 4 });
  aaron = await member('Aaron', { admin: true });
  ann = await member('Ann');
});
test.after(async () => {
  for (const x of [web, su]) if (x) await x.end({ timeout: 5 });
  if (server) {
    await server.unsafe(`drop database if exists ${NAME} with (force)`);
    await server.unsafe(`drop role if exists ${WEB}`);
    await server.end({ timeout: 5 });
  }
});

async function member(name, { admin = false } = {}) {
  const token = c.token(32);
  const out = await asSignin(su)((t) => store.signIn(t, { provider: 'github', fingerprints: [c.sha256hex(crypto.randomUUID())], keyVersion: 1,
    level: 1, displayName: name, sessionHash: c.sha256hex(token), sessionDays: 30 }));
  await promote(su, out.memberId);
  if (admin) await asOwner(`update app.members set is_admin = true where id = '${out.memberId}'`);
  return { id: out.memberId, name, cookie: '__Host-dog_session=' + token };
}
function res() {
  const r = { statusCode: 200, headers: {}, body: '', headersSent: false };
  r.setHeader = (k, v) => { r.headers[k.toLowerCase()] = v; };
  r.getHeader = (k) => r.headers[k.toLowerCase()];
  r.end = (b) => { r.body = b || ''; r.headersSent = true; };
  return r;
}
let ip = 1;
async function get(route, { cookie = '', search = '', site = 'same-origin' } = {}) {
  const headers = { host: 'dayonegreat.com', cookie, 'x-vercel-forwarded-for': '198.51.100.' + (ip++ % 250), 'x-vercel-ip-country': 'US' };
  if (site) headers['sec-fetch-site'] = site;
  const params = Object.fromEntries(new URLSearchParams(search.replace(/^\?/, '')));
  const r = res();
  await api.handle({ method: 'GET', url: '/api/work/' + route + search, headers, query: { route, ...params } }, r, run);
  if (/^text\/csv/.test(String(r.headers['content-type']))) return { status: r.statusCode, headers: r.headers, csv: r.body, json: null };
  return { status: r.statusCode, json: r.body ? JSON.parse(r.body) : null };
}

const RANDOM = '00000000-0000-4000-8000-0000000000aa';
// For each signed-in read: its query, and what a signed-out visitor, a member and the administrator get.
const CASES = {
  threats: { anon: 401, member: 403, admin: 200 },
  admin: { anon: 401, member: 403, admin: 200 },
  person: { anon: 401, member: 403, admin: 200 },
  words: { anon: 401, member: 403, admin: 200 }, // 118: words the Agentic Wall withheld
  trust: { anon: 401, member: 403, admin: 200 },
  console: { search: '?tab=summary', anon: 401, member: 403, admin: 200 },
  // 108 (AL14): the audit records.
  audit: { search: '?outcome=failure', anon: 401, member: 403, admin: 200 },
  mine: { anon: 401, member: 200, admin: 200 },
  network: { anon: 401, member: 200, admin: 200 },
  requests: { anon: 401, member: 200, admin: 200 },
  request: { search: '?id=' + RANDOM, anon: 401, member: 404, admin: 404 },
  payment: { search: '?request=' + RANDOM, anon: 401, member: 404, admin: 404 },
  bounty: { search: '?task=' + RANDOM, anon: 200, member: 200, admin: 200 }
};

test('the table covers every signed-in read', () => {
  assert.deepStrictEqual(Object.keys(CASES).sort(), [...api.SIGNED_READS].sort());
});

for (const [route, x] of Object.entries(CASES)) {
  test('GET /api/work/' + route + ': signed out ' + x.anon + ', member ' + x.member + ', administrator ' + x.admin + ' (never 404 for a missing route)', async () => {
    const s = x.search || '';
    const anon = await get(route, { search: s });
    assert.strictEqual(anon.status, x.anon, 'signed out ' + JSON.stringify(anon.json));
    const m = await get(route, { cookie: ann.cookie, search: s });
    assert.strictEqual(m.status, x.member, 'member ' + JSON.stringify(m.json));
    const a = await get(route, { cookie: aaron.cookie, search: s });
    assert.strictEqual(a.status, x.admin, 'admin ' + JSON.stringify(a.json));
    for (const r of [anon, m, a]) assert.doesNotMatch(String(r.json && r.json.error), /^Not found/, 'the route exists');
  });
}

test('H3: the threat view is refused (403) to a signed-out browser from another site, and to a member; the administrator gets its data, audited', async () => {
  for (const site of ['cross-site', null]) assert.strictEqual((await get('threats', { site })).status, 403, String(site));
  assert.strictEqual((await get('threats', { cookie: aaron.cookie, site: 'cross-site' })).status, 403, 'even Aaron, from another site (RK145)');
  const m = await get('threats', { cookie: ann.cookie });
  assert.deepStrictEqual([m.status, m.json.error], [403, 'Only an administrator sees this.']);
  const before = (await su.unsafe(`select count(*)::int as n from app.audit_log where action = 'admin.read' and detail ->> 'area' = 'threats'`))[0].n;
  const a = await get('threats', { cookie: aaron.cookie });
  assert.strictEqual(a.status, 200, JSON.stringify(a.json));
  assert.strictEqual(typeof a.json.on, 'object', 'the filters are reported');
  assert.ok(a.json.memory && a.json.nodes, 'memory and the graph are there: ' + Object.keys(a.json).join());
  const after = (await su.unsafe(`select count(*)::int as n from app.audit_log where action = 'admin.read' and detail ->> 'area' = 'threats'`))[0].n;
  assert.strictEqual(after, before + 1, 'the read is in the audit log');
  assert.strictEqual((await get('threats', { cookie: aaron.cookie, search: '?x=1' })).status, 400, 'takes no query');
});

test('AL14 (108): the audit records, from our own pages only, as a page or a CSV export, and each read recorded', async () => {
  assert.strictEqual((await get('audit', { cookie: aaron.cookie, site: 'cross-site' })).status, 403, 'not from another site');
  assert.strictEqual((await get('audit', { cookie: aaron.cookie, search: '?evil=1' })).status, 400);
  assert.strictEqual((await get('audit', { cookie: aaron.cookie, search: '?format=xml' })).status, 400);
  assert.strictEqual((await get('audit', { cookie: aaron.cookie, search: '?ip=nonsense' })).status, 400);
  const page = await get('audit', { cookie: aaron.cookie, search: '?action=member.joined' });
  assert.strictEqual(page.status, 200, JSON.stringify(page.json));
  assert.ok(page.json.rows.length >= 1 && page.json.rows.every((r) => r.action === 'member.joined'));
  assert.ok(page.json.status && page.json.status.chain, 'with the chain and the copy');
  const exp = await get('audit', { cookie: aaron.cookie, search: '?action=member.joined&format=csv' });
  assert.strictEqual(exp.status, 200);
  assert.match(exp.headers['content-disposition'], /^attachment; filename="audit-records\.csv"$/);
  assert.strictEqual(exp.headers['cache-control'], 'no-store');
  assert.match(exp.csv, /^seq,at,action,/);
  const [{ n }] = await su.unsafe(`select count(*)::int as n from app.audit_log where action = 'admin.read' and detail ->> 'area' = 'audit_log' and (detail ->> 'export')::boolean`);
  assert.ok(n >= 1, 'the export is in the audit log');
});
