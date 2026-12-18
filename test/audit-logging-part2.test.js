// 108, audit logging's second part (ACCEPTANCE.md AL11 to AL15; AUDIT-LOGGING.md; Aaron, Nov 8: the DISA application
// STIG's halt on audit failure, hash chain and signed digest, and a private copy on Vercel). Against a Postgres built
// from the migrations, through the site's own code. Needs TEST_DATABASE_URL (skipped without it, required in CI).
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const postgres = require('postgres');
const db = require('../db');
const c = require('../signin/crypto');
const store = require('../db/signin');
const work = require('../db/work');
const copy = require('../oversight/auditcopy');
const { migrate } = require('../scripts/migrate');
const { promote, shadowMode, asSignin } = require('./helpers');

const SERVER = process.env.TEST_DATABASE_URL;
if (!SERVER) {
  if (process.env.CI) test('audit logging part 2 tests need TEST_DATABASE_URL in CI', () => assert.fail('TEST_DATABASE_URL is not set'));
  else test('audit logging part 2 against a database', { skip: 'set TEST_DATABASE_URL to a Postgres server to run them' }, () => {});
  return;
}

const NAME = 'dog_audit2_test_' + crypto.randomBytes(4).toString('hex');
const WEB = NAME + '_web';
const PW = crypto.randomBytes(18).toString('base64url');
let server, su, web, aaron;
const at = (base, d, user, password) => { const u = new URL(base); u.pathname = '/' + d; if (user) { u.username = user; u.password = password; } return u.toString(); };
const q = (s) => su.unsafe(s);
const asOwner = (sql) => su.begin(async (t) => { await t.unsafe('set local role dog_owner'); await t.unsafe(sql); });
const anon = { actor: 'anon' };
const REQ = { method: 'POST', url: '/api/x', headers: { 'x-vercel-forwarded-for': '198.51.100.7', 'user-agent': 'Test/1.0', host: 'dayonegreat.com' } };
// The timer's chain run, as often as a test needs (the run itself waits 50 seconds between runs).
const chainRun = async () => { await asOwner('update app.audit_chain_head set last_run_at = null'); const [r] = await db.tx(web, anon, (t) => t`select app.audit_chain_run() as r`); return r.r; };
const sealAll = async () => { for (let i = 0; i < 20; i++) { const r = await chainRun(); if (!r || r.sealed === 0) return; } };
const alerts = async (like) => (await q(`select title, body, dedupe_key from app.notices where member_id is null and kind = 'alert' and dedupe_key like '${like}' order by created_at`));
const head = async () => (await q('select * from app.audit_chain_head'))[0];
const breakIn = async (sql) => {
  // Someone with the database's superuser login, going around the audit log's always-on guard.
  await q('alter table app.audit_log disable trigger audit_log_no_change');
  try { await q(sql); } finally { await q('alter table app.audit_log enable always trigger audit_log_no_change'); }
};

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
  const sessionHash = c.sha256hex(token);
  const fp = c.sha256hex(crypto.randomUUID());
  const out = await asSignin(su)((t) => store.signIn(t, { provider: 'github', fingerprints: [fp], keyVersion: 1,
    level: 1, displayName: name, sessionHash, sessionDays: 30 }));
  await promote(su, out.memberId);
  if (admin) await asOwner(`update app.members set is_admin = true where id = '${out.memberId}'`);
  return { id: out.memberId, name, fp, sessionHash, ctx: { actor: admin ? 'admin' : 'member', memberId: out.memberId, session: sessionHash } };
}

test('AL12 (V-222507, AU-9(3)): every audit record is chained to the one before by SHA-256, and the chain checks out', async () => {
  const m = await member('Chain');
  await db.withRequest(REQ, () => db.tx(web, m.ctx, (t) => store.rename(t, 'Chain B')));
  await sealAll();
  const [{ unsealed }] = await q(`select count(*)::int as unsealed from app.audit_log a where not exists (select 1 from app.audit_chain c where c.audit_id = a.id)`);
  assert.strictEqual(unsealed, 0, 'every record is sealed');
  const links = await q(`select c.seq, c.prev_hash, c.hash, app.audit_row_text(a) as txt from app.audit_chain c join app.audit_log a on a.id = c.audit_id order by c.seq`);
  assert.ok(links.length > 3);
  // Recomputed outside the database: hash = SHA-256(prev | seq | SHA-256(record)), from zeros.
  let prev = '0'.repeat(64);
  for (const l of links) {
    assert.strictEqual(l.prev_hash, prev, 'link ' + l.seq + ' follows the one before');
    const want = crypto.createHash('sha256').update(prev + '|' + l.seq + '|' + crypto.createHash('sha256').update(l.txt).digest('hex')).digest('hex');
    assert.strictEqual(l.hash, want, 'link ' + l.seq + ' is the SHA-256 of its record and the link before');
    prev = l.hash;
  }
  const h = await head();
  assert.strictEqual(h.hash, prev, 'the head is the newest link');
  assert.strictEqual(h.halted_at, null);
  // The chain is append-only, for every role, the owner's and a superuser's included.
  await assert.rejects(q(`update app.audit_chain set hash = repeat('a', 64) where seq = 0`), /append-only/);
  await assert.rejects(q(`delete from app.audit_chain where seq = 0`), /append-only/);
  await assert.rejects(q(`truncate app.audit_chain`), /append-only/);
  await assert.rejects(db.tx(web, aaron.ctx, (t) => t`insert into app.audit_chain (seq, audit_id, prev_hash, hash) values (999999, gen_random_uuid(), repeat('0', 64), repeat('1', 64))`), /permission denied/);
});

test('AL12: once a day the chain\'s head goes into the public log as a signed, witnessed digest, with no record in it', async () => {
  await sealAll();
  const rows = await q(`select entry from app.log_entries where type = 'audit.digest'`);
  assert.strictEqual(rows.length, 1, 'one digest a day');
  const e = rows[0].entry;
  assert.strictEqual(e.actor, 'site:audit');
  assert.match(e.payload.head, /^[0-9a-f]{64}$/);
  assert.deepStrictEqual(Object.keys(e.payload).sort(), ['app', 'day', 'head', 'records']);
  await chainRun();
  assert.strictEqual((await q(`select count(*)::int as n from app.log_entries where type = 'audit.digest'`))[0].n, 1, 'not twice the same day');
});

test('AL12, AL11 (V-222486): a changed record breaks the chain, alerts at once and halts audited writes only; an administrator resumes them', async () => {
  const m = await member('Halt');
  await db.tx(web, m.ctx, (t) => store.rename(t, 'Halt B'));
  await sealAll();
  const [victim] = await q(`select a.id, c.seq from app.audit_log a join app.audit_chain c on c.audit_id = a.id where a.action = 'member.renamed' and a.subject_id = '${m.id}'`);
  await breakIn(`update app.audit_log set detail = '{"to":"forged"}' where id = '${victim.id}'`);
  // The re-check reaches it (from the start of the chain).
  await asOwner('update app.audit_chain_head set verify_seq = 0');
  await chainRun();
  const h = await head();
  assert.ok(h.halted_at, 'audited writes halt');
  const [b] = await q(`select * from app.audit_chain_breaks where seq = ${victim.seq}`);
  assert.strictEqual(b.problem, 'changed');
  const al = await alerts('audit:chain:%');
  assert.strictEqual(al.length, 1, 'Aaron is alerted at once');
  assert.match(al[0].title, /chain is broken/);
  assert.strictEqual((await q(`select count(*)::int as n from app.audit_log where action = 'audit.chain_broken' and outcome = 'failure'`))[0].n, 1, 'and it is on the chain');

  // AL11: an audited write does not happen; it is refused with AU001 and the refusal is reported from outside it.
  await assert.rejects(db.tx(web, m.ctx, (t) => store.rename(t, 'Halt C')), (e) => e.code === 'AU001');
  const [{ display_name: name }] = await q(`select display_name from app.members where id = '${m.id}'`);
  assert.strictEqual(name, 'Halt B', 'the change didn\'t happen without its record');
  const fail = await alerts('audit:fail:au001:%');
  assert.strictEqual(fail.length, 1, 'the halt is alerted, from a second transaction');
  await assert.rejects(db.tx(web, m.ctx, (t) => store.rename(t, 'Halt D')), (e) => e.code === 'AU001');
  assert.strictEqual((await alerts('audit:fail:au001:%')).length, 1, 'one alert an hour, the rest counted');
  assert.strictEqual((await q(`select n from app.audit_failures where code = 'AU001'`))[0].n, 2);

  // Never the whole site: reading, an administrator's reads, signing out and the session sweep go on.
  await db.tx(web, aaron.ctx, (t) => t`select app.audit_admin_read('work_queue')`);
  await db.tx(web, anon, (t) => t`select app.session_sweep()`);
  const again = await asSignin(su)((t) => store.signIn(t, { provider: 'github', fingerprints: [m.fp], keyVersion: 1, level: 1,
    displayName: 'Halt', sessionHash: c.sha256hex(c.token(32)), sessionDays: 30 }));
  assert.strictEqual(again.memberId, m.id, 'a member signs in again during the halt');
  // A new account is an audited write: it waits for the resume, like every other.
  await assert.rejects(member('New during the halt'), (e) => e.code === 'AU001');
  const st = await db.tx(web, aaron.ctx, (t) => t`select app.audit_status() as s`);
  assert.ok(st[0].s.chain.halted_at);

  // Only an administrator resumes, with a reason, on the chain.
  await assert.rejects(db.tx(web, m.ctx, (t) => work.auditResume(t, { reason: 'let me' })), /administrator/);
  await assert.rejects(db.tx(web, aaron.ctx, (t) => work.auditResume(t, { reason: 'x' })));
  const r = await db.tx(web, aaron.ctx, (t) => work.auditResume(t, { reason: 'Looked into it: test tamper' }));
  assert.deepStrictEqual(r, { result: 'resumed' });
  assert.strictEqual((await head()).halted_at, null);
  const [res] = await q(`select * from app.audit_log where action = 'audit.chain_resumed'`);
  assert.strictEqual(res.actor_id, aaron.id);
  assert.strictEqual(res.detail.reason, 'Looked into it: test tamper');
  await db.tx(web, m.ctx, (t) => store.rename(t, 'Halt E'));
  // The known break is remembered: the chain re-checks without halting again, and the break can't be undone.
  await asOwner('update app.audit_chain_head set verify_seq = 0');
  await sealAll();
  assert.strictEqual((await head()).halted_at, null);
  await assert.rejects(asOwner(`delete from app.audit_chain_breaks`), /recorded once/);
  // The site's roles can't write the chain's own records, in anyone's name.
  for (const a of ['audit.chain_resumed', 'audit.chain_broken']) {
    await assert.rejects(db.tx(web, aaron.ctx, (t) => t`insert into app.audit_log (action, detail) values (${a}, '{}'::jsonb)`), /row-level security/);
  }
  await assert.rejects(asOwner(`update app.audit_chain_breaks set reason = 'other'`), /recorded once/);
});

test('AL12: a deleted record and a broken link are found too', async () => {
  const m = await member('Gone');
  await db.tx(web, m.ctx, (t) => store.rename(t, 'Gone B'));
  await sealAll();
  const [victim] = await q(`select a.id, c.seq from app.audit_log a join app.audit_chain c on c.audit_id = a.id where a.action = 'member.renamed' and a.subject_id = '${m.id}'`);
  await q('alter table app.audit_log disable trigger audit_log_no_change');
  try { await q(`delete from app.audit_log where id = '${victim.id}'`); } finally { await q('alter table app.audit_log enable always trigger audit_log_no_change'); }
  await asOwner('update app.audit_chain_head set verify_seq = 0');
  await chainRun();
  const [b] = await q(`select problem from app.audit_chain_breaks where seq = ${victim.seq}`);
  assert.strictEqual(b.problem, 'missing');
  assert.ok((await head()).halted_at);
  await db.tx(web, aaron.ctx, (t) => work.auditResume(t, { reason: 'deleted in a test' }));
});

test('AL11: a write whose audit record fails is undone, and reported from outside it', async () => {
  const m = await member('Big');
  // A record too large for the audit log: the rename and its record fail together.
  await assert.rejects(db.tx(web, m.ctx, (t) => t`insert into app.audit_log (action, detail) values ('member.test', ${t.json({ x: 'y'.repeat(5000) })})`));
  assert.strictEqual(db.auditFailure({ code: '23514', table_name: 'audit_log' }), 'table.audit_log');
  assert.strictEqual(db.auditFailure({ code: 'AU001' }), 'audit_halt');
  assert.strictEqual(db.auditFailure({ code: 'P0001', where: 'PL/pgSQL function app.audit_add(text,text,uuid,jsonb,text) line 3 at SQL statement' }), 'fn.audit_add');
  assert.strictEqual(db.auditFailure({ code: 'P0001', where: 'PL/pgSQL function app.work_claim(uuid) line 9 at RAISE' }), null, 'a refusal elsewhere is not an audit failure');
  const al = await alerts('audit:fail:23514:%');
  assert.strictEqual(al.length, 1);
  assert.doesNotMatch(al[0].body, /yyyy/, 'nothing of the request goes in the alert');
  // The one place in the site that once let a decision stand without its record (db/review.js's fallback) no longer can.
  const src = fs.readFileSync(path.join(__dirname, '..', 'db', 'review.js'), 'utf8');
  assert.doesNotMatch(src, /insert into app\.audit_log[^\n]*\n[^\n]*\n[^\n]*\}\)\.catch\(\(\) => \{\}\)/);
  assert.match(src, /await t`insert into app\.audit_log \(action, subject_kind, subject_id, detail\) values \('review\.fallback'/);
});

test('AL13 (V-222481, V-222482, V-222506): the records go to a private Vercel Blob store, request details apart and deleted at a year', async () => {
  await sealAll();
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    if (/\/delete$/.test(url)) return { status: 200, json: async () => ({}) };
    const p = new URL(url).searchParams.get('pathname');
    return { status: 200, json: async () => ({ url: 'https://abc.private.blob.vercel-storage.com/' + p, pathname: p }) };
  };
  // No store connected: the copy fails and Aaron is told; the records wait.
  const none = await copy.run((ctx, fn) => db.tx(web, ctx, fn), { env: {}, fetchImpl });
  assert.strictEqual(none.state, 'not_configured');
  assert.strictEqual(calls.length, 0);
  let al = await alerts('audit:copy:%');
  assert.strictEqual(al.length, 1);
  assert.match(al[0].body, /a migration records its ID/);
  assert.strictEqual((await q('select copied_seq from app.audit_copy_state'))[0].copied_seq, '-1');

  // Connected (OIDC and the store's ID): two private files, the records' range in their names.
  const env = { BLOB_STORE_ID: 'store_AbC123' };
  const ok = await copy.run((ctx, fn) => db.tx(web, ctx, fn), { env, oidc: 'oidc-token-' + 'x'.repeat(30), fetchImpl });
  assert.strictEqual(ok.state, 'configured');
  assert.ok(ok.copied > 0);
  const puts = calls.filter((x) => x.init.method === 'PUT');
  assert.strictEqual(puts.length, 2);
  for (const p of puts) {
    assert.strictEqual(new URL(p.url).origin + new URL(p.url).pathname, 'https://vercel.com/api/blob/');
    assert.strictEqual(p.init.headers['x-vercel-blob-access'], 'private');
    assert.strictEqual(p.init.headers['x-vercel-blob-store-id'], 'AbC123');
    assert.strictEqual(p.init.headers['x-api-version'], '13');
    assert.match(p.init.headers.authorization, /^Bearer oidc-token-/);
  }
  const recs = puts.find((p) => /\/records\//.test(new URL(p.url).searchParams.get('pathname')));
  const lines = recs.init.body.trim().split('\n').map((l) => JSON.parse(l));
  assert.ok(lines.every((l) => l.app === 'dayonegreat' && /^[0-9a-f]{64}$/.test(l.hash)), 'each names the application and carries its link (V-222475)');
  assert.ok(lines.every((l) => !('ip' in l)), 'request details go in their own file');
  const reqs = puts.find((p) => /\/requests\//.test(new URL(p.url).searchParams.get('pathname')));
  assert.ok(reqs.init.body.includes('198.51.100.7'), 'the request details are copied too');
  const s = (await q('select * from app.audit_copy_state'))[0];
  assert.strictEqual(Number(s.copied_seq), ok.copied - 1);
  assert.ok(s.last_ok_at);
  assert.strictEqual(s.last_error, null);
  // Not due again for a day once caught up.
  calls.length = 0;
  const idle = await copy.run((ctx, fn) => db.tx(web, ctx, fn), { env, oidc: 'oidc-token-' + 'x'.repeat(30), fetchImpl });
  assert.strictEqual(idle.state, 'idle');
  assert.strictEqual(calls.length, 0);

  // A failed copy: an alert (once a day), and the records wait.
  await asOwner(`update app.audit_copy_state set last_ok_at = now() - interval '2 days'`);
  await db.tx(web, aaron.ctx, (t) => t`select app.audit_admin_read('work_queue')`);
  await sealAll();
  const before = Number((await q('select copied_seq from app.audit_copy_state'))[0].copied_seq);
  const bad = await copy.run((ctx, fn) => db.tx(web, ctx, fn), { env, oidc: 'oidc-token-' + 'x'.repeat(30), fetchImpl: async () => ({ status: 503, json: async () => ({}) }) });
  assert.strictEqual(bad.why, 'HTTP 503');
  assert.strictEqual(Number((await q('select copied_seq from app.audit_copy_state'))[0].copied_seq), before);
  al = await alerts('audit:copy:%');
  assert.strictEqual(al.length, 1, 'one alert a day');
  // The next try goes through.
  // The store's ID as the database records it (set by migration once a store is connected) wins over the site's.
  await asOwner(`update app.audit_copy_state set store_id = 'Store9'`);
  const seen = [];
  const again = await copy.run((ctx, fn) => db.tx(web, ctx, fn), { env: {}, oidc: 'oidc-token-' + 'y'.repeat(30), fetchImpl: async (u, i) => { seen.push(i.headers['x-vercel-blob-store-id']); return fetchImpl(u, i); } });
  assert.ok(seen.length && seen.every((x) => x === 'Store9'));
  assert.ok(again.copied > 0);

  // A request file a year old is deleted from the store and marked so; the records' files never are.
  await asOwner(`update app.audit_copies set newest_at = now() - interval '400 days'`);
  calls.length = 0;
  const del = await copy.run((ctx, fn) => db.tx(web, ctx, fn), { env: {}, oidc: 'oidc-token-' + 'y'.repeat(30), fetchImpl });
  assert.ok(del.deleted >= 1);
  const d = calls.find((x) => /\/delete$/.test(x.url));
  assert.ok(JSON.parse(d.init.body).urls.every((u) => /\/requests\//.test(u)));
  const kinds = await q(`select kind, count(*) filter (where deleted_at is not null)::int as gone from app.audit_copies group by kind order by kind`);
  assert.deepStrictEqual(kinds.map((k) => [k.kind, k.gone > 0]), [['records', false], ['requests', true]]);
  assert.strictEqual(copy.auth({ BLOB_READ_WRITE_TOKEN: 'vercel_blob_rw_Store9_secretpart' }, null), null, 'no long-lived token is used, only the identity token');
  assert.strictEqual(copy.auth({}, 'oidc-token-' + 'y'.repeat(30), 'bad id!'), null);
});

test('Review of 4dd89d7, S1: the copied position moves only when both files come back with a real URL', async () => {
  await db.tx(web, aaron.ctx, (t) => t`select app.audit_admin_read('work_queue')`);
  await sealAll();
  await asOwner(`update app.audit_copy_state set last_ok_at = now() - interval '2 days', lease_until = null, store_id = 'Store9'`);
  const pos = async () => Number((await q('select copied_seq from app.audit_copy_state'))[0].copied_seq);
  const before = await pos();
  const res = (files) => db.tx(web, anon, (t) => t`select app.audit_copy_result(${before + 1}, ${before + 1}, true, null, ${t.json(files)}, '{}'::uuid[])`);
  await res([]);
  assert.strictEqual(await pos(), before, 'an ok with no files moves nothing');
  assert.strictEqual((await q('select last_error from app.audit_copy_state'))[0].last_error, 'incomplete');
  await res([{ kind: 'records', pathname: 'a', url: 'https://x.example/a', newest: new Date().toISOString() }]);
  assert.strictEqual(await pos(), before, 'one file is not enough');
  await res([{ kind: 'records', pathname: 'a', url: 'https://x.example/a' }, { kind: 'requests', pathname: 'b', url: 'not a url' }]);
  assert.strictEqual(await pos(), before, 'a file without a real URL is not a copy');
  // The copy's own code reports a store answer without a URL as incomplete, not as a copy.
  const noUrl = await copy.run((ctx, fn) => db.tx(web, ctx, fn), { env: {}, oidc: 'oidc-token-' + 'z'.repeat(30), fetchImpl: async () => ({ status: 200, json: async () => ({}) }) });
  assert.strictEqual(noUrl.why, 'incomplete');
  assert.strictEqual(await pos(), before);
});

test('Review of 4dd89d7, S2: an audit failure note names only a fixed place, so made-up places raise no alert', async () => {
  const n = async () => Number((await q('select count(*) from app.audit_failures'))[0].count);
  const n0 = await n();
  for (const place of ['made.up', 'fn.audit_nonexistent_thing', 'x'.repeat(40), 'table.users']) {
    await db.tx(web, anon, (t) => t`select app.audit_failure_note('XX000', ${place})`);
  }
  assert.strictEqual(await n(), n0, 'none of them is recorded or alerted');
  await db.tx(web, anon, (t) => t`select app.audit_failure_note('XX000', 'fn.audit_chain_run')`);
  await db.tx(web, anon, (t) => t`select app.audit_failure_note('XX000', 'insert.audit')`);
  assert.strictEqual(await n(), n0 + 2, 'the fixed places still are');
});

test('AL14 (V-222487 to V-222496): an administrator searches and exports the records as they are, in order, and each search is recorded', async () => {
  const m = await member('Search');
  await db.withRequest(REQ, () => db.tx(web, m.ctx, (t) => store.rename(t, 'Search B')));
  await sealAll();
  const run = (f) => db.tx(web, aaron.ctx, (t) => work.auditSearch(t, f));
  const byAction = await run({ action: 'member.renamed', actor: m.id });
  assert.strictEqual(byAction.rows.length, 1);
  assert.strictEqual(byAction.rows[0].ip, '198.51.100.7');
  assert.match(byAction.rows[0].hash, /^[0-9a-f]{64}$/);
  assert.ok(byAction.status && byAction.status.chain, 'with the chain state');
  assert.strictEqual((await run({ ip: '198.51.100.0/24', action: 'member.renamed' })).rows.length >= 1, true);
  assert.strictEqual((await run({ ip: '192.0.2.0/24', action: 'member.renamed' })).rows.length, 0);
  assert.strictEqual((await run({ ip: '198.51.100.99/24', action: 'member.renamed', actor: m.id })).rows.length, 1, 'a range written with host bits');
  // An odd value stored as an address never breaks a search.
  await q(`insert into app.audit_net (audit_id, ip) values (gen_random_uuid(), '999.1.1.1')`);
  assert.strictEqual((await run({ ip: '198.51.100.0/24', action: 'member.renamed', actor: m.id })).rows.length, 1);
  assert.ok((await run({ outcome: 'failure' })).rows.every((r) => r.outcome === 'failure'));
  assert.strictEqual((await run({ from: '2099-01-01' })).rows.length, 0);
  // In order of time and ID; pages follow on.
  const p1 = await db.tx(web, aaron.ctx, (t) => t`select app.audit_search('{}'::jsonb, null, 3, false) as d`);
  const p2 = await db.tx(web, aaron.ctx, (t) => t`select app.audit_search('{}'::jsonb, ${p1[0].d.next}, 3, false) as d`);
  const all = [...p1[0].d.rows, ...p2[0].d.rows];
  for (let i = 1; i < all.length; i++) assert.ok(all[i - 1].at < all[i].at || (all[i - 1].at === all[i].at && all[i - 1].id < all[i].id));
  // Each search recorded, with its filters.
  const [rec] = await q(`select detail from app.audit_log where action = 'admin.read' and detail ->> 'area' = 'audit_log' and detail -> 'filters' ->> 'ip' = '192.0.2.0/24'`);
  assert.ok(rec);
  // Nothing changed: the chain still checks out.
  await asOwner('update app.audit_chain_head set verify_seq = 0');
  await sealAll();
  assert.strictEqual((await head()).halted_at, null);
  // Only an administrator; a bad filter is refused.
  await assert.rejects(db.tx(web, m.ctx, (t) => t`select app.audit_search('{}'::jsonb, null, 10, false)`), /administrator/);
  await assert.rejects(db.tx(web, aaron.ctx, (t) => t`select app.audit_search('{"evil":1}'::jsonb, null, 10, false)`), /unknown filter/);
  await assert.rejects(run({ ip: '1.2.3.4; drop' }));
  // The export: CSV, a formula never runs in a spreadsheet.
  const exp = await run({ action: 'member.renamed', format: 'csv' });
  const csv = work.auditCsv(exp.rows);
  assert.match(csv.split('\r\n')[0], /^seq,at,action/);
  assert.strictEqual(work.csvCell('=HYPERLINK("x")'), '"\'=HYPERLINK(""x"")"');
  assert.strictEqual(work.csvCell('-1'), '"\'-1"');
});

test('AL15 (V-222622, V-222484): a weekly review summary, once a week, and immediate alerts on settings changes', async () => {
  const [{ s }] = await db.tx(web, anon, (t) => t`select app.audit_weekly_run() as s`);
  assert.ok(s && typeof s.total === 'number' || typeof s.total === 'string');
  for (const k of ['failures', 'signin_failed', 'locks', 'privileged', 'by_admins', 'by_component', 'chain', 'copy']) assert.ok(k in s, k);
  const [{ s: again }] = await db.tx(web, anon, (t) => t`select app.audit_weekly_run() as s`);
  assert.strictEqual(again, null, 'once a week');
  const w = await alerts('audit:weekly:%');
  assert.strictEqual(w.length, 1);
  assert.match(w[0].body, /failed sign-ins/);
  await q('update app.work_settings set check_daily = check_daily + 1');
  const st = (await alerts('audit:setting:%')).filter((a) => /work settings/.test(a.body));
  assert.strictEqual(st.length, 1, 'a settings change alerts at once');
  assert.match(st[0].body, /work settings changed \(check_daily\)/);
});

test('RK178: once its own function answers with main\'s digest, only the copy\'s role can claim the records or mark them copied; the site\'s login is refused', async () => {
  const expected = require('../db/component-digests.json').audit_copy;
  assert.match(expected, /^[0-9a-f]{64}$/, 'the function\'s digest is pinned');
  // Before: the site still copies (nothing waits on a deploy).
  await asOwner(`update app.audit_copy_state set lease_until = null, last_ok_at = null`);
  await db.tx(web, anon, (t) => t`select app.audit_copy_claim(1)`);
  await asOwner(`update app.audit_copy_state set lease_until = null`);
  // A wrong digest isolates nothing; the pinned one does, once.
  await assert.rejects(db.tx(web, anon, (t) => t`select app.route_fn_isolate('audit_copy', ${'0'.repeat(64)})`), /not the digest/);
  const [{ r }] = await db.tx(web, anon, (t) => t`select app.route_fn_isolate('audit_copy', ${expected}) as r`);
  assert.strictEqual(r, true);
  assert.strictEqual((await alerts('route-fn-isolated:audit_copy')).length, 1);
  // The site's login, whoever it acts as, can no longer read the records or mark a range copied.
  for (const ctx of [anon, aaron.ctx]) {
    await assert.rejects(db.tx(web, ctx, (t) => t`select app.audit_copy_claim(5000)`), /permission denied/);
    await assert.rejects(db.tx(web, ctx, (t) => t`select app.audit_copy_result(0, 0, true, null, '[]'::jsonb, '{}'::uuid[])`), /permission denied/);
  }
  const viaSite = await copy.run((ctx, fn) => db.tx(web, ctx, fn), { env: {}, oidc: 'oidc-token-' + 'z'.repeat(30), fetchImpl: async () => assert.fail('no upload') });
  assert.strictEqual(viaSite.state, 'error', 'the site\'s step now gets nothing');
  // The copy's own role (what dog-rt-audit-copy acts as) still copies.
  await db.tx(web, aaron.ctx, (t) => t`select app.audit_admin_read('work_queue')`);
  await sealAll();
  await asOwner(`update app.audit_copy_state set last_ok_at = now() - interval '2 days', lease_until = null`);
  const asRole = (_o, fn) => su.begin(async (t) => { await t`select set_config('role', 'dog_rt_audit_copy', true)`; return fn(t); });
  const puts = [];
  const out = await copy.run(asRole, { env: {}, oidc: 'oidc-token-' + 'z'.repeat(30), fetchImpl: async (u, i) => {
    puts.push(i.headers['x-vercel-blob-access']);
    return { status: 200, json: async () => ({ url: 'https://abc.private.blob.vercel-storage.com/x' }) };
  } });
  assert.ok(out.copied > 0, JSON.stringify(out));
  assert.ok(puts.length === 2 && puts.every((x) => x === 'private'));
  // The role can't do anything else with the audit log.
  await assert.rejects(asRole(null, (t) => t`select count(*) from app.audit_log`), /permission denied/);
  await assert.rejects(asRole(null, (t) => t`select app.audit_status()`), /permission denied/);
  // The database's own list of who may call them.
  const [{ callers }] = await q(`select array_agg(distinct r.rolname order by r.rolname) as callers from pg_proc p
    cross join lateral aclexplode(p.proacl) a join pg_roles r on r.oid = a.grantee
    where p.proname in ('audit_copy_claim', 'audit_copy_result') and a.privilege_type = 'EXECUTE' and r.rolname <> 'dog_owner'`);
  assert.deepStrictEqual(callers, ['dog_rt_audit_copy']);
});
