// 104, Earned Reach (Aaron, Nov 28: every feature on at the merge; checks alert, never lock out; never block a real
// member by default): reach tiers, the newcomer pool, the seed trust graph, Sybil defenses, the slow oracle, the
// self-attack engine and SIEM export, against a database built from the migrations.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const postgres = require('postgres');
const db = require('../db');
const c = require('../signin/crypto');
const store = require('../db/signin');
const posts = require('../db/posts');
const siem = require('../oversight/siem');
const { asSignin, promote, shadowMode } = require('./helpers');

const SERVER = process.env.TEST_DATABASE_URL;
if (!SERVER) {
  if (process.env.CI) test('the Earned Reach tests need TEST_DATABASE_URL in CI', () => assert.fail('TEST_DATABASE_URL is not set'));
  else test('the Earned Reach tests against a database', { skip: 'set TEST_DATABASE_URL to a Postgres server to run them' }, () => {});
  return;
}

const { migrate } = require('../scripts/migrate');
const NAME = 'dog_reach_' + crypto.randomBytes(4).toString('hex');
const WEB = NAME + '_web';
const PW = crypto.randomBytes(18).toString('base64url');
const at = (d, user, password) => { const u = new URL(SERVER); u.pathname = '/' + d; if (user) { u.username = user; u.password = password; } return u.toString(); };
let web, server, su, admin, room, project;
const q = (s) => su.unsafe(s);
const asOwner = (sql) => su.begin(async (x) => { await x.unsafe('set local role dog_owner'); return x.unsafe(sql); });
const timer = (fn) => db.tx(web, { actor: 'anon' }, fn);
const asAdmin = (fn) => db.tx(web, admin.ctx, fn);

let n = 0;
async function member(name, level = 1) {
  const token = c.token(32);
  const out = await asSignin(su)((t) => store.signIn(t, { provider: 'github', fingerprints: [c.sha256hex('gh:' + name + (n++))], keyVersion: 1,
    level: 1, displayName: name, sessionHash: c.sha256hex(token), sessionDays: 30 }));
  if (level >= 2) await promote(su, out.memberId);
  return { id: out.memberId, session: c.sha256hex(token) };
}
const asMember = (m, fn) => db.tx(web, { actor: 'member', memberId: m.id, session: m.session }, fn);
// An audited collaboration: the poster's task, done by the worker, passed, its points final.
async function vouch(poster, worker) {
  const [t] = await q(`insert into app.work_tasks (project_id, room_id, title, class, size, source, poster_member, status)
    values ('${project}', '${room}', 'Work', 'either', 1, 'member', '${poster.id}', 'open') returning id`);
  const [cl] = await q(`insert into app.work_claims (task_id, member_id, code_hash, expires_at, status) values ('${t.id}', '${worker.id}', '${crypto.randomBytes(32).toString('hex')}', now() - interval '1 minute', 'expired') returning id`);
  const [s] = await q(`insert into app.work_submissions (task_id, claim_id, worker_kind, worker_member, artifact_kind, artifact_url, seal_key, seal, status, decided_by, decided_at, final_size)
    values ('${t.id}', '${cl.id}', 'member', '${worker.id}', 'link', 'https://example.org/w', decode(repeat('ab', 32), 'hex'), '${crypto.randomBytes(32).toString('hex')}', 'passed', 'poster', now(), 1) returning id`);
  await q(`insert into app.work_points (submission_id, task_id, room_id, citizen_kind, citizen_member, size, confidence, independence, points, status, final_at)
    values ('${s.id}', '${t.id}', '${room}', 'member', '${worker.id}', 1, 100, 100, 10, 'final', now())`);
}
const tick = () => timer((t) => t`select app.reach_tick() as r`).then((r) => r[0].r);
// The next day: the oracle and the self-attack are due again.
const nextDay = () => asOwner(`alter table app.reach_settings disable row level security;
  update app.reach_settings set last_run_at = now() - interval '25 hours', last_attack_at = now() - interval '25 hours';
  alter table app.reach_settings enable row level security`);
const tierOf = async (m) => (await q(`select published_tier from app.reach_scores where member_id = '${m.id}'`))[0]?.published_tier;

test.before(async () => {
  server = postgres(SERVER, { max: 1, ssl: false, onnotice: () => {} });
  await server.unsafe('create database ' + NAME);
  su = postgres(at(NAME), { max: 3, ssl: false, onnotice: () => {} });
  await migrate(su);
  await shadowMode(su);
  await su.unsafe(`create role ${WEB} login noinherit password '${PW}'; grant dog_app to ${WEB}`);
  web = db.connect(at(NAME, WEB, PW), { ssl: false, max: 3 });
  admin = await member('Admin', 2);
  await asOwner(`update app.members set is_admin = false where is_admin; update app.members set is_admin = true where id = '${admin.id}'`);
  admin.ctx = { actor: 'admin', memberId: admin.id, session: admin.session, fresh: true };
  [{ id: room }] = await q(`select id from app.work_rooms where code = '15-0000'`);
  [{ id: project }] = await q(`insert into app.work_projects (title, room_id, source, poster_member) values ('Reach', '${room}', 'member', '${admin.id}') returning id`);
});
test.after(async () => {
  await web.end(); await su.end();
  await server.unsafe('drop database ' + NAME + ' with (force)'); await server.unsafe('drop role ' + WEB); await server.end();
});

test('ER1: on at the merge: the settings exist with the spec\'s numbers (decay 0.5, 3 hops) and the first tick runs', async () => {
  const [s] = await q('select decay, max_hops, max_out_edges, oracle_hours from app.reach_settings');
  assert.deepStrictEqual({ ...s }, { decay: 0.5, max_hops: 3, max_out_edges: 50, oracle_hours: 24 });
  const r = await tick();
  assert.strictEqual(r.ran, true);
  assert.ok(r.attack && r.attack.failed === 0, 'the self-attack ran on the first tick and every check passed: ' + JSON.stringify(r.attack));
  assert.strictEqual((await tick()).ran, false, 'and the oracle is slow: not again the same day');
});

test('ER2: the self-attack engine passes all 11 checks and leaves no made-up data behind', async () => {
  const r = (await timer((t) => t`select app.reach_self_attack() as r`))[0].r;
  assert.strictEqual(r.failed, 0, JSON.stringify(r.results));
  assert.deepStrictEqual(r.results.map((x) => x.scenario).sort(), ['detector_sees_ring', 'detector_spares_honest', 'edge_spam_capped', 'honest_still_earn',
    'lone_seed_one_hire', 'real_graph_ring', 'ring_no_edge_in', 'ring_one_edge_in', 'seed_hire_with_dust_partner', 'seed_hire_with_sybil_partner', 'two_sources_amplify']);
  for (const t of ['reach_nodes', 'reach_edges', 'reach_mass', 'reach_out']) assert.strictEqual((await q(`select count(*)::int n from app.${t}`))[0].n, 0, t + ' is emptied');
  const members = (await q('select count(*)::int n from app.members'))[0].n;
  const scored = (await q('select count(*)::int n from app.reach_scores'))[0].n;
  assert.ok(scored <= members, 'no made-up account reaches the real scores');
  await assert.rejects(asMember(admin, (t) => t`select app.reach_self_attack()`), /only the site's timer/);
});

test('ER3: a failed self-attack check alerts the administrators and goes to the SIEM; nothing is blocked', async () => {
  // Make the defenses weak on purpose (cap of 1000 edges, decay 0.95): the edge spam and ring checks should now fail.
  await asOwner(`alter table app.reach_settings disable row level security; update app.reach_settings set max_out_edges = 1000, decay = 0.95;
    alter table app.reach_settings enable row level security`);
  const r = (await timer((t) => t`select app.reach_self_attack() as r`))[0].r;
  await asOwner(`alter table app.reach_settings disable row level security; update app.reach_settings set max_out_edges = 50, decay = 0.5;
    alter table app.reach_settings enable row level security`);
  assert.ok(r.failed > 0, 'weakened defenses are caught');
  const [a] = await q(`select count(*)::int n from app.notices where kind = 'alert' and member_id is null and title like 'Earned Reach self-attack:%'`);
  assert.strictEqual(a.n, 1);
  const [e] = await q(`select count(*)::int n from app.siem_events where kind = 'reach.self_attack' and severity = 4`);
  assert.ok(e.n >= 1);
});

test('ER4: seed trust graph: trust flows from the administrator along audited work, halving each hop; level 2 is at least member', async () => {
  const a = await member('A'); const b = await member('B'); const cc = await member('C'); const d = await member('D'); const lone = await member('Lone', 2);
  const newbie = await member('Newbie');
  await vouch(admin, a); await vouch(a, b); await vouch(b, cc); await vouch(cc, d);
  const run = crypto.randomUUID();
  await q(`select app.reach_build('${run}'); select app.reach_propagate('${run}')`);
  const score = async (m) => (await q(`select score from app.reach_out where run_id = '${run}' and node = '${m.id}'`))[0].score;
  assert.strictEqual(await score(admin), 1);
  assert.strictEqual(await score(a), 0.5);
  assert.strictEqual(await score(b), 0.25);
  assert.strictEqual(await score(cc), 0.125);
  assert.strictEqual(await score(d), 0, 'at most 3 hops after the seed');
  await q(`select app.reach_clear('${run}')`);
  await nextDay(); await tick();
  assert.strictEqual(await tierOf(a), 1, 'one step a day: a starts at 0 and moves to 1 though it computes 3');
  assert.strictEqual(await tierOf(lone), 1, 'a level-2 member with no work is a member');
  assert.strictEqual(await tierOf(newbie), 0, 'a level-1 member with no work is a newcomer');
  await nextDay(); await tick(); await nextDay(); await tick();
  assert.strictEqual(await tierOf(a), 2, 'one hire by the lone seed computes amplified, but the damp holds it at trusted');
  assert.strictEqual(await tierOf(cc), 2, 'three hops: trusted (0.125)');
});

test('ER5: the slow oracle: one step a day toward the median of the last 3 days, so one bad day moves nothing', async () => {
  const x = await member('X'); const seed = await member('Seed of X');
  await asAdmin((t) => t`select app.reach_seed_set(${seed.id}::uuid, true, 'For the oracle test')`);
  await vouch(seed, x); await vouch(admin, x); // two different seeds: amplified is reachable (the damp needs 2 sources)
  for (const want of [1, 2, 3]) { await nextDay(); await tick(); assert.strictEqual(await tierOf(x), want, 'one step a day'); }
  // The collaboration's points are removed (a dispute upheld): one day's reading of 0 doesn't move the tier.
  await q(`update app.work_points set status = 'removed' where citizen_member = '${x.id}'`);
  await nextDay(); await tick();
  assert.strictEqual(await tierOf(x), 3, 'history [3, 3, 0]: median 3');
  await nextDay(); await tick();
  assert.strictEqual(await tierOf(x), 2, 'history [3, 0, 0]: median 0, one step down');
  const pub = await db.tx(web, { actor: 'anon' }, (t) => t`select app.reach_tier_of(${x.id}::uuid) as t`);
  assert.strictEqual(pub[0].t, 2, 'the public sees the published tier only');
});

test('ER6: Sybils: 12 real accounts that vouch only for each other get no trust and no tier; the detector flags them; alerts only', async () => {
  const ring = [];
  for (let i = 0; i < 12; i++) ring.push(await member('Sybil ' + i));
  for (let i = 0; i < 12; i++) for (const j of [1, 2, 3]) await vouch(ring[i], ring[(i + j) % 12]);
  // An agent's work counts as its owner's: two accounts of one owner never vouch for each other (owner cluster).
  await nextDay(); const r = await tick();
  assert.ok(r.flagged >= 12, 'every ring account flagged: ' + JSON.stringify(r));
  for (const m of ring) assert.strictEqual(await tierOf(m), 0);
  const [s] = await q(`select max(score) m from app.reach_scores where member_id = any (array[${ring.map((m) => `'${m.id}'::uuid`).join(',')}])`);
  assert.strictEqual(s.m, 0);
  const [al] = await q(`select count(*)::int n from app.notices where kind = 'alert' and title like 'Earned Reach:%Sybil%'`);
  assert.strictEqual(al.n, 1, 'one alert a day');
  // Alerts only: each can still post, and the post is live in the ordinary feed.
  await promote(su, ring[0].id);
  const p = await asMember(ring[0], (t) => posts.create(t, { body: 'A post from a flagged account' }));
  assert.strictEqual((await q(`select status from app.posts where id = '${p.id}'`))[0].status, 'live');
  const feed = await timer((t) => posts.feed(t, { lane: 'people', limit: 50 }));
  assert.ok(feed.some((x) => x.id === p.id), 'still in the chronological feed');
});

test('ER7: the newcomer pool and the ranked view: newcomers are shown, never hidden; the ranked view keeps a newcomer slot', async () => {
  const nb = await member('Newcomer poster', 2);
  await asOwner(`update app.reach_scores set published_tier = 0 where member_id = '${nb.id}'`);
  const p = await asMember(nb, (t) => posts.create(t, { body: 'Hello, I am new here' }));
  assert.strictEqual((await q(`select status from app.posts where id = '${p.id}'`))[0].status, 'live');
  const pool = await timer((t) => posts.reachView(t, { view: 'newcomers', lane: 'people', limit: 50 }));
  assert.ok(pool.some((x) => x.id === p.id && x.slot === 'newcomer' && x.reachTier === 0));
  for (let i = 0; i < 6; i++) await asMember(admin, (t) => posts.create(t, { body: 'Admin post ' + i }));
  const ranked = await timer((t) => posts.reachView(t, { view: 'reach', lane: 'people', limit: 8 }));
  assert.ok(ranked.some((x) => x.slot === 'newcomer'), 'a newcomer slot in the ranked view');
  assert.strictEqual(new Set(ranked.map((x) => x.id)).size, ranked.length, 'no post twice');
  assert.ok(ranked.find((x) => x.author.id === admin.id).reachTier >= 1);
});

test('ER8: seeds: only an administrator names one, recorded in the audit log and the SIEM; a seed earns its own trust', async () => {
  const s = await member('Seed');
  await assert.rejects(asMember(s, (t) => t`select app.reach_seed_set(${s.id}::uuid, true, 'me')`), /only an administrator/);
  const [r] = await asAdmin((t) => t`select app.reach_seed_set(${s.id}::uuid, true, 'Known contributor') as c`);
  assert.strictEqual(r.c, true);
  assert.strictEqual((await q(`select count(*)::int n from app.audit_log where action = 'reach.seed_add' and subject_id = '${s.id}'`))[0].n, 1);
  assert.strictEqual((await q(`select count(*)::int n from app.siem_events where kind = 'reach.seed_add' and subject_id = '${s.id}'`))[0].n, 1);
  const view = (await asAdmin((t) => t`select app.reach_admin() as r`))[0].r;
  assert.ok(view.seeds.some((x) => x.member === s.id));
  await assert.rejects(asMember(s, (t) => t`select app.reach_admin()`), /only an administrator/);
});

test('ER9: SIEM: every administrators\' alert becomes an event; OCSF shape; no body text; admin-only read; push marks or retries', async () => {
  await q(`select app.notify(null, 'alert', 'Test alert for the SIEM', 'Body with a private name Alice', '/admin', null, null, 'siem-test-1')`);
  const [e] = await q(`select * from app.siem_events where title = 'Test alert for the SIEM'`);
  assert.ok(e, 'mirrored');
  assert.doesNotMatch(JSON.stringify(e), /Alice/, 'the alert\'s body is not exported');
  const o = siem.toOcsf(e);
  assert.strictEqual(o.class_uid, 2004); assert.strictEqual(o.type_uid, 200401); assert.strictEqual(o.severity_id, 3); assert.strictEqual(o.metadata.version, '1.3.0');
  const rows = await asAdmin((t) => t`select * from app.siem_read(null, 500)`);
  assert.ok(rows.some((x) => x.id === e.id));
  const someone = await member('Someone');
  await assert.rejects(asMember(someone, (t) => t`select * from app.siem_read(null, 10)`), /only an administrator/);

  assert.strictEqual(siem.state({}), 'not_configured');
  assert.strictEqual(siem.state({ SIEM_URL: 'http://10.0.0.1/x', SIEM_TOKEN: 'x'.repeat(20) }), 'invalid');
  const env = { SIEM_URL: 'https://siem.example.com/ingest', SIEM_TOKEN: 't'.repeat(24) };
  assert.strictEqual(siem.state(env), 'configured');
  let sent = null;
  const down = await siem.push((ctx, fn) => db.tx(web, ctx, fn), { env, fetchImpl: async () => ({ status: 503 }) });
  assert.strictEqual(down.pushed, 0);
  assert.strictEqual((await q(`select count(*)::int n from app.notices where title = 'The SIEM push is failing'`))[0].n, 1);
  const up = await siem.push((ctx, fn) => db.tx(web, ctx, fn), { env, fetchImpl: async (url, init) => { sent = { url, init }; return { status: 202 }; } });
  assert.ok(up.pushed >= 1);
  assert.strictEqual(sent.init.redirect, 'error');
  assert.strictEqual(sent.init.headers.authorization, 'Bearer ' + env.SIEM_TOKEN);
  assert.ok(JSON.parse(sent.init.body).every((x) => x.class_uid === 2004));
  assert.strictEqual((await q(`select count(*)::int n from app.siem_events where id = '${e.id}' and pushed_at is not null`))[0].n, 1);
});

test('ER10: the API: the reach views are public and answer; reach=1 and siem=1 are refused to the public', async () => {
  const feed = require('../api/feed');
  const run = (ctx, fn) => db.tx(web, ctx, fn);
  const call = async (url) => {
    const res = { statusCode: 0, headers: {}, setHeader(k, v) { this.headers[k] = v; }, end(b) { this.body = b; } };
    await feed.handle({ method: 'GET', url, headers: { host: 'dayonegreat.com' }, query: Object.fromEntries(new URL('https://x' + url).searchParams) }, res, run, {});
    return { code: res.statusCode, body: JSON.parse(res.body) };
  };
  const r = await call('/api/feed?view=reach&lane=people&limit=10');
  assert.strictEqual(r.code, 200);
  assert.ok(r.body.posts.length > 0 && r.body.posts.every((p) => p.reach && typeof p.reach.tier === 'number'));
  assert.strictEqual((await call('/api/feed?view=newcomers')).code, 200);
  assert.strictEqual((await call('/api/feed?view=other')).code, 400);
  assert.notStrictEqual((await call('/api/feed?reach=1')).code, 200);
  assert.notStrictEqual((await call('/api/feed?siem=1')).code, 200);
});

test('ER11: a lone seed\'s one hire can\'t reach amplified in one step: the damp holds it at trusted, and the self-attack alerts if the damp is off', async () => {
  // The reviewer's case on made-up data: one hire by a lone seed computes amplified raw (0.5), and is held at trusted.
  const sa = (await timer((t) => t`select app.reach_self_attack() as r`))[0].r;
  const [lone] = await q(`select passed, detail from app.reach_attack_runs where batch = '${sa.batch}' and scenario = 'lone_seed_one_hire'`);
  assert.strictEqual(lone.passed, true);
  assert.deepStrictEqual({ raw: lone.detail.raw_tier, tier: lone.detail.tier, sources: lone.detail.sources, score: lone.detail.score }, { raw: 3, tier: 2, sources: 1, score: 0.5 });
  // On the real graph: a member hired once by a seed has one source, so it can't publish amplified.
  const y = await member('Hired once');
  const seed = await member('Lone hirer');
  await asAdmin((t) => t`select app.reach_seed_set(${seed.id}::uuid, true, 'Hires one member once')`);
  await vouch(seed, y);
  const run = crypto.randomUUID();
  await q(`select app.reach_build('${run}'); select app.reach_propagate('${run}')`);
  const [raw] = await q(`select app.reach_damp('${run}', node, app.reach_tier(score, 0::smallint)) d, app.reach_sources('${run}', node) n
    from app.reach_out where run_id = '${run}' and node = '${y.id}'`);
  await q(`select app.reach_clear('${run}')`);
  assert.strictEqual(raw.n, 1, 'one source');
  assert.ok(raw.d <= 2, 'never amplified from one source');
  for (let i = 0; i < 4; i++) { await nextDay(); await tick(); }
  assert.strictEqual(await tierOf(y), 2, 'published: trusted, never amplified, still above the plain feed');
  assert.ok((await q(`select count(*)::int n from app.siem_events where kind = 'reach.amplify_damped'`))[0].n >= 1, 'the damp is recorded in the SIEM');
  assert.strictEqual((await asAdmin((t) => t`select app.reach_admin() as r`))[0].r.settings.amp_min_sources, 2);
  // The damp switched off: the daily self-attack fails the reviewer's scenario and alerts the administrators.
  await asOwner(`alter table app.reach_settings disable row level security; update app.reach_settings set amp_min_sources = 1;
    alter table app.reach_settings enable row level security`);
  const r = (await timer((t) => t`select app.reach_self_attack() as r`))[0].r;
  await asOwner(`alter table app.reach_settings disable row level security; update app.reach_settings set amp_min_sources = 2;
    alter table app.reach_settings enable row level security`);
  assert.deepStrictEqual(r.results.filter((x) => !x.passed).map((x) => x.scenario).sort(), ['lone_seed_one_hire', 'seed_hire_with_dust_partner', 'seed_hire_with_sybil_partner']);
  assert.ok((await q(`select count(*)::int n from app.notices where kind = 'alert' and member_id is null and title like 'Earned Reach self-attack:%'`))[0].n >= 1);
  // Alerts only: the hired member still posts live into the ordinary feed.
  await promote(su, y.id);
  const p = await asMember(y, (t) => posts.create(t, { body: 'Still posting' }));
  assert.strictEqual((await q(`select status from app.posts where id = '${p.id}'`))[0].status, 'live');
});

test('ER12: a source counts only if it passed trust: a dead end at the hop limit is not the second source', async () => {
  // Made-up nodes in their own run: seed S hires T and A; A, B and C chain on to C, which received trust only at the last
  // hop and passes nothing, and C also vouches for T. T has one real source (S), not two.
  const run = crypto.randomUUID();
  const [S, T, A, B, C] = [0, 1, 2, 3, 4].map(() => crypto.randomUUID());
  await q(`insert into app.reach_nodes (run_id, node, joined_at, is_seed, synthetic) values
    ('${run}', '${S}', now() - interval '400 days', true, true), ('${run}', '${T}', now(), false, true), ('${run}', '${A}', now(), false, true),
    ('${run}', '${B}', now(), false, true), ('${run}', '${C}', now(), false, true)`);
  await q(`insert into app.reach_edges (run_id, src, dst, w, last_at) values ('${run}', '${S}', '${T}', 1, now()), ('${run}', '${S}', '${A}', 1, now() - interval '1 hour'),
    ('${run}', '${A}', '${B}', 1, now()), ('${run}', '${B}', '${C}', 1, now()), ('${run}', '${C}', '${T}', 1, now())`);
  await q(`select app.reach_propagate('${run}')`);
  const [r] = await q(`select (select score from app.reach_out where run_id = '${run}' and node = '${C}') > 0 as c_scored, app.reach_sources('${run}', '${T}') as n`);
  await q(`select app.reach_clear('${run}')`);
  assert.deepStrictEqual({ ...r }, { c_scored: true, n: 1 }, 'C has trust but passed none to T');
});

test('ER13 (Dec 18 review, finding 2): a seed\'s one hire plus a Sybil partner can\'t reach amplified: trust that came back through the member is not a second source', async () => {
  const sa = (await timer((t) => t`select app.reach_self_attack() as r`))[0].r;
  const [x] = await q(`select passed, detail from app.reach_attack_runs where batch = '${sa.batch}' and scenario = 'seed_hire_with_sybil_partner'`);
  assert.strictEqual(x.passed, true, JSON.stringify(x.detail));
  assert.deepStrictEqual([x.detail.raw_tier, x.detail.tier, x.detail.sources], [3, 2, 1], 'raw amplified, one real source, held at trusted');
  // The same on the real graph: seed S hires A; A and a new member B vouch for each other.
  const seed = await member('Sybil test seed');
  const a = await member('Hired by the seed');
  const b = await member('A\'s partner');
  await asAdmin((t) => t`select app.reach_seed_set(${seed.id}::uuid, true, 'The review case')`);
  await vouch(seed, a);
  await vouch(a, b);
  await vouch(b, a);
  const run = crypto.randomUUID();
  await q(`select app.reach_build('${run}'); select app.reach_propagate('${run}')`);
  const [r] = await q(`select app.reach_sources('${run}', '${a.id}') n, app.reach_damp('${run}', '${a.id}', 3::smallint) d`);
  await q(`select app.reach_clear('${run}')`);
  assert.strictEqual(r.n, 1, 'B came only through A, so A has one source');
  assert.strictEqual(r.d, 2, 'held at trusted');
});

test('ER14 (Dec 18 review, minor b): the output filter runs before the SIEM copy in replica mode too, so a key in an alert title never reaches the SIEM', async () => {
  const trig = await q(`select tgname, tgenabled from pg_trigger where tgrelid = 'app.notices'::regclass and tgname in ('notices_egress_filter', 'siem_from_notice') order by tgname`);
  assert.deepStrictEqual(trig.map((r) => [r.tgname, r.tgenabled]), [['notices_egress_filter', 'A'], ['siem_from_notice', 'A']], 'both ALWAYS');
  const key = 'ghp_' + 'Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zAb7c';
  const dedupe = 'er14-' + crypto.randomUUID();
  await su.begin(async (x) => {
    await x.unsafe('set local session_replication_role = replica');
    await x.unsafe(`insert into app.notices (member_id, kind, title, body, dedupe_key) values (null, 'alert', 'Leaked ${key}', 'b', '${dedupe}')`);
  });
  const [e] = await q(`select title from app.siem_events where detail->>'dedupe' = '${dedupe}'`);
  assert.ok(e, 'the alert reached the SIEM');
  assert.ok(!e.title.includes(key), 'with the key hidden: ' + e.title);
});

test('ER15 (Dec 18 confirming review, S1): dust is not a second source: a partner far under the member threshold doesn\'t make a seed\'s hire amplified; the threshold is a setting', async () => {
  const sa = (await timer((t) => t`select app.reach_self_attack() as r`))[0].r;
  const [x] = await q(`select passed, detail from app.reach_attack_runs where batch = '${sa.batch}' and scenario = 'seed_hire_with_dust_partner'`);
  assert.strictEqual(x.passed, true, JSON.stringify(x.detail));
  assert.deepStrictEqual([x.detail.raw_tier, x.detail.tier, x.detail.sources], [3, 2, 1]);
  assert.ok(x.detail.partner_score > 0 && x.detail.partner_score < 0.02, 'the partner holds dust: ' + x.detail.partner_score);
  // At 0 the setting counts any member with trust of its own (the earlier rule), and the dust partner counts again.
  const set = (n) => asOwner(`alter table app.reach_settings disable row level security; update app.reach_settings set amp_source_min_tier = ${n};
    alter table app.reach_settings enable row level security`);
  await set(0);
  try {
    const r = (await timer((t) => t`select app.reach_self_attack() as r`))[0].r;
    assert.ok(r.results.some((y) => y.scenario === 'seed_hire_with_dust_partner' && !y.passed), 'the self-attack alerts when the threshold is off');
  } finally { await set(1); }
  assert.strictEqual((await asAdmin((t) => t`select app.reach_admin() as r`))[0].r.settings.amp_source_min_tier, 1);
});

test('ER16 (Dec 18 third review, fix 2): a run past its time limit is undone, marked as run with one alert, and doesn\'t repeat every minute; /api/cron gives it 45 seconds', async () => {
  const src = require('fs').readFileSync(require.resolve('../api/cron.js'), 'utf8');
  assert.match(src, /set local statement_timeout = '45s'`; await t`select app\.reach_tick\(\)`/);
  // A made-up slow graph: the work takes 2 seconds against a 300 ms limit (a throwaway test database; restored after).
  const [{ def }] = await q(`select pg_get_functiondef('app.reach_tick_run()'::regprocedure) as def`);
  await asOwner(`alter table app.reach_settings disable row level security; update app.reach_settings set last_run_at = null, last_attack_at = null;
    alter table app.reach_settings enable row level security`);
  await q(`create or replace function app.reach_tick_run() returns jsonb language plpgsql security definer set search_path = pg_catalog as $f$
    begin perform pg_sleep(2); update app.reach_settings set last_run_at = now(); return '{"ran": true}'::jsonb; end $f$`);
  try {
    const slow = () => timer(async (t) => { await t`set local statement_timeout = '300ms'`; return (await t`select app.reach_tick() as r`)[0].r; });
    const t0 = Date.now();
    assert.deepStrictEqual(await slow(), { ran: false, why: 'overran' });
    assert.ok(Date.now() - t0 < 1500, 'cut off at the limit');
    const [st] = await q(`select last_run_at, last_attack_at from app.reach_settings`);
    assert.ok(st.last_run_at && st.last_attack_at, 'marked as run');
    assert.ok((await q(`select count(*)::int n from app.notices where dedupe_key like 'reach-overran:%'`))[0].n === 1, 'one alert');
    // The next minute's call, with the real work back, is not due (and the self-attack was marked too), so the overrun
    // doesn't repeat.
    await q(def);
    const next = await slow();
    assert.deepStrictEqual([next.ran, next.why, next.attack], [false, 'not_due', null]);
  } finally {
    await q(def);
  }
});
