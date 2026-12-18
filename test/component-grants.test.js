// The grant test across 101 to 105 (Dec 18). 105 (H0b) runs each layer-pass component that calls a model in its own
// Edge Function, as its own database role, and takes its functions from the site's login (dog_app) one component at a
// time, when that component's function first answers with main's digest. This file checks the rights themselves, in
// each state: before any isolation, after one, and after all eight; that H1's extra readings (101: canaries, second
// readings, bench items) and the shared notes (099's retry, 100's failover, 101's served model) follow the same staged
// treatment; that no function 101 to 105 created is callable by every role; and that the coverage check (db/checks.js,
// S1) still passes once everything is isolated. H2's agents (102) call no model, so app.sec_run stays the site's.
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
const checks = require('../db/checks');
const { asSignin } = require('./helpers');

const SERVER = process.env.TEST_DATABASE_URL;
if (!SERVER) {
  if (process.env.CI) test('the grant tests need TEST_DATABASE_URL in CI', () => assert.fail('TEST_DATABASE_URL is not set'));
  else test('the grant tests against a database', { skip: 'set TEST_DATABASE_URL to a Postgres server to run them' }, () => {});
  return;
}

const { migrate } = require('../scripts/migrate');
const NAME = 'dog_gr_' + crypto.randomBytes(4).toString('hex');
const WEB = NAME + '_web';
const PW = crypto.randomBytes(18).toString('base64url');
const at = (d, user, password) => { const u = new URL(SERVER); u.pathname = '/' + d; if (user) { u.username = user; u.password = password; } return u.toString(); };
let web, server, su, admin, worker, room, project;
const q = (s) => su.unsafe(s);
const timer = (fn) => db.tx(web, { actor: 'anon' }, fn);
const as = (role, fn) => su.begin(async (t) => { await t.unsafe('set local role ' + role); return fn(t); });
// The digests the migrations pin (105 and 107) (Dec 18 review, finding 5): main's, from db/component-digests.json.
const PINNED = require('../db/component-digests.json');

const REVIEWERS = ['exploit_researcher', 'penetration_tester', 'quality_assurance', 'solution_architect'];
const TRUST = [...REVIEWERS, 'classifier'];
const COMPONENTS = [...TRUST, 'second_look', 'third_look', 'cso'];
const ROLE = { exploit_researcher: 'dog_rt_reviewer_exploit_researcher', penetration_tester: 'dog_rt_reviewer_penetration_tester',
  quality_assurance: 'dog_rt_reviewer_quality_assurance', solution_architect: 'dog_rt_reviewer_solution_architect',
  classifier: 'dog_rt_reviewer_classifier', second_look: 'dog_rt_second_look', third_look: 'dog_rt_third_look', cso: 'dog_rt_cso' };

// Each component's own claim, read and record functions, which dog_app loses when it is isolated.
const OWN = {
  classifier: ['app.oversight_classify_claim(integer)', 'app.oversight_classify_record(uuid, text, text, text)'],
  cso: ['app.cso_claim(integer)', 'app.cso_record(uuid, text, text, text)'],
  second_look: ['app.sl_item_claim(integer)', 'app.sl_item_decide(uuid, text, text, text)', 'app.sl_claim(integer)',
    'app.sl_decide(uuid, text, text, text, jsonb, integer, text, boolean, text, integer)'],
  third_look: ['app.tl_claim(integer)', 'app.tl_read(uuid, text, text)', 'app.tl_release(uuid, text)',
    'app.tl_decide(uuid, text, text, text, jsonb, text, boolean, boolean, integer)']
};
// 077's functions, shared by the four reviewers: dog_app loses them with the fourth.
const REVIEWER_SHARED = ['app.oversight_claim(text, integer)', 'app.oversight_item(text, uuid)', 'app.oversight_record(text, uuid, text, text, text)'];
// 101's extra readings and the shared notes with a role argument: dog_app loses them at the first isolation.
const UNSCOPED = ['app.reviewer_second_claim(integer)', 'app.reviewer_second_record(uuid, text, text, text, text)', 'app.reviewer_canary_claim(text)',
  'app.reviewer_bench_claim(integer)', 'app.reviewer_canary_record(uuid, text, text, text, text)', 'app.oversight_note_retry(text)',
  'app.model_failover_note(text, uuid, text, jsonb)', 'app.reviewer_served_note(text, text, uuid, text)'];
// The site's own, which refuse an isolated component: dog_app keeps them.
const SITE = ['app.reviewer_canary_claim_site(text)', 'app.reviewer_second_claim_site(text, integer)', 'app.reviewer_bench_claim_site(text, integer)',
  'app.reviewer_second_record_site(uuid, text, text, text, text)', 'app.reviewer_canary_record_site(uuid, text, text, text, text)',
  'app.oversight_note_retry_site(text)', 'app.model_failover_note_site(text, uuid, text, jsonb)', 'app.reviewer_served_note_site(text, text, uuid, text)',
  'app.oversight_claim_site(text, integer)', 'app.oversight_item_site(text, uuid)', 'app.oversight_record_site(text, uuid, text, text, text)'];
// Each reviewer's and the classifier's own H1 entry points; and the notes for every component that calls a model.
const TRUST_OWN = ['app.rt_canary_claim()', 'app.rt_second_claim(integer)', 'app.rt_bench_claim(integer)', 'app.rt_second_record(uuid, text, text, text, text)',
  'app.rt_canary_record(uuid, text, text, text, text)', 'app.rt_served_note(text, uuid, text)'];
const NOTES_OWN = ['app.rt_note_retry()', 'app.rt_failover_note(uuid, text, jsonb)'];
const RV_OWN = ['app.rv_claim(integer)', 'app.rv_item(uuid)', 'app.rv_record(uuid, text, text, text)'];

const can = async (role, fn) => (await q(`select has_function_privilege('${role}', '${fn}', 'execute') as ok`))[0].ok;
async function rights(role, fns) { const out = {}; for (const f of fns) out[f] = await can(role, f); return out; }
const all = (fns, v) => Object.fromEntries(fns.map((f) => [f, v]));

let n = 0;
async function member(name) {
  const token = c.token(32);
  const out = await asSignin(su)((t) => store.signIn(t, { provider: 'github', fingerprints: [c.sha256hex('gh:gr' + name + (n++))], keyVersion: 1,
    level: 1, displayName: name, sessionHash: c.sha256hex(token), sessionDays: 30 }));
  return { id: out.memberId, session: c.sha256hex(token) };
}
async function submission() {
  const [tk] = await q(`insert into app.work_tasks (project_id, room_id, title, description, class, size, source, poster_member) values ('${project}', '${room}', 'Write docs', 'Write the docs', 'either', 1, 'member', '${admin.id}') returning id`);
  const [cl] = await q(`insert into app.work_claims (task_id, member_id, code_hash, expires_at, status) values ('${tk.id}', '${worker.id}', '${crypto.randomBytes(32).toString('hex')}', now() - interval '1 minute', 'expired') returning id`);
  const [sb] = await q(`insert into app.work_submissions (task_id, claim_id, worker_kind, worker_member, artifact_kind, artifact_url, note, seal_key, seal, status)
    values ('${tk.id}', '${cl.id}', 'member', '${worker.id}', 'link', 'https://example.com/work', 'The docs', decode(repeat('ab', 32), 'hex'), '${crypto.randomBytes(32).toString('hex')}', 'waiting') returning id`);
  return sb.id;
}
// A second reading waiting for the given role (an audit, so no hold), on a real submission.
async function second(role) {
  const sub = await submission();
  const [r] = await q(`insert into app.reviewer_second (purpose, role, kind, ref, first_model, first_verdict) values ('audit', '${role}', 'submission', '${sub}', 'mistral/ministral-14b', 'ok') returning id`);
  return r.id;
}
async function reviewersOn() {
  await q(`alter table app.oversight_roles disable row level security; alter table app.oversight_settings disable row level security;
    update app.oversight_settings set monthly_cap_cents = null; update app.oversight_roles set mode = 'on', daily_call_cap = 500;
    alter table app.oversight_roles enable row level security; alter table app.oversight_settings enable row level security`);
}
const isolate = async (comp) => (await timer((t) => t`select app.route_fn_isolate(${comp}, ${PINNED[comp]}) as r`))[0].r;

test.before(async () => {
  server = postgres(SERVER, { max: 1, ssl: false, onnotice: () => {} });
  await server.unsafe('create database ' + NAME);
  su = postgres(at(NAME), { max: 3, ssl: false, onnotice: () => {} });
  await migrate(su);
  await su.unsafe(`create role ${WEB} login noinherit password '${PW}'; grant dog_app to ${WEB}`);
  web = db.connect(at(NAME, WEB, PW), { ssl: false, max: 3 });
  admin = await member('Admin');
  await su.begin(async (t) => { await t.unsafe('set local role dog_owner'); await t.unsafe(`update app.members set is_admin = true where id = '${admin.id}'`); });
  worker = await member('Worker');
  [{ id: room }] = await q(`select id from app.work_rooms where code = '15-0000'`);
  [{ id: project }] = await q(`insert into app.work_projects (title, room_id, source, poster_member) values ('P', '${room}', 'member', '${admin.id}') returning id`);
  await reviewersOn();
});
test.after(async () => {
  for (const x of [web, su]) if (x) await x.end({ timeout: 5 });
  if (server) {
    await server.unsafe(`drop database if exists ${NAME} with (force)`);
    await server.unsafe(`drop role if exists ${WEB}`);
    await server.end({ timeout: 5 });
  }
});

test('GR1: every function 101 to 105 create is in the reviewed list, none is callable by every role, and the visitor role holds none', async () => {
  const names = new Set();
  const dropped = [];
  for (const f of fs.readdirSync(path.join(__dirname, '..', 'db', 'migrations')).filter((x) => /^10[1-5]_/.test(x))) {
    const src = fs.readFileSync(path.join(__dirname, '..', 'db', 'migrations', f), 'utf8');
    for (const m of src.matchAll(/create (?:or replace )?function app\.([a-z0-9_]+)\(/g)) names.add(m[1]);
    dropped.push(...[...src.matchAll(/drop function app\.([a-z0-9_]+)\(/g)].map((m) => m[1]));
  }
  for (const d of dropped) names.delete(d); // made and dropped inside 101 to 105 (103's seed helper)
  assert.ok(names.size > 100, 'read the migrations: ' + names.size);
  const rows = await q(`select p.proname as name, p.prosecdef as definer,
      coalesce((select array_agg(case when a.grantee = 0 then 'PUBLIC' else pg_get_userbyid(a.grantee) end) from aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
                 where a.privilege_type = 'EXECUTE' and a.grantee <> p.proowner), '{}') as callers
    from pg_proc p join pg_namespace s on s.oid = p.pronamespace where s.nspname = 'app' and p.proname = any (array[${[...names].map((x) => `'${x}'`).join(',')}])`);
  assert.strictEqual(new Set(rows.map((r) => r.name)).size, names.size, 'each exists');
  for (const r of rows) {
    assert.ok(!r.callers.includes('PUBLIC'), r.name + ' is callable by every role');
  }
  // dog_public reads only the public views (104's reach views are owned by it; it calls none of 101 to 105's).
  for (const r of rows.filter((x) => x.callers.includes('dog_public'))) assert.fail(r.name + ' is granted to the visitor role');
});

test('GR2: before any isolation: the site keeps every component\'s step (staged); each component holds only its own entry points', async () => {
  const ownAll = [...Object.values(OWN).flat(), ...REVIEWER_SHARED, ...UNSCOPED, ...SITE];
  assert.deepStrictEqual(await rights('dog_app', ownAll), all(ownAll, true), 'the site keeps everything until a function answers with main\'s digest');
  const compOwn = [...TRUST_OWN, ...NOTES_OWN, ...RV_OWN];
  assert.deepStrictEqual(await rights('dog_app', compOwn), all(compOwn, false), 'the site can never act as a component');
  for (const comp of COMPONENTS) {
    const r = ROLE[comp];
    const want = {};
    for (const f of TRUST_OWN) want[f] = TRUST.includes(comp);
    for (const f of NOTES_OWN) want[f] = comp !== 'second_look' && comp !== 'third_look';
    for (const f of RV_OWN) want[f] = REVIEWERS.includes(comp);
    for (const f of [...UNSCOPED, ...SITE, ...REVIEWER_SHARED]) want[f] = false;
    for (const [k, fns] of Object.entries(OWN)) for (const f of fns) want[f] = k === comp;
    assert.deepStrictEqual(await rights(r, Object.keys(want)), want, comp);
  }
  // Nobody but dog_owner can SET ROLE to a component: not the site's login, not another component.
  for (const comp of COMPONENTS) {
    for (const who of ['dog_app', 'dog_work', 'dog_public', ...Object.values(ROLE).filter((x) => x !== ROLE[comp])]) {
      assert.strictEqual((await q(`select pg_has_role('${who}', '${ROLE[comp]}', 'member') as m`))[0].m, false, who + ' can act as ' + comp);
    }
  }
  // H2's agents call no model: the timer's own, and no component's.
  assert.strictEqual(await can('dog_app', 'app.sec_run()'), true);
  for (const comp of COMPONENTS) assert.strictEqual(await can(ROLE[comp], 'app.sec_run()'), false);
});

test('GR3: each component reads and answers only its own extra readings and writes only its own notes', async () => {
  const mine = await second('exploit_researcher');
  const theirs = await second('penetration_tester');
  const got = await as(ROLE.exploit_researcher, (t) => t`select * from app.rt_second_claim(5)`);
  assert.deepStrictEqual(got.map((x) => x.role), ['exploit_researcher'], 'only its own role\'s second reading');
  assert.strictEqual(got[0].id, mine);
  await assert.rejects(as(ROLE.exploit_researcher, (t) => t`select app.rt_second_record(${theirs}::uuid, 'ok', 'x', null, null)`), /not this component's reading/);
  const [{ r }] = await as(ROLE.exploit_researcher, (t) => t`select app.rt_second_record(${mine}::uuid, 'ok', 'Fine', null, 'ministral-14b') as r`);
  assert.ok(['agreed', 'disagreed'].includes(r), r);
  // Second and Third Look and the CSO hold no reviewer's extra readings.
  for (const comp of ['second_look', 'third_look', 'cso']) await assert.rejects(as(ROLE[comp], (t) => t`select * from app.rt_canary_claim()`), /permission denied/);
  // A retry is counted against the caller's own role only.
  const before = await q(`select role, count(*)::int n from app.oversight_calls group by role`);
  await as(ROLE.cso, (t) => t`select app.rt_note_retry()`);
  const after = await q(`select role, count(*)::int n from app.oversight_calls group by role`);
  const delta = Object.fromEntries(after.map((x) => [x.role, x.n - ((before.find((b) => b.role === x.role) || {}).n || 0)]).filter(([, d]) => d));
  assert.deepStrictEqual(delta, { cso: 1 });
  // The entry points take the role from the role in force: from any other role in force they refuse.
  await assert.rejects(as('dog_work', (t) => t`select app.rt_trust_me()`), /only a model reviewer's or the classifier's own function|only a component's own function/);
});

test('GR6: after the migration and before the site redeploys, the old site code\'s calls (main\'s oversight/roles.js, b32668a) still work as the site\'s login', async () => {
  // Every call shape main's oversight/roles.js makes, as dog_app, against 105 before any isolation: none is refused,
  // so nothing pauses between the migration and the deploy of the same merge.
  const sub = await submission();
  const calls = [
    (t) => t`select app.oversight_run()`, (t) => t`select app.reviewer_trust_tick()`, (t) => t`select app.work_reviewers_settle()`,
    (t) => t`select * from app.oversight_claim('exploit_researcher', 3)`, (t) => t`select app.oversight_item('exploit_researcher', ${sub}::uuid) as d`,
    (t) => t`select app.oversight_record('exploit_researcher', ${sub}::uuid, null, null, 'test')`,
    (t) => t`select * from app.oversight_classify_claim(5)`, (t) => t`select * from app.cso_claim(3)`,
    (t) => t`select app.oversight_models('exploit_researcher') as m`, (t) => t`select app.oversight_note_retry('exploit_researcher')`,
    (t) => t`select app.model_failover_note('exploit_researcher', null, null, '[]'::jsonb)`,
    (t) => t`select app.reviewer_served_note('exploit_researcher', 'submission', ${sub}::uuid, 'ministral-14b')`,
    (t) => t`select * from app.oversight_report_claim()`, (t) => t`select * from app.oversight_crosscheck_claim()`, (t) => t`select app.gateway_check_claim() as m`,
    (t) => t`select * from app.reviewer_bench_claim(3)`
  ];
  for (const [i, call] of calls.entries()) await timer(call).catch((e) => assert.fail('old call ' + i + ' refused: ' + e.message));
  // The old H1 cycle end to end: a canary claimed and recorded, a second reading claimed and recorded, all roles at once.
  const canaries = await timer((t) => t`select * from app.reviewer_canary_claim('quality_assurance')`);
  assert.strictEqual(canaries.length, 1, 'a canary was due and claimed');
  const [{ r: cr }] = await timer((t) => t`select app.reviewer_canary_record(${canaries[0].id}::uuid, 'ok', 'Fine', null, null) as r`);
  assert.ok(['hit', 'miss'].includes(cr), cr);
  const waiting = await second('solution_architect');
  const seconds = await timer((t) => t`select * from app.reviewer_second_claim(3)`);
  assert.ok(seconds.some((x) => x.id === waiting), 'the unscoped claim still serves every role');
  const [{ r: sr }] = await timer((t) => t`select app.reviewer_second_record(${waiting}::uuid, 'ok', 'Fine', null, null) as r`);
  assert.ok(['agreed', 'disagreed'].includes(sr), sr);
});

test('GR4: staged: one component isolated takes the unscoped originals from the site; the site\'s own refuse that component and still serve the others', async () => {
  assert.strictEqual(await isolate('exploit_researcher'), true);
  assert.deepStrictEqual(await rights('dog_app', UNSCOPED), all(UNSCOPED, false), 'the originals that take any role leave the site at the first isolation');
  // Dec 18 review, finding 3: 077's claim, read and record took any reviewer, so they leave the site now too, not with the
  // fourth reviewer; the site's own wrappers refuse the isolated reviewer and still serve the others.
  assert.deepStrictEqual(await rights('dog_app', REVIEWER_SHARED), all(REVIEWER_SHARED, false), '077\'s leave at the first isolation');
  const u = crypto.randomUUID();
  await assert.rejects(timer((t) => t`select * from app.oversight_claim('exploit_researcher', 3)`), /permission denied/);
  await assert.rejects(timer((t) => t`select * from app.oversight_claim_site('exploit_researcher', 3)`), /runs only in its own function/);
  await assert.rejects(timer((t) => t`select app.oversight_item_site('exploit_researcher', ${u}::uuid)`), /runs only in its own function/);
  await assert.rejects(timer((t) => t`select app.oversight_record_site('exploit_researcher', ${u}::uuid, 'ok', 'x', null)`), /runs only in its own function/);
  await timer((t) => t`select * from app.oversight_claim_site('quality_assurance', 3)`);
  await second('exploit_researcher');
  const other = await second('quality_assurance');
  await assert.rejects(timer((t) => t`select * from app.reviewer_second_claim_site('exploit_researcher', 3)`), /runs only in its own function/);
  await assert.rejects(timer((t) => t`select * from app.reviewer_canary_claim_site('exploit_researcher')`), /runs only in its own function/);
  await assert.rejects(timer((t) => t`select app.oversight_note_retry_site('exploit_researcher')`), /runs only in its own function/);
  await assert.rejects(timer((t) => t`select app.model_failover_note_site('exploit_researcher', null, null, '[]'::jsonb)`), /runs only in its own function/);
  const ok = await timer((t) => t`select * from app.reviewer_second_claim_site('quality_assurance', 3)`);
  assert.deepStrictEqual(ok.map((x) => x.id), [other], 'a reviewer not isolated still runs on the site');
  // The site's own roles (the daily report) keep their notes.
  assert.strictEqual((await timer((t) => t`select app.oversight_note_retry_site('fable_report') as r`))[0].r !== undefined, true);
  // The isolated reviewer's function still does its own.
  const mine = await as(ROLE.exploit_researcher, (t) => t`select * from app.rt_second_claim(3)`);
  assert.ok(mine.length >= 1 && mine.every((x) => x.role === 'exploit_researcher'));
});

test('GR5: all eight isolated: the site holds no component\'s claim, read, record or note; each component keeps its own; the coverage check passes', async () => {
  for (const comp of COMPONENTS) await isolate(comp);
  const gone = [...Object.values(OWN).flat(), ...REVIEWER_SHARED, ...UNSCOPED];
  assert.deepStrictEqual(await rights('dog_app', gone), all(gone, false));
  for (const comp of TRUST) {
    await assert.rejects(timer((t) => t`select * from app.reviewer_canary_claim_site(${comp})`), /runs only in its own function/);
    assert.deepStrictEqual(await rights(ROLE[comp], TRUST_OWN), all(TRUST_OWN, true), comp);
  }
  for (const [comp, fns] of Object.entries(OWN)) assert.deepStrictEqual(await rights(ROLE[comp], fns), all(fns, true), comp);
  // The site's timer steps that call no model stay the site's.
  for (const f of ['app.reviewer_trust_tick()', 'app.sec_run()', 'app.route_fn_note(text, text, integer, integer)', 'app.reach_tick()']) assert.strictEqual(await can('dog_app', f), true, f);
  const found = (await checks.problems(su)).filter((p) => /\(S1\)/.test(p));
  assert.deepStrictEqual(found, [], 'the coverage check accepts the isolated state');
});

test('GR7 (Dec 18 review, finding 5): a component is isolated only by the digest the migrations pinned (107); the pins are main\'s, and only the owner writes them', async () => {
  await assert.rejects(timer((t) => t`select app.route_fn_isolate('cso', ${'ab'.repeat(32)})`), /not the digest this migration pinned/);
  const rows = await q(`select component, digest from app.route_fn_expected order by component`);
  assert.deepStrictEqual(Object.fromEntries(rows.map((r) => [r.component, r.digest])), PINNED, 'the database pins what db/component-digests.json says');
  for (const role of ['dog_app', 'dog_work', 'dog_public', ...Object.values(ROLE)]) {
    const [{ w }] = await q(`select has_table_privilege('${role}', 'app.route_fn_expected', 'insert') or has_table_privilege('${role}', 'app.route_fn_expected', 'update')
      or has_table_privilege('${role}', 'app.route_fn_expected', 'delete') as w`);
    assert.strictEqual(w, false, role + ' can\'t write the pins');
  }
});

test('GR8 (Dec 18 confirming review, minor a): two overlapping timer runs isolating at once both finish cleanly, one after the other', async () => {
  await q(`delete from app.route_fn_isolated`);
  await q(`set role dog_work; grant execute on function app.oversight_claim(text, integer), app.oversight_item(text, uuid), app.oversight_record(text, uuid, text, text, text),
    app.reviewer_second_claim(integer), app.reviewer_second_record(uuid, text, text, text, text), app.reviewer_canary_claim(text), app.reviewer_bench_claim(integer),
    app.reviewer_canary_record(uuid, text, text, text, text), app.oversight_note_retry(text), app.model_failover_note(text, uuid, text, jsonb),
    app.reviewer_served_note(text, text, uuid, text), app.oversight_classify_claim(integer), app.oversight_classify_record(uuid, text, text, text),
    app.cso_claim(integer), app.cso_record(uuid, text, text, text) to dog_app; reset role`);
  const outs = await Promise.allSettled([isolate('classifier'), isolate('cso'), isolate('classifier')]);
  assert.deepStrictEqual(outs.map((o) => o.status), ['fulfilled', 'fulfilled', 'fulfilled'], JSON.stringify(outs.map((o) => o.reason && o.reason.message)));
  assert.deepStrictEqual(outs.map((o) => o.value).sort(), [false, true, true], 'each isolated once; the repeat finds it done');
});
