// 105 H0b: each layer-pass component that calls a model runs as its own Edge Function, as its own database role
// (design/h0-layer-passes.md, "Limits"). These tests run the functions' own code (supabase/functions/_shared/
// rt-component.mjs and the generated modules it imports) against a real database, and check that the site's login can
// no longer claim, read or answer for any of these components.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const postgres = require('postgres');
const db = require('../db');
const c = require('../signin/crypto');
const store = require('../db/signin');
const { asSignin } = require('./helpers');

const ROOT = path.join(__dirname, '..');
const FN = path.join(ROOT, 'supabase', 'functions');
const COMPONENTS = ['exploit_researcher', 'penetration_tester', 'quality_assurance', 'solution_architect', 'classifier', 'second_look', 'third_look', 'cso'];
// 108 (RK178): the audit log's private copy runs the same way, as a ninth function (not a layer-pass component).
const ALL = COMPONENTS.concat(['audit_copy']);

test('CF1: the generated site modules and every function digest are current; each dog-rt-* function fixes its own component and checks its caller itself', () => {
  execFileSync(process.execPath, [path.join(ROOT, 'scripts', 'function-shared.js'), '--check'], { stdio: 'pipe' });
  execFileSync(process.execPath, [path.join(ROOT, 'scripts', 'function-digests.js'), '--check'], { stdio: 'pipe' });
  const toml = fs.readFileSync(path.join(ROOT, 'supabase', 'config.toml'), 'utf8');
  const dirs = fs.readdirSync(FN).filter((d) => d.startsWith('dog-rt-')).sort();
  assert.deepStrictEqual(dirs, ALL.map((x) => 'dog-rt-' + x.replace(/_/g, '-')).sort());
  for (const comp of ALL) {
    const name = 'dog-rt-' + comp.replace(/_/g, '-');
    const src = fs.readFileSync(path.join(FN, name, 'index.ts'), 'utf8');
    assert.ok(src.includes('const COMPONENT = "' + comp + '";'), name + ' fixes its component');
    assert.ok(src.includes('from "../_shared/vercel-oidc.mjs"') && src.includes('checks.verify'), name + ' checks Vercel\'s identity token');
    assert.ok(new RegExp('\\[functions\\.' + name + '\\]\\nverify_jwt = false').test(toml), name + ' in config.toml with its own check');
  }
  // The site's timer no longer runs any component's step in its own process.
  const cron = fs.readFileSync(path.join(ROOT, 'api', 'cron.js'), 'utf8');
  assert.ok(!/db\/secondlook'\)\.run|db\/thirdlook'\)\.run/.test(cron) && cron.includes("require('../db/components').run"));
});

test('CF2: the request handler: POST only; a refused token opens no database; a good one runs that component\'s step as its own role', async () => {
  const rt = await import('../supabase/functions/_shared/rt-component.mjs');
  const { Refused } = await import('../supabase/functions/_shared/vercel-oidc.mjs');
  let opened = 0;
  const never = () => { opened++; throw new Error('opened'); };
  assert.strictEqual((await rt.handle('cso', { method: 'GET', token: '' }, { verify: async () => {}, Refused, db: never })).status, 405);
  const r = await rt.handle('cso', { method: 'POST', token: 'x' }, { verify: async () => { throw new Refused('wrong audience'); }, Refused, db: never });
  assert.deepStrictEqual(r, { status: 401, body: { ok: false, error: 'refused: wrong audience' } });
  assert.strictEqual(opened, 0);
  assert.strictEqual((await rt.handle('nobody', { method: 'POST', token: 'x' }, { verify: async () => {}, Refused, db: never })).status, 500);
  // Each component's role is its own.
  for (const comp of COMPONENTS) assert.match(rt.COMPONENTS[comp].role, /^dog_rt_/);
  assert.throws(() => rt.runAs({}, 'dog_app'), /bad component role/);
});

const SERVER = process.env.TEST_DATABASE_URL;
if (!SERVER) {
  if (process.env.CI) test('the component-function tests need TEST_DATABASE_URL in CI', () => assert.fail('TEST_DATABASE_URL is not set'));
  else test('the component-function tests against a database', { skip: 'set TEST_DATABASE_URL to a Postgres server to run them' }, () => {});
  return;
}

const { migrate } = require('../scripts/migrate');
const NAME = 'dog_cf_' + crypto.randomBytes(4).toString('hex');
const WEB = NAME + '_web';
const PW = crypto.randomBytes(18).toString('base64url');
const at = (d, user, password) => { const u = new URL(SERVER); u.pathname = '/' + d; if (user) { u.username = user; u.password = password; } return u.toString(); };
let web, server, su, admin, worker, room, project;
const q = (s) => su.unsafe(s);
const timer = (fn) => db.tx(web, { actor: 'anon' }, fn);
const as = (role, fn) => su.begin(async (t) => { await t.unsafe('set local role ' + role); return fn(t); });

let n = 0;
async function member(name) {
  const token = c.token(32);
  const out = await asSignin(su)((t) => store.signIn(t, { provider: 'github', fingerprints: [c.sha256hex('gh:cf' + name + (n++))], keyVersion: 1,
    level: 1, displayName: name, sessionHash: c.sha256hex(token), sessionDays: 30 }));
  return { id: out.memberId, session: c.sha256hex(token) };
}
async function submission(note) {
  const [tk] = await q(`insert into app.work_tasks (project_id, room_id, title, description, class, size, source, poster_member) values ('${project}', '${room}', 'Write docs', 'Write the docs', 'either', 1, 'member', '${admin.id}') returning id`);
  const [cl] = await q(`insert into app.work_claims (task_id, member_id, code_hash, expires_at, status) values ('${tk.id}', '${worker.id}', '${crypto.randomBytes(32).toString('hex')}', now() - interval '1 minute', 'expired') returning id`);
  const [sb] = await q(`insert into app.work_submissions (task_id, claim_id, worker_kind, worker_member, artifact_kind, artifact_url, note, seal_key, seal, status)
    values ('${tk.id}', '${cl.id}', 'member', '${worker.id}', 'link', 'https://example.com/work', $$${note}$$, decode(repeat('ab', 32), 'hex'), '${crypto.randomBytes(32).toString('hex')}', 'waiting') returning id`);
  return sb.id;
}
async function reviewers(on) {
  await q(`alter table app.oversight_roles disable row level security; alter table app.oversight_settings disable row level security;
    update app.oversight_settings set monthly_cap_cents = null;
    update app.oversight_roles set mode = case when role = any(array[${on.map((x) => `'${x}'`).join(',') || "''"}]) then 'on' else 'off' end, daily_call_cap = 500;
    alter table app.oversight_roles enable row level security; alter table app.oversight_settings enable row level security`);
}
// A gateway that answers every model call with one JSON verdict.
const gateway = (content) => async () => ({ status: 200, json: async () => ({ choices: [{ message: { content: JSON.stringify(content) } }] }) });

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
  await reviewers([]);
});
test.after(async () => {
  for (const x of [web, su]) if (x) await x.end({ timeout: 5 });
  if (server) {
    await server.unsafe(`drop database if exists ${NAME} with (force)`);
    await server.unsafe(`drop role if exists ${WEB}`);
    await server.end({ timeout: 5 });
  }
});

test('CF4: a reviewer\'s entry points take the reviewer from the role in force, never an argument: each claims and answers only as itself', async () => {
  await reviewers(['exploit_researcher', 'quality_assurance']);
  const sub = await submission('See https://bit.ly/cf4 for the work');
  const qa = await as('dog_rt_reviewer_quality_assurance', (t) => t`select * from app.rv_claim(3)`);
  assert.ok(qa.some((x) => x.submission_id === sub));
  const rows = await q(`select role from app.oversight_calls where submission_id = '${sub}' order by role`);
  assert.deepStrictEqual(rows.map((r) => r.role), ['quality_assurance'], 'booked as quality assurance only');
  // The exploit researcher can't answer quality assurance's pending reading (it answers only its own).
  const [{ r }] = await as('dog_rt_reviewer_exploit_researcher', (t) => t`select app.rv_record(${sub}::uuid, 'ok', 'x', null) as r`);
  assert.strictEqual(r, false);
  const [{ r: r2 }] = await as('dog_rt_reviewer_quality_assurance', (t) => t`select app.rv_record(${sub}::uuid, 'ok', 'Does the task', null) as r`);
  assert.strictEqual(r2, true);
  // Nobody runs the role check directly, and it refuses any role in force that is no reviewer.
  await assert.rejects(as('dog_owner', (t) => t`select app.rv_me()`), /permission denied/);
  const [{ src }] = await q(`select prosrc as src from pg_proc where proname = 'rv_me'`);
  assert.match(src, /current_setting\('role'\)/);
  assert.match(src, /raise exception 'only a model reviewer''s own function does this'/);
  await reviewers([]);
});

test('CF5: end to end, a reviewer\'s function claims its routed work as its own role, asks the model itself and records the answer; the route goes on', async () => {
  const rt = await import('../supabase/functions/_shared/rt-component.mjs');
  const { Refused } = await import('../supabase/functions/_shared/vercel-oidc.mjs');
  await reviewers(['exploit_researcher', 'cso']);
  const sub = await submission('See https://bit.ly/cf5 for the work');
  const asked = [];
  const fetchImpl = async (url, init) => { asked.push({ url, auth: init.headers.authorization }); return gateway({ verdict: 'concern', reason: 'A shortened link hides where it goes' })(); };
  const token = 'tok.' + 'x'.repeat(40);
  const out = await rt.handle('exploit_researcher', { method: 'POST', token }, { verify: async () => {}, Refused, db: () => su, fetchImpl });
  assert.strictEqual(out.status, 200, JSON.stringify(out));
  assert.ok(out.body.calls >= 1);
  assert.ok(asked.length >= 1 && asked.every((a) => a.url === 'https://ai-gateway.vercel.sh/v1/chat/completions' && a.auth === 'Bearer ' + token), 'the function itself asks the gateway, with the caller\'s identity token');
  const [call] = await q(`select verdict, reason from app.oversight_calls where submission_id = '${sub}' and role = 'exploit_researcher'`);
  assert.strictEqual(call.verdict, 'concern');
  // Its concern went on to the CSO by a pass the reviewer's own role announced.
  const [p] = await q(`select sender, receiver, decision from app.route_passes where item_ref = '${sub}' and sender = 'exploit_researcher'`);
  assert.deepStrictEqual({ ...p }, { sender: 'exploit_researcher', receiver: 'cso', decision: 'security finding' });
  // The CSO's function takes it the same way, as its own role. Since H2 (102) the CSO's claim triages a finding not yet
  // reproduced to the pen tester first, without a model call (test/security-agents.test.js SA3).
  const cso = await rt.handle('cso', { method: 'POST', token }, { verify: async () => {}, Refused, db: () => su, fetchImpl: gateway({ verdict: 'closed', reason: 'Nothing here' }) });
  assert.strictEqual(cso.status, 200);
  const [item] = await q(`select verdict from app.cso_items where ref = '${sub}'`);
  assert.strictEqual(item.verdict, 'reproduce');
  const [hop] = await q(`select sender, receiver, decision from app.route_passes where item_ref = '${sub}' and sender = 'cso'`);
  assert.deepStrictEqual({ ...hop }, { sender: 'cso', receiver: 'pen_tester', decision: 'reproduce' });
  await reviewers([]);
});

test('CF6: a component function that doesn\'t answer is noted and alerted once a day; an answer is counted; only the timer notes', async () => {
  const note = (outcome, status) => timer((t) => t`select app.route_fn_note('third_look', ${outcome}, ${status}, 0) as r`);
  const alerts = async () => (await q(`select count(*)::int as k from app.notices where dedupe_key like 'route-fn:third_look:%'`))[0].k;
  await note('ok', 200);
  await note('missing', 404);
  assert.strictEqual(await alerts(), 0, 'not isolated yet: the site still does the step, so nothing waits and nothing is alerted');
  await q(`insert into app.route_fn_isolated (component, digest) values ('third_look', '${'e'.repeat(64)}')`);
  await note('missing', 404);
  await note('missing', 404);
  const [row] = await q(`select ok, failed, last_outcome from app.route_fn_calls where component = 'third_look'`);
  assert.deepStrictEqual({ ...row }, { ok: 1, failed: 3, last_outcome: 'missing' });
  assert.strictEqual(await alerts(), 1, 'isolated: one alert a day, not one a minute');
  await q(`delete from app.route_fn_isolated where component = 'third_look'`); // CF8 and CF9 start from no isolation
  await assert.rejects(timer((t) => t`select app.route_fn_note('third_look', 'odd', 0, 0)`), /bad outcome/);
  await assert.rejects(db.tx(web, { actor: 'member', memberId: worker.id, session: worker.session }, (t) => t`select app.route_fn_note('cso', 'ok', 200, 0)`), /only the site's timer/);
  const [{ today }] = await timer((t) => t`select app.route_fn_today() as today`);
  assert.strictEqual(today.third_look.failed, 3);
});

test('CF7: the site\'s timer asks all eight functions at once with its identity token, and notes each answer; it asks none without a token or a broker', async () => {
  const comps = require('../db/components');
  const asked = [];
  const fetchImpl = async (url, init) => {
    asked.push({ url, auth: init.headers.authorization, method: init.method });
    if (url.endsWith('/dog-rt-cso')) return { status: 404, json: async () => ({}) };
    return { status: 200, json: async () => ({ ok: true, calls: 1 }) };
  };
  const noted = [];
  const runTx = async (_o, fn) => fn((strings, ...vals) => { noted.push(vals); return Promise.resolve([]); });
  const token = 'tok.' + 'y'.repeat(40);
  const out = await comps.run(runTx, token, { fetchImpl, env: { VERCEL_ENV: 'production' } });
  assert.strictEqual(out.asked, 9);
  assert.deepStrictEqual([out.isolated, out.onSite.length], [[], 9], 'no digest in the answers: nothing is isolated, the site does every step');
  assert.deepStrictEqual(asked.map((a) => a.url).sort(), ALL.map((x) => 'https://nksagchwpyljvjiwolmp.supabase.co/functions/v1/dog-rt-' + x.replace(/_/g, '-')).sort());
  assert.ok(asked.every((a) => a.method === 'POST' && a.auth === 'Bearer ' + token));
  assert.deepStrictEqual(noted.find((v) => v[0] === 'cso').slice(1, 3), ['missing', 404]);
  assert.strictEqual(noted.filter((v) => v[1] === 'ok').length, 8);
  assert.deepStrictEqual(await comps.run(runTx, null, { fetchImpl }), { asked: 0 });
  assert.deepStrictEqual(await comps.run(runTx, token, { fetchImpl, env: { VERCEL_ENV: 'preview' } }).then((r) => r.asked), 0, 'a preview with no branch asks nothing');
});

test('CF8: the timer isolates a component only when its function answers 200 with main\'s digest; until then the site does the step itself, and the work is done either way', async () => {
  const comps = require('../db/components');
  const { componentFetch } = require('./helpers');
  const token = 'tok.' + 'z'.repeat(40);
  const env = { VERCEL_ENV: 'production' };
  await reviewers(['quality_assurance']);
  // A function running other code (a wrong digest): not isolated; the site's own step reads the work.
  const sub = await submission('CF8 one');
  const wrong = await comps.run((o, fn) => db.tx(web, o, fn), token, { env, fetchImpl: componentFetch(su, gateway({ verdict: 'ok', reason: 'Does the task' }), { digest: 'f'.repeat(64) }) });
  assert.deepStrictEqual(wrong.isolated, []);
  assert.strictEqual(wrong.onSite.length, 9);
  assert.strictEqual((await q(`select verdict from app.oversight_calls where submission_id = '${sub}' and role = 'quality_assurance'`))[0].verdict, 'ok');
  // Not deployed (404): the same, and no alert.
  const alertsBefore = (await q(`select count(*)::int as k from app.notices where dedupe_key like 'route-fn:%'`))[0].k;
  const missing = await comps.run((o, fn) => db.tx(web, o, fn), token, { env, fetchImpl: async () => ({ status: 404, headers: { get: () => null }, json: async () => ({}) }) });
  assert.deepStrictEqual([missing.isolated, missing.onSite.length], [[], 9]);
  assert.strictEqual((await q(`select count(*)::int as k from app.notices where dedupe_key like 'route-fn:%'`))[0].k, alertsBefore);
  // Main's code: each function answers with its own digest, so each is isolated, once; then the site does no step.
  const sub2 = await submission('CF8 two');
  const good = await comps.run((o, fn) => db.tx(web, o, fn), token, { env, fetchImpl: componentFetch(su, gateway({ verdict: 'ok', reason: 'Does the task' })) });
  assert.deepStrictEqual(good.newly.sort(), ALL.slice().sort());
  assert.deepStrictEqual(good.onSite, []);
  assert.strictEqual((await q(`select verdict from app.oversight_calls where submission_id = '${sub2}' and role = 'quality_assurance'`))[0].verdict, 'ok', 'read by its function');
  await assert.rejects(timer((t) => t`select * from app.oversight_claim('quality_assurance', 3)`), /permission denied/);
  const again = await comps.run((o, fn) => db.tx(web, o, fn), token, { env, fetchImpl: componentFetch(su, gateway({ verdict: 'ok', reason: 'x' })) });
  assert.deepStrictEqual(again.newly, []);
  await reviewers([]);
  // Back to no isolation for CF9 (a test database only: grants restored as their owners).
  await q(`delete from app.route_fn_isolated`);
  await q(`set role dog_work; grant execute on function app.oversight_claim(text, integer), app.oversight_item(text, uuid), app.oversight_record(text, uuid, text, text, text),
    app.oversight_classify_claim(integer), app.oversight_classify_record(uuid, text, text, text), app.cso_claim(integer), app.cso_record(uuid, text, text, text),
    app.sl_item_claim(integer), app.sl_item_decide(uuid, text, text, text), app.tl_claim(integer), app.tl_read(uuid, text, text), app.tl_release(uuid, text),
    app.tl_decide(uuid, text, text, text, jsonb, text, boolean, boolean, integer) to dog_app; reset role;
    set role dog_jevs; grant execute on function app.sl_claim(integer), app.sl_decide(uuid, text, text, text, jsonb, integer, text, boolean, text, integer) to dog_app; reset role;
    set role dog_owner; grant execute on function app.audit_copy_claim(integer), app.audit_copy_result(bigint, bigint, boolean, text, jsonb, uuid[]) to dog_app; reset role`);
});

test('CF9: before isolation the site keeps its rights; the reviewers\' shared functions leave at the first isolation (the site uses *_site); once all eight are isolated the site\'s login can no longer claim, read or answer for any of them', async () => {
  const u = crypto.randomUUID();
  const PINNED = require('../db/component-digests.json');
  const isolate = async (comp) => (await timer((t) => t`select app.route_fn_isolate(${comp}, ${PINNED[comp]}) as r`))[0].r;
  // Before: the site's timer still runs the steps itself (105 keeps dog_app's rights until a function answers).
  await timer((t) => t`select * from app.tl_claim(3)`);
  await timer((t) => t`select * from app.oversight_claim('exploit_researcher', 3)`);
  for (const r of ['exploit_researcher', 'penetration_tester', 'quality_assurance']) assert.strictEqual(await isolate(r), true);
  await timer((t) => t`select * from app.oversight_claim_site('solution_architect', 3)`); // not isolated: still the site's (through *_site)
  assert.strictEqual(await isolate('exploit_researcher'), false, 'once only');
  for (const r of ['solution_architect', 'classifier', 'second_look', 'third_look', 'cso']) assert.strictEqual(await isolate(r), true);
  const [{ list }] = await timer((t) => t`select app.route_fn_isolated_list() as list`);
  assert.deepStrictEqual(list, COMPONENTS.slice().sort());
  const [{ k }] = await q(`select count(*)::int as k from app.notices where dedupe_key like 'route-fn-isolated:%'`);
  assert.strictEqual(k, 9, 'one notice per component isolated (the eight, and the audit copy in CF8)');
  await assert.rejects(timer((t) => t`select app.route_fn_isolate('cso', 'not a digest')`), /bad digest/);
  await assert.rejects(db.tx(web, { actor: 'member', memberId: worker.id, session: worker.session }, (t) => t`select app.route_fn_isolate('cso', ${PINNED.cso})`), /only the site's timer/);
  const calls = [
    (t) => t`select * from app.oversight_claim('exploit_researcher', 3)`,
    (t) => t`select app.oversight_item('exploit_researcher', ${u}::uuid)`,
    (t) => t`select app.oversight_record('exploit_researcher', ${u}::uuid, 'ok', 'x', null)`,
    (t) => t`select * from app.rv_claim(3)`,
    (t) => t`select app.rv_record(${u}::uuid, 'ok', 'x', null)`,
    (t) => t`select * from app.oversight_classify_claim(5)`,
    (t) => t`select app.oversight_classify_record(${u}::uuid, 'ok', 'x', null)`,
    (t) => t`select * from app.cso_claim(3)`,
    (t) => t`select app.cso_record(${u}::uuid, 'closed', 'x', null)`,
    (t) => t`select * from app.sl_claim(3)`,
    (t) => t`select * from app.sl_item_claim(3)`,
    (t) => t`select app.sl_item_decide(${u}::uuid, 'm', 'clear', 'x')`,
    (t) => t`select * from app.tl_claim(3)`,
    (t) => t`select app.tl_release(${u}::uuid, 'timeout')`,
    (t) => t`select app.tl_read(${u}::uuid, 'https://example.com', ${'a'.repeat(64)})`
  ];
  for (const fn of calls) await assert.rejects(timer(fn), /permission denied/, fn.toString());
  // The site's wrappers refuse an isolated reviewer (Dec 18 review, finding 3).
  await assert.rejects(timer((t) => t`select * from app.oversight_claim_site('exploit_researcher', 3)`), /runs only in its own function/);
  await assert.rejects(timer((t) => t`select app.oversight_record_site('exploit_researcher', ${u}::uuid, 'ok', 'x', null)`), /runs only in its own function/);
  // Nor can one component use another's: the CSO's role can't run a reviewer's entry points or Second Look's claim.
  await assert.rejects(as('dog_rt_cso', (t) => t`select * from app.rv_claim(3)`), /permission denied/);
  await assert.rejects(as('dog_rt_cso', (t) => t`select * from app.sl_item_claim(3)`), /permission denied/);
  await assert.rejects(as('dog_rt_reviewer_classifier', (t) => t`select * from app.cso_claim(3)`), /permission denied/);
  // And the site's login is no member of any component's role, so it can't switch to one.
  await assert.rejects(web.begin(async (t) => { await t.unsafe('set local role dog_rt_cso'); }), /permission denied/);
});


test('CF10 (Dec 18 review, minor a; confirming review, S3): the eight are asked at once with one wait cap; a site step starts only if it can finish inside the budget, model calls are capped to it, and the start order turns every minute', async () => {
  const comps = require('../db/components');
  const retry = require('../oversight/retry');
  assert.ok(comps.WAIT_MS <= 90000 && comps.BUDGET_MS <= 150000, 'well inside the route\'s 300 seconds');
  // Functions that never answer: all eight are waited on together, for the cap, not one after another.
  const hang = (url, init) => new Promise((resolve, reject) => init.signal.addEventListener('abort', () => reject(Object.assign(new Error('t'), { name: 'TimeoutError' }))));
  const runTx = async (_o, fn) => fn((strings) => (strings.join('').includes('route_fn_isolated_list') ? [{ list: [] }] : [{ r: false }]));
  const t0 = Date.now();
  const quick = await comps.run(runTx, 'x'.repeat(40), { fetchImpl: hang, env: {}, waitMs: 200, step: async () => {} });
  assert.ok(Date.now() - t0 < 200 * 2 + 300, 'one wait for all eight, not eight in a row');
  assert.deepStrictEqual(Object.values(quick.results).map((r) => r.outcome), Array(9).fill('timeout'));
  // A made-up clock: minute 0 starts at 0. Each step takes 40 s; the budget is 150 s; a step needs 65 s left to start.
  let clock = 0;
  const now = () => clock;
  const fast = async () => ({ status: 404, json: async () => ({}), headers: { get: () => null } });
  const ran = [];
  const caps = [];
  const step = async (c) => { ran.push(c); caps.push(retry.capAt()); clock += 40000; };
  const a = await comps.run(runTx, 'x'.repeat(40), { fetchImpl: fast, env: {}, now, step });
  assert.deepStrictEqual(ran, comps.COMPONENTS.slice(0, 3), 'at 0, 40 and 80 s; at 120 s only 30 s are left, so the rest don\'t start');
  assert.deepStrictEqual(a.deferred, comps.COMPONENTS.slice(3));
  for (const cap of caps) assert.strictEqual(cap, 150000 - comps.CALL_MS, 'no model call may start after the budget less one call (the cap is the one limit a step gets)');
  assert.strictEqual(retry.capAt(), 0, 'the cap is cleared after the steps');
  // The next minute starts one further along, so what waited isn't always the same four.
  ran.length = 0; clock = 60000 * 5;
  const b = await comps.run(runTx, 'x'.repeat(40), { fetchImpl: fast, env: {}, now, step });
  assert.deepStrictEqual(ran, [comps.COMPONENTS[5], comps.COMPONENTS[6], comps.COMPONENTS[7]], 'minute 5 starts with the sixth');
  assert.ok(b.deferred.includes('exploit_researcher'));
  const firsts = new Set();
  for (let m = 0; m < 9; m++) { ran.length = 0; clock = m * 60000; await comps.run(runTx, 'x'.repeat(40), { fetchImpl: fast, env: {}, now, step }); firsts.add(ran[0]); }
  assert.strictEqual(firsts.size, 9, 'over nine minutes every component (the audit copy too) starts first once');
  // And a capped run starts no model call past the cap.
  retry.capUntil(Date.now() - 1);
  try {
    const got = await retry.gatewayCall(async () => assert.fail('no call'), 'https://example.invalid', {}, 1000);
    assert.strictEqual(got.error, 'run deadline');
  } finally { retry.clearCap(); }
  // /api/cron still reaches the Wall's appeal recheck and the healer after the components (their order in the route).
  const src = require('fs').readFileSync(require.resolve('../api/cron.js'), 'utf8');
  const i = src.indexOf("require('../db/components').run");
  assert.ok(i > 0 && src.indexOf('app.wall_recheck_run()') > i && src.indexOf('app.heal_run()') > i);
});
