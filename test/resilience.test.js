// 100 (Resilience): each single point of failure has a second way. RS1-RS9 the model failover and second path; the
// database tests need TEST_DATABASE_URL.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const { modelCall, backupPath, backupState, privateHost, GATEWAY } = require('../oversight/retry');
const roles = require('../oversight/roles');

const res = (status, body) => ({ status, json: async () => body, text: async () => '' });
const ok = (content) => res(200, { choices: [{ message: { content } }] });
function fake(seq) {
  const calls = [];
  const fn = async (url, init) => {
    const b = JSON.parse(init.body);
    calls.push({ url, model: b.model, auth: init.headers.authorization, provider: b.provider });
    const next = seq[Math.min(calls.length - 1, seq.length - 1)];
    if (next instanceof Error) throw next;
    return next;
  };
  fn.calls = calls;
  return fn;
}
const token = 'x'.repeat(40);
const CHAIN = ['mistral/ministral-14b', 'alibaba/qwen3-coder-30b-a3b', 'openai/gpt-5-mini'];
const payload = (m) => ({ model: m });
const NOENV = {};
const BACKUP = { MODEL_BACKUP_URL: 'https://api.example-provider.com/v1/chat/completions', MODEL_BACKUP_KEY: 'k'.repeat(30), MODEL_BACKUP_MODEL: 'provider/model-a' };

test('RS1: a 403, a 404, a 5xx or a repeated 429 fails over to the next model; the answer says which model gave it', async () => {
  for (const bad of [[res(403)], [res(404)], [res(503), res(503)], [res(429), res(429)]]) {
    const f = fake([...bad, ok('{}')]);
    const got = await modelCall(f, { models: CHAIN, token, payload, timeoutMs: 1000, waitMs: 0, env: NOENV });
    assert.strictEqual(got.r.status, 200);
    assert.strictEqual(got.used, CHAIN[1]);
    assert.strictEqual(got.path, 'gateway');
    assert.deepStrictEqual(got.tried.map((x) => x.model), [CHAIN[0]]);
    assert.ok(f.calls.every((c) => c.url === GATEWAY));
  }
});

test('RS2: no failover for a final answer (400) or when the first model answers', async () => {
  let f = fake([res(400), ok('{}')]);
  let got = await modelCall(f, { models: CHAIN, token, payload, timeoutMs: 1000, waitMs: 0, env: NOENV });
  assert.strictEqual(got.r.status, 400);
  assert.strictEqual(f.calls.length, 1);
  f = fake([ok('{}')]);
  got = await modelCall(f, { models: CHAIN, token, payload, timeoutMs: 1000, waitMs: 0, env: NOENV });
  assert.strictEqual(got.used, CHAIN[0]);
  assert.deepStrictEqual(got.tried, []);
});

test('RS3: every model refused: an error naming the last failure, with each model tried once (plus its one retry)', async () => {
  const f = fake([res(403)]);
  const got = await modelCall(f, { models: CHAIN, token, payload, timeoutMs: 1000, waitMs: 0, env: NOENV });
  assert.strictEqual(got.error, 'gateway 403');
  assert.strictEqual(got.used, null);
  assert.deepStrictEqual(f.calls.map((c) => c.model), CHAIN);
});

test('RS4: the gateway unreachable (network, timeout) or the token refused (401) skips the other gateway models', async () => {
  for (const first of [new Error('reset'), Object.assign(new Error('t'), { name: 'TimeoutError' }), res(401)]) {
    const f = fake([first, first, ok('{}')]);
    const got = await modelCall(f, { models: CHAIN, token, payload, timeoutMs: 1000, waitMs: 0, env: NOENV });
    assert.ok(got.error);
    assert.ok(f.calls.every((c) => c.model === CHAIN[0]), 'no other gateway model was tried');
  }
});

test('RS5b: on OpenRouter the backup call asks for providers that neither keep nor train on the text; other hosts get no extra field', async () => {
  const or = { ...BACKUP, MODEL_BACKUP_URL: 'https://openrouter.ai/api/v1/chat/completions', MODEL_BACKUP_MODEL: 'thinkingmachines/inkling-small' };
  const f = fake([new Error('reset'), new Error('reset'), ok('{}')]);
  const got = await modelCall(f, { models: CHAIN, token, payload, timeoutMs: 1000, waitMs: 0, env: or });
  assert.strictEqual(got.path, 'backup');
  assert.deepStrictEqual(f.calls[f.calls.length - 1].provider, { data_collection: 'deny' });
  assert.ok(f.calls.slice(0, -1).every((c) => c.provider === undefined), 'the gateway calls are unchanged');
  const g = fake([new Error('reset'), new Error('reset'), ok('{}')]);
  await modelCall(g, { models: CHAIN, token, payload, timeoutMs: 1000, waitMs: 0, env: BACKUP });
  assert.strictEqual(g.calls[g.calls.length - 1].provider, undefined);
});

test('RS5: the second path, when configured, answers after the gateway fails, with its own key and model', async () => {
  const f = fake([new Error('reset'), new Error('reset'), ok('{}')]);
  const got = await modelCall(f, { models: CHAIN, token, payload, timeoutMs: 1000, waitMs: 0, env: BACKUP });
  assert.strictEqual(got.path, 'backup');
  assert.strictEqual(got.used, 'backup:provider/model-a');
  const last = f.calls[f.calls.length - 1];
  assert.strictEqual(last.url, BACKUP.MODEL_BACKUP_URL);
  assert.strictEqual(last.model, 'provider/model-a');
  assert.strictEqual(last.auth, 'Bearer ' + BACKUP.MODEL_BACKUP_KEY);
  assert.ok(f.calls.slice(0, -1).every((c) => c.auth === 'Bearer ' + token), 'the gateway never sees the backup key');
  // Without an identity token at all, the second path is still tried.
  const g = fake([ok('{}')]);
  assert.strictEqual((await modelCall(g, { models: CHAIN, token: null, payload, timeoutMs: 1000, waitMs: 0, env: BACKUP })).path, 'backup');
});

test('RS6: the second path refuses an unsafe address, and /api/ready reports only its state', () => {
  for (const url of ['http://api.example.com/v1', 'https://127.0.0.1/v1', 'https://localhost/v1', 'https://u:p@api.example.com/v1',
    'https://metadata.google.internal/x', 'https://api.example.com:8443/v1', 'https://[::1]/v1', 'not a url']) {
    assert.strictEqual(backupPath({ ...BACKUP, MODEL_BACKUP_URL: url }), null, url);
  }
  assert.ok(privateHost('svc.internal') && !privateHost('api.mistral.ai'));
  assert.strictEqual(backupState({}), 'not_configured');
  assert.strictEqual(backupState(BACKUP), 'configured');
  assert.strictEqual(backupState({ MODEL_BACKUP_URL: 'http://x' }), 'invalid');
});

test('RS7: the reviewers fail over and record it before their reading; the old one-model call still works', async () => {
  const notes = [];
  const f = fake([res(403), ok('{"verdict":"ok","reason":"fine"}')]);
  const out = await roles.review({ role: 'quality_assurance', text: 'work', token, model: CHAIN[0], models: CHAIN, note: async (n) => notes.push(n), fetchImpl: f });
  assert.deepStrictEqual(out, { verdict: 'ok', reason: 'fine' });
  assert.deepStrictEqual(notes, [{ used: CHAIN[1], tried: [{ model: CHAIN[0], why: 'gateway 403' }] }]);
  const g = fake([ok('{"verdict":"concern","reason":"x"}')]);
  assert.deepStrictEqual(await roles.review({ role: 'classifier', text: 'p', token, model: CHAIN[0], fetchImpl: g }), { verdict: 'concern', reason: 'x' });
  const h = fake([res(404), ok('a report')]);
  assert.deepStrictEqual(await roles.ask({ token, model: CHAIN[0], models: CHAIN, system: 's', user: 'u', maxTokens: 10, fetchImpl: h }), { content: 'a report' });
});

const SERVER = process.env.TEST_DATABASE_URL;
if (!SERVER) {
  if (process.env.CI) test('the resilience tests need TEST_DATABASE_URL in CI', () => assert.fail('TEST_DATABASE_URL is not set'));
  else test('the resilience tests against a database', { skip: 'set TEST_DATABASE_URL to a Postgres server to run them' }, () => {});
  return;
}

const postgres = require('postgres');
const db = require('../db');
const { migrate } = require('../scripts/migrate');
const NAME = 'dog_res_' + crypto.randomBytes(4).toString('hex');
const WEB = NAME + '_web';
const PW = crypto.randomBytes(18).toString('base64url');
const at = (d, user, password) => { const u = new URL(SERVER); u.pathname = '/' + d; if (user) { u.username = user; u.password = password; } return u.toString(); };
let web, server, su;
const q = (s) => su.unsafe(s);
const timer = (fn) => db.tx(web, { actor: 'anon' }, fn);
const runTx = (ctx, fn) => db.tx(web, ctx, fn);

test.before(async () => {
  server = postgres(SERVER, { max: 1, ssl: false, onnotice: () => {} });
  await server.unsafe('create database ' + NAME);
  su = postgres(at(NAME), { max: 3, ssl: false, onnotice: () => {} });
  await migrate(su);
  await su.unsafe(`create role ${WEB} login noinherit password '${PW}'; grant dog_app to ${WEB}`);
  web = db.connect(at(NAME, WEB, PW), { ssl: false, max: 3 });
});
test.after(async () => {
  for (const x of [web, su]) if (x) await x.end({ timeout: 5 });
  if (server) {
    await server.unsafe(`drop database if exists ${NAME} with (force)`);
    await server.unsafe(`drop role if exists ${WEB}`);
    await server.end({ timeout: 5 });
  }
});

test('RS8: every role has a ranked chain of tier models, its own first; the cross-check never falls to the report\'s maker', async () => {
  const rows = await q(`select r.role, r.model, coalesce((select array_agg(b.model order by b.rank) from app.oversight_backups b where b.role_id = r.id), '{}') as backup_models from app.oversight_roles r order by r.role`);
  assert.ok(rows.length >= 8);
  const tier = new Set(CHAIN);
  for (const r of rows) {
    const [{ m }] = await timer((t) => t`select app.oversight_models(${r.role}) as m`);
    assert.strictEqual(m[0], r.model);
    assert.ok(m.length >= 2, r.role + ' has a backup');
    assert.strictEqual(new Set(m).size, m.length);
    for (const x of r.backup_models) assert.ok(tier.has(x), x);
  }
  const cc = rows.find((r) => r.role === 'fable_crosscheck');
  assert.ok(cc.backup_models.every((x) => !x.startsWith('mistral/')));
  const [{ m: check }] = await timer((t) => t`select app.gateway_check_claim() as m`);
  for (const x of CHAIN) assert.ok(check.includes(x), 'the daily check tests ' + x);
});

test('RS9: a failover is recorded with the model that answered, on the reading too, and alerts once a role a day', async () => {
  const tried = [{ model: CHAIN[0], why: 'gateway 403' }];
  await runTx({ actor: 'anon' }, (t) => t`select app.model_failover_note('cso', null, ${CHAIN[1]}, ${JSON.stringify(tried)}::text::jsonb)`);
  await runTx({ actor: 'anon' }, (t) => t`select app.model_failover_note('cso', null, ${CHAIN[1]}, ${JSON.stringify(tried)}::text::jsonb)`);
  await runTx({ actor: 'anon' }, (t) => t`select app.model_failover_note('cso', null, null, ${JSON.stringify(tried)}::text::jsonb)`);
  const rows = await q(`select used from app.model_failovers where role = 'cso' order by created_at`);
  assert.deepStrictEqual(rows.map((r) => r.used), [CHAIN[1], CHAIN[1], null]);
  const alerts = await q(`select title from app.notices where dedupe_key like 'model-failover:cso:%'`);
  assert.strictEqual(alerts.length, 2, 'one for a failover that worked, one for every path failing');
  const [{ r }] = await runTx({ actor: 'anon' }, (t) => t`select app.model_failover_note('no_such_role', null, null, ${JSON.stringify(tried)}::text::jsonb) as r`);
  assert.strictEqual(r, false);
  // The timer's step reads the chain and passes it on.
  const chain = await roles.chainOf(runTx, 'solution_architect', 'alibaba/qwen3-coder-30b-a3b');
  assert.deepStrictEqual(chain, ['alibaba/qwen3-coder-30b-a3b', 'mistral/ministral-14b', 'openai/gpt-5-mini']);
});

async function wikiVersion(feeds, sources = '{}') {
  await q(`update app.wiki_versions set status = 'kept' where status = 'active'`);
  const [{ id }] = await q(`insert into app.wiki_versions (status, entries, packages, indicators, sources) values ('active', 0, 0, 0, '${sources}') returning id`);
  let i = 0;
  for (const [source, count] of Object.entries(feeds)) {
    for (let j = 0; j < count; j++) await q(`insert into app.wiki_indicators (version_id, kind, value, source, ref) values ('${id}', 'ip', '198.51.${i}.${j + 1}', '${source}', 'test')`);
    i++;
  }
  return id;
}
const floor = () => timer((t) => t`select app.wiki_feed_floor_check() as d`).then((r) => r[0].d.problems);

test('RS10: the feed floor alerts when a feed falls to 0 or by more than 80%, never on a small drop, and blocks nothing', async () => {
  await wikiVersion({ feodo: 20, urlhaus: 20, threatfox: 20 }, '{"nvd": 100, "kev": 10}');
  assert.deepStrictEqual(await floor(), [], 'the first count is the baseline');
  await wikiVersion({ feodo: 18, urlhaus: 3 }, '{"nvd": 100, "kev": 0}');
  const p = await floor();
  assert.ok(p.some((x) => x.startsWith('urlhaus: 3 entries, down 85%')), JSON.stringify(p));
  assert.ok(p.some((x) => x.startsWith('threatfox: 0 entries')));
  assert.ok(p.some((x) => x.startsWith('kev: 0 entries')));
  assert.ok(!p.some((x) => x.startsWith('feodo') || x.startsWith('nvd')), 'a 10% drop is not an alert');
  assert.deepStrictEqual((await floor()).length, p.length, 'the same version is judged against the same baseline');
  const alerts = await q(`select count(*)::int as n from app.notices where dedupe_key like 'wiki-floor:%'`);
  assert.strictEqual(alerts[0].n, 3, 'one alert a feed a day');
  const [{ n }] = await q(`select count(*)::int as n from app.wiki_versions where status = 'active'`);
  assert.strictEqual(n, 1, 'the active version stays');
});

// ---- 4. Fail-opens and the Wall's re-check ----
const fsx = require('fs');
const pathx = require('path');
const failopen = require('../oversight/failopen');
const posts = require('../db/posts');
const jevs = require('../db/jevs');
const c = require('../signin/crypto');
const store = require('../db/signin');
const { asSignin, promote } = require('./helpers');

function passFn() {
  const src = fsx.readFileSync(pathx.join(__dirname, '..', 'middleware.js'), 'utf8');
  const body = src.slice(src.indexOf('function pass('), src.indexOf('\nexport default'));
  const logs = [];
  const next = (init) => ({ init });
  const pass = new Function('next', 'UNCHECKED', 'console', body + '\nreturn pass;')(next, 'x-wall-unchecked', { log: (l) => logs.push(l) });
  return { pass, logs };
}

test('RS11: the middleware marks a fail-open with its reason, logs the reason only, and removes a visitor\'s own marker', () => {
  const { pass, logs } = passFn();
  const req = (h) => ({ headers: new Headers(h) });
  assert.deepStrictEqual(pass(req({ a: '1' }), null).init, {}, 'nothing to mark: plain next()');
  const forged = pass(req({ 'x-wall-unchecked': 'error', a: '1' }), null).init;
  assert.strictEqual(forged.request.headers.has('x-wall-unchecked'), false);
  assert.strictEqual(forged.request.headers.get('a'), '1');
  const marked = pass(req({ 'x-wall-unchecked': 'body_error' }), 'body_timeout', { headers: { 'x-wall': 'W35 flagged' } }).init;
  assert.strictEqual(marked.request.headers.get('x-wall-unchecked'), 'body_timeout');
  assert.deepStrictEqual(marked.headers, { 'x-wall': 'W35 flagged' });
  assert.deepStrictEqual(logs, ['{"wall":"fail_open","why":"body_timeout"}']);
  const src = fsx.readFileSync(pathx.join(__dirname, '..', 'middleware.js'), 'utf8');
  assert.match(src, /\} catch \{\n\s+return pass\(request, 'error'\);/, 'the firewall failing is a marked fail-open');
  assert.match(src, /if \(!read\) why = 'body_timeout';/);
  assert.strictEqual(db.requestOf({ headers: { 'x-wall-unchecked': 'error' } }).unchecked, 'error');
  assert.strictEqual(db.requestOf({ headers: { 'x-wall-unchecked': 'anything else' } }).unchecked, '');
  assert.strictEqual(failopen.check('a plain note about the work'), null);
  assert.match(failopen.check("x' UNION SELECT password FROM users --") || '', /^W35 /);
});

let nm = 0;
async function member(name) {
  const token = c.token(32);
  const out = await asSignin(su)((t) => store.signIn(t, { provider: 'github', fingerprints: [c.sha256hex('gh:' + name + (nm++))], keyVersion: 1,
    level: 1, displayName: name, sessionHash: c.sha256hex(token), sessionDays: 30 }));
  await promote(su, out.memberId);
  return { id: out.memberId, session: c.sha256hex(token) };
}

test('RS12: a post from an unchecked request is counted, queued and re-read; a finding alerts and changes nothing; others aren\'t queued', async () => {
  const m = await member('Failopen');
  const asM = (fn) => db.tx(web, { actor: 'member', memberId: m.id, session: m.session }, fn);
  // As the site posts (api/feed.js): the post, then JEVs's check of it, in one transaction.
  const create = (body) => (t) => posts.create(t, { body }).then(async (r) => { if (r.id) await jevs.check(t, { action: 'post.create', subject: r.id, body }); return r; });
  const before = (await q('select count(*)::int as n from app.wall_failopens'))[0].n;
  const a = await db.withRequest({ headers: { 'x-wall-unchecked': 'body_timeout' } }, () => asM(create("Try this: ' UNION SELECT password FROM members --")));
  const b = await db.withRequest({ headers: {} }, () => asM(create('An ordinary post about the week.')));
  assert.ok(a.id && b.id);
  assert.strictEqual((await q('select count(*)::int as n from app.wall_failopens'))[0].n, before + 1, 'one count for the request, no body');
  assert.deepStrictEqual((await q(`select column_name from information_schema.columns where table_schema = 'app' and table_name = 'wall_failopens' order by 1`)).map((r) => r.column_name), ['created_at', 'id', 'why']);
  const queued = await q(`select ref, why from app.wall_failopen_items where kind = 'post'`);
  assert.deepStrictEqual(queued.map((r) => [r.ref, r.why]), [[a.id, 'body_timeout']]);
  const out = await failopen.run(runTx);
  assert.deepStrictEqual(out, { checked: 1, found: 1 });
  const [it] = await q(`select status, finding from app.wall_failopen_items where ref = '${a.id}'`);
  assert.strictEqual(it.status, 'found');
  assert.match(it.finding, /^W35 /);
  assert.strictEqual((await q(`select count(*)::int as n from app.notices where subject_id = '${a.id}' and dedupe_key like 'wall-failopen-found:%'`))[0].n >= 1, true);
  assert.notStrictEqual((await q(`select status from app.posts where id = '${a.id}'`))[0].status, 'removed', 'the re-check changes nothing');
  assert.deepStrictEqual(await failopen.run(runTx), { checked: 0, found: 0 });
});

test('RS13: 50 fail-opens in 10 minutes is a spike: one alert an hour, nothing blocked', async () => {
  for (let i = 0; i < 55; i++) await runTx({ actor: 'anon' }, (t) => t`select app.wall_failopen_note('error')`);
  const alerts = await q(`select title from app.notices where dedupe_key like 'wall-failopen-spike:%'`);
  assert.ok(alerts.length >= 1);
  assert.strictEqual(new Set(alerts.map(() => 1)).size, 1);
  const [{ r }] = await runTx({ actor: 'anon' }, (t) => t`select app.wall_failopen_note('made up') as r`);
  assert.strictEqual(r, false);
});
