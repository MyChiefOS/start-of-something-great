// 090: the AI Gateway check. GC1 once a UTC day, one tiny request to each reviewer model plus OpenAI's; one alert with
// each model's status and the gateway's own message, with anything token-like removed. GC2 the wiki's health check
// counts the entries the active version holds, so a carried-over feed is not "empty".
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const postgres = require('postgres');
const db = require('../db');
const roles = require('../oversight/roles');

const SERVER = process.env.TEST_DATABASE_URL;
if (!SERVER) {
  if (process.env.CI) test('the gateway check tests need TEST_DATABASE_URL in CI', () => assert.fail('TEST_DATABASE_URL is not set'));
  else test('the gateway check against a database', { skip: 'set TEST_DATABASE_URL to a Postgres server to run them' }, () => {});
  return;
}
const { migrate } = require('../scripts/migrate');
const NAME = 'dog_gwc_' + crypto.randomBytes(4).toString('hex');
const WEB = NAME + '_web';
const PW = crypto.randomBytes(18).toString('base64url');
const at = (d, user, password) => { const u = new URL(SERVER); u.pathname = '/' + d; if (user) { u.username = user; u.password = password; } return u.toString(); };
let server, su, web;
const q = (s) => su.unsafe(s);
const run = (ctx, fn) => db.tx(web, ctx, fn);
const TOKEN = 'y'.repeat(40);

test.before(async () => {
  server = postgres(SERVER, { max: 1, ssl: false, onnotice: () => {} });
  await server.unsafe('create database ' + NAME);
  su = postgres(at(NAME), { max: 2, ssl: false, onnotice: () => {} });
  await migrate(su);
  await su.unsafe(`create role ${WEB} login noinherit password '${PW}'; grant dog_app to ${WEB}`);
  web = db.connect(at(NAME, WEB, PW), { ssl: false, max: 2 });
});
test.after(async () => {
  for (const x of [web, su]) if (x) await x.end({ timeout: 5 });
  if (server) { await server.unsafe(`drop database if exists ${NAME} with (force)`); await server.unsafe(`drop role if exists ${WEB}`); await server.end({ timeout: 5 }); }
});

test('GC1 once a day: each reviewer model and OpenAI\'s get one tiny request; one alert lists each answer, no token', async () => {
  const sent = [];
  const fetchImpl = async (url, o) => {
    const b = JSON.parse(o.body);
    sent.push({ model: b.model, auth: o.headers.authorization, max: b.max_tokens });
    if (b.model === 'openai/gpt-5.5') {
      return { status: 403, text: async () => JSON.stringify({ error: { message: 'Model not allowed for this team. Bearer ' + TOKEN + ' ' + 'k'.repeat(50), type: 'forbidden' } }) };
    }
    return { status: 200, text: async () => '{}', json: async () => ({ choices: [{ message: { content: 'ok' } }] }) };
  };
  const out = await roles.gatewayCheck(run, TOKEN, fetchImpl);
  const models = sent.map((s) => s.model).sort();
  assert.ok(models.includes('openai/gpt-5-mini') && models.includes('openai/gpt-5.5') && models.includes('mistral/ministral-14b') && models.includes('alibaba/qwen3-coder-30b-a3b') && !models.includes('anthropic/claude-haiku-5.5'), JSON.stringify(models));
  assert.ok(sent.every((s) => s.max === 5));
  assert.strictEqual(out.checked, models.length);
  // 122: GPT-5.5 is probed but no reviewer uses it, so its refusal is a status, not an alert.
  assert.strictEqual((await q(`select count(*)::int n from app.notices where dedupe_key like 'gateway-check:%'`))[0].n, 0);
  const st = await q(`select source, state, detail from app.source_status where kind = 'model' order by source`);
  assert.ok(st.some((x) => x.source === 'model:openai/gpt-5-mini' && x.state === 'ok'), JSON.stringify(st));
  const [g] = st.filter((x) => x.source === 'model:openai/gpt-5.5');
  assert.strictEqual(g.state, 'refused');
  assert.match(g.detail, /^403: Model not allowed for this team\. Bearer \[removed\] \[removed\]; no reviewer uses it$/);
  assert.ok(!st.some((x) => x.detail.includes(TOKEN) || x.detail.includes('k'.repeat(50))), 'nothing token-like in the status');
  // Once a day: a second run the same day sends nothing.
  const again = [];
  assert.deepStrictEqual(await roles.gatewayCheck(run, TOKEN, async (u, o) => { again.push(o); return { status: 200 }; }), { checked: 0 });
  assert.strictEqual(again.length, 0);
  // Only the timer may claim or record: an administrator's session can't.
  await assert.rejects(run({ actor: 'admin', memberId: crypto.randomUUID(), session: 'x', fresh: true }, (t) => t`select app.gateway_check_record('[]'::jsonb)`), /./);
});

test('GC2 the wiki health check: a feed carried over with its entries is not empty; a feed with none is', async () => {
  const [v] = await q(`insert into app.wiki_versions (status, entries, packages, indicators, sources) values ('active', 1, 0, 1, '{"spamhaus":0,"phishtank":0,"nvd":5,"kev":1}') returning id`);
  await q(`insert into app.wiki_indicators (version_id, kind, value, source) values ('${v.id}', 'cidr', '192.0.2.0/24', 'spamhaus')`).catch(async () => {
    const cols = (await q(`select string_agg(column_name, ',') c from information_schema.columns where table_schema='app' and table_name='wiki_indicators'`))[0].c;
    throw new Error('wiki_indicators columns: ' + cols);
  });
  const [{ r }] = await run({ actor: 'anon' }, (t) => t`select app.wiki_health_check() as r`);
  assert.ok(!r.problems.includes('empty: spamhaus'), JSON.stringify(r.problems));
  assert.ok(r.problems.includes('empty: phishtank'), JSON.stringify(r.problems));
});

test('GC3 091: every reviewer is on a model the free tier serves (Qwen3 Coder, Ministral 14B, GPT-5 mini)', async () => {
  const rows = await q(`select role, model from app.oversight_roles order by role`);
  const by = Object.fromEntries(rows.map((r) => [r.role, r.model]));
  assert.deepStrictEqual(by, { classifier: 'mistral/ministral-14b', exploit_researcher: 'mistral/ministral-14b', fable_crosscheck: 'openai/gpt-5-mini',
    fable_report: 'mistral/ministral-14b', penetration_tester: 'alibaba/qwen3-coder-30b-a3b', quality_assurance: 'mistral/ministral-14b',
    solution_architect: 'alibaba/qwen3-coder-30b-a3b', cso: 'mistral/ministral-14b' }); // 097: the CSO, off
});
