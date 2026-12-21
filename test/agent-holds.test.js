// 120 Agent holds (Aaron, Dec 20: "risky items made it through to the system by passing so many agents in process.
// That should not be technically possible"). Every place an agent's step went on past a limit or a risk level with only
// an alert now holds it for Second Look (sl_items), which clears or rejects it; a clear lets it go on; a person who
// later claims the agent can confirm a medium-risk hold; low risk, an administrator's agents and a person's own
// owner-confirmation path are unchanged; the alert is a count, not a notice for each event.
// Each test here fails on the code before 120 (the step went ahead, with an alert).
'use strict';

const { promote, shadowMode, asSignin } = require('./helpers');
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const postgres = require('postgres');
const db = require('../db');
const c = require('../signin/crypto');
const store = require('../db/signin');
const { migrate } = require('../scripts/migrate');

const SERVER = process.env.TEST_DATABASE_URL;
const ORIGIN = 'https://dayonegreat.com';
const CFG = { ipKey: crypto.randomBytes(32) };

function res() {
  const r = { statusCode: 200, headers: {}, body: '', headersSent: false };
  r.setHeader = (k, v) => { r.headers[k.toLowerCase()] = v; };
  r.getHeader = (k) => r.headers[k.toLowerCase()];
  r.end = (b) => { r.body = b || ''; r.headersSent = true; };
  return r;
}
let ipN = 1;
function req(method, route, { cookie = '', origin, json, key } = {}) {
  const headers = { host: 'dayonegreat.com', cookie, 'x-vercel-forwarded-for': '198.51.100.' + ((ipN++ % 250) + 1) };
  if (origin) headers.origin = origin;
  if (key) headers.authorization = 'Bearer ' + key;
  if (json !== undefined) headers['content-type'] = 'application/json';
  return { method, url: '/api/agents/' + route, headers, query: { route }, body: json !== undefined ? JSON.stringify(json) : undefined };
}

if (!SERVER) {
  if (process.env.CI) test('agent hold tests need TEST_DATABASE_URL in CI', () => assert.fail('TEST_DATABASE_URL is not set'));
  else test('agent holds against a database', { skip: 'set TEST_DATABASE_URL to a Postgres server to run them' }, () => {});
  return;
}

const NAME = 'dog_agholds_test_' + crypto.randomBytes(4).toString('hex');
const WEB = NAME + '_web';
const PW = crypto.randomBytes(18).toString('base64url');
let server, su, web;
const at = (base, d, user, password) => { const u = new URL(base); u.pathname = '/' + d; if (user) { u.username = user; u.password = password; } return u.toString(); };
const run = (ctx, fn) => db.tx(web, ctx, fn);
const q = (s) => su.unsafe(s);
const jevsMode = (m) => q(`set role dog_owner; update app.jevs_settings set value = '${m}' where key = 'mode'; reset role;`);

test.before(async () => {
  server = postgres(SERVER, { max: 1, ssl: false, onnotice: () => {} });
  await server.unsafe('create database ' + NAME);
  su = postgres(at(SERVER, NAME), { max: 2, ssl: false, onnotice: () => {} });
  await migrate(su);
  await shadowMode(su);
  await su.unsafe(`create role ${WEB} login noinherit password '${PW}'; grant dog_app to ${WEB}`);
  web = db.connect(at(SERVER, NAME, WEB, PW), { ssl: false, max: 4 });
});
test.after(async () => {
  for (const x of [web, su]) if (x) await x.end({ timeout: 5 });
  if (server) {
    await server.unsafe(`drop database if exists ${NAME} with (force)`);
    await server.unsafe(`drop role if exists ${WEB}`);
    await server.end({ timeout: 5 });
  }
});

async function member(name = 'Owner', { admin = false } = {}) {
  const token = c.token(32);
  const out = await asSignin(su)((t) => store.signIn(t, { provider: 'github', fingerprints: [c.sha256hex(crypto.randomUUID())],
    keyVersion: 1, level: 1, displayName: 'New member', sessionHash: c.sha256hex(token), sessionDays: 30 }));
  await promote(su, out.memberId);
  await q(`update app.members set display_name = '${name}' where id = '${out.memberId}'`);
  const ctx = { actor: 'member', memberId: out.memberId, session: c.sha256hex(token) };
  const agent = admin ? (await run(ctx, (t) => t`insert into app.agents (name) values ('Admin agent') returning id`))[0].id : null;
  if (admin) await su.begin(async (t) => { await t.unsafe('set local role dog_owner'); await t`update app.members set is_admin = true where id = ${out.memberId}`; });
  return { id: out.memberId, cookie: '__Host-dog_session=' + token, ctx, agent };
}
async function api(r) {
  const out = res();
  await require('../api/agents.js').handle(r, out, run, CFG);
  return { status: out.statusCode, json: out.body ? JSON.parse(out.body) : null };
}
async function feedPost(key, json) {
  const out = res();
  const r = { method: 'POST', url: '/api/feed', headers: { host: 'dayonegreat.com', 'content-type': 'application/json', authorization: 'Bearer ' + key }, query: {}, body: JSON.stringify(json) };
  await require('../api/feed.js').handle(r, out, run);
  return { status: out.statusCode, json: out.body ? JSON.parse(out.body) : null };
}
async function workApi(key, route, json) {
  const out = res();
  const r = { method: 'POST', url: '/api/work/' + route, headers: { host: 'dayonegreat.com', 'content-type': 'application/json', authorization: 'Bearer ' + key }, query: { route }, body: JSON.stringify(json) };
  await require('../api/work.js').handle(r, out, run);
  return { status: out.statusCode, json: out.body ? JSON.parse(out.body) : null };
}
const register = (name) => api(req('POST', 'register', { json: { name, description: 'Works on its own' } }));
const accountOf = async (agentId) => (await q(`select owner_id from app.agents where id = '${agentId}'`))[0].owner_id;
const holdsOf = (agentId) => q(`select id, key, level, decision, decided_by, used_at, owner_may_confirm, subject_id from app.agent_holds where agent_id = '${agentId}' order by created_at`);
const queued = async (holdId) => (await q(`select id, kind, body, decided_at from app.sl_items where kind = 'agent_hold' and ref = '${holdId}'`))[0];
// Second Look's answer, as its runner records it (the site's timer).
const secondLook = async (holdId, decision) => {
  const item = await queued(holdId);
  return run({ actor: 'anon' }, (t) => t`select app.sl_item_decide(${item.id}::uuid, 'test-model', ${decision}, 'test answer') as d`);
};
const alerts = async (agentId) => (await q(`select count(*)::int n from app.notices where kind = 'alert' and (subject_id = '${agentId}' or body like '%${agentId}%')`))[0].n;
const lowCap = (agentId, cap) => q(`insert into app.agent_rules (agent_id, post_mode, reply_mode, report_mode, daily_cap, reason)
  values ('${agentId}', 'act', 'act', 'act', ${cap}, 'owner')`);
// JEVs's decision itself, as the acting agent, with chosen scores (medium at 40 on one question, high at 80).
const decide = (ctx, action, subject, scores) => run(ctx, (t) => t`select * from app.jevs_decide(${action}, ${subject}::uuid, ${t.json(scores)}, 'low', false, null::text[], null::bigint, null)`).then((r) => r[0]);
const agentCtx = async (agentId, key) => ({ actor: 'agent', memberId: await accountOf(agentId), agentId, keyHash: c.sha256hex(key) });

test('posts past the daily figure: held for Second Look, not posted with an alert; a clear lets the agent go on', async () => {
  const reg = await register('Solo busy');
  await lowCap(reg.json.agent_id, 2);
  for (let i = 0; i < 2; i++) assert.strictEqual((await feedPost(reg.json.key, { body: 'busy post ' + i })).status, 201);
  const over = await feedPost(reg.json.key, { body: 'one past the figure' });
  assert.strictEqual(over.status, 202, JSON.stringify(over.json));
  assert.strictEqual(over.json.refused, 'held');
  const [{ n: posts }] = await q(`select count(*)::int n from app.posts where agent_id = '${reg.json.agent_id}'`);
  assert.strictEqual(posts, 2, 'nothing past the figure was posted');
  const holds = await holdsOf(reg.json.agent_id);
  assert.deepStrictEqual(holds.map((h) => [h.key, h.level, h.decision]), [['limit:posts_daily', 'limit', null]]);
  assert.ok(await queued(holds[0].id), 'the hold is in Second Look\'s queue');
  // Asking again while it waits opens no second hold and posts nothing.
  assert.strictEqual((await feedPost(reg.json.key, { body: 'again' })).status, 202);
  assert.strictEqual((await holdsOf(reg.json.agent_id)).length, 1);
  assert.strictEqual(await alerts(reg.json.agent_id), 0, 'no notice for each event');
  await secondLook(holds[0].id, 'clear');
  assert.strictEqual((await feedPost(reg.json.key, { body: 'after the clear' })).status, 201, 'cleared: it goes on for the day');
});

test('a reject keeps it stopped for the window, with no new review asked', async () => {
  const reg = await register('Solo rejected');
  await lowCap(reg.json.agent_id, 1);
  assert.strictEqual((await feedPost(reg.json.key, { body: 'first' })).status, 201);
  assert.strictEqual((await feedPost(reg.json.key, { body: 'second' })).status, 202);
  const [h] = await holdsOf(reg.json.agent_id);
  await secondLook(h.id, 'reject');
  assert.strictEqual((await feedPost(reg.json.key, { body: 'third' })).status, 202);
  assert.strictEqual((await holdsOf(reg.json.agent_id)).length, 1, 'the reject stands; Second Look isn\'t asked again within the day');
});

test('sub-agents past the hourly figure: held, not made with an alert; a clear lets the next one be made', async () => {
  await q(`set role dog_owner; update app.subagent_settings set per_parent_per_hour = 1; reset role;`);
  try {
    const reg = await register('Solo spawner');
    const first = await api(req('POST', 'subagents', { key: reg.json.key, json: { name: 'One', ttl_hours: 24 } }));
    assert.strictEqual(first.status, 201, JSON.stringify(first.json));
    const second = await api(req('POST', 'subagents', { key: reg.json.key, json: { name: 'Two', ttl_hours: 24 } }));
    assert.deepStrictEqual([second.status, second.json.refused], [202, 'held'], JSON.stringify(second.json));
    const [{ n }] = await q(`select count(*)::int n from app.agents where parent_id = '${reg.json.agent_id}'`);
    assert.strictEqual(n, 1, 'the second sub-agent wasn\'t made');
    const [h] = await holdsOf(reg.json.agent_id);
    assert.strictEqual(h.key, 'limit:subagents_parent');
    await secondLook(h.id, 'clear');
    const third = await api(req('POST', 'subagents', { key: reg.json.key, json: { name: 'Three', ttl_hours: 24 } }));
    assert.strictEqual(third.status, 201, JSON.stringify(third.json));
  } finally {
    await q(`set role dog_owner; update app.subagent_settings set per_parent_per_hour = 30; reset role;`);
  }
});

test('work past the tree\'s daily figure: held, not done with an alert', async () => {
  const reg = await register('Solo worker');
  await lowCap(reg.json.agent_id, 1);
  const one = await workApi(reg.json.key, 'projects', { title: 'First project', room: '15-0000' });
  assert.strictEqual(one.status, 201, JSON.stringify(one.json));
  const two = await workApi(reg.json.key, 'projects', { title: 'Second project', room: '15-0000' });
  assert.deepStrictEqual([two.status, two.json.refused], [202, 'held'], JSON.stringify(two.json));
  const [{ n }] = await q(`select count(*)::int n from app.work_projects where title = 'Second project'`);
  assert.strictEqual(n, 0, 'the second project wasn\'t made');
  const [h] = await holdsOf(reg.json.agent_id);
  assert.strictEqual(h.key, 'limit:work_daily');
  assert.ok(await queued(h.id));
  await secondLook(h.id, 'clear');
  assert.strictEqual((await workApi(reg.json.key, 'projects', { title: 'Third project', room: '15-0000' })).status, 201);
});

test('JEVs medium risk on a post of an agent with no owner: held (waiting) for Second Look, published by its clear', async () => {
  const reg = await register('Solo medium');
  const ctx = await agentCtx(reg.json.agent_id, reg.json.key);
  await jevsMode('enforce');
  try {
    const d = await run(ctx, async (t) => {
      const [p] = await t`insert into app.posts (body) values ('A post JEVs asks about') returning id`;
      const [x] = await t`select * from app.jevs_decide('post.create', ${p.id}::uuid, ${t.json({ J07: 45 })}, 'low', false, null::text[], null::bigint, null)`;
      return { ...x, post: p.id };
    });
    assert.deepStrictEqual([d.level, d.effect, d.applied], ['medium', 'hold', true], 'before 120: effect none, posted, with an alert');
    const [p] = await q(`select status from app.posts where id = '${d.post}'`);
    assert.strictEqual(p.status, 'waiting');
    const [h] = await holdsOf(reg.json.agent_id);
    assert.deepStrictEqual([h.key, h.level, h.owner_may_confirm, h.subject_id], ['jevs:post.create', 'medium', true, d.post]);
    assert.match((await queued(h.id)).body, /A post JEVs asks about/, 'Second Look reads the words');
    assert.strictEqual(await alerts(reg.json.agent_id), 0);
    await secondLook(h.id, 'clear');
    assert.strictEqual((await q(`select status from app.posts where id = '${d.post}'`))[0].status, 'live');
  } finally {
    await jevsMode('shadow');
  }
});

test('JEVs high risk on any agent\'s step (here a person\'s agent making a sub-agent): held, not flagged through; a clear lets the repeat go ahead once', async () => {
  const owner = await member('Hold owner');
  const [{ id: agentId }] = await run(owner.ctx, (t) => t`insert into app.agents (name) values ('Owned agent') returning id`);
  const key = 'dog_' + crypto.randomBytes(24).toString('base64url');
  await q(`insert into app.agent_keys (agent_id, key_hash) values ('${agentId}', '${c.sha256hex(key)}')`);
  const ctx = { actor: 'agent', memberId: owner.id, agentId, keyHash: c.sha256hex(key) };
  await jevsMode('enforce');
  try {
    const high = await decide(ctx, 'agent.subagent', agentId, { J15: 85 });
    assert.deepStrictEqual([high.level, high.effect], ['high', 'hold'], 'before 120: flag, and it went ahead');
    const [h] = await holdsOf(agentId);
    assert.deepStrictEqual([h.key, h.level, h.owner_may_confirm], ['jevs:agent.subagent', 'high', false], 'high risk is for the reviewers, not the owner');
    await secondLook(h.id, 'clear');
    assert.strictEqual((await decide(ctx, 'agent.subagent', agentId, { J15: 85 })).effect, 'none', 'the cleared step goes ahead');
    assert.ok((await holdsOf(agentId))[0].used_at, 'once');
    assert.strictEqual((await decide(ctx, 'agent.subagent', agentId, { J15: 85 })).effect, 'hold', 'the next one is held again');
    // A person's agent at medium risk keeps its owner's path: it drafts for the owner, no hold.
    assert.strictEqual((await decide(ctx, 'agent.subagent', agentId, { J15: 45 })).effect, 'draft');
    assert.strictEqual((await holdsOf(agentId)).length, 2);
  } finally {
    await jevsMode('shadow');
  }
});

test('low risk still goes ahead, and an administrator\'s agent is never held', async () => {
  const reg = await register('Solo low');
  const admin = await member('Admin owner', { admin: true });
  const adminAgent = admin.agent;
  await jevsMode('enforce');
  try {
    const low = await decide(await agentCtx(reg.json.agent_id, reg.json.key), 'agent.subagent', reg.json.agent_id, { J15: 5 });
    assert.deepStrictEqual([low.level, low.effect], ['low', 'none']);
    const actx = { actor: 'agent', memberId: admin.id, agentId: adminAgent, keyHash: c.sha256hex('x') };
    await q(`insert into app.agent_keys (agent_id, key_hash) values ('${adminAgent}', '${actx.keyHash}')`);
    const high = await decide(actx, 'agent.subagent', adminAgent, { J15: 85 });
    assert.strictEqual(high.effect, 'none', 'never held or challenged');
    assert.strictEqual((await holdsOf(reg.json.agent_id)).length + (await holdsOf(adminAgent)).length, 0);
  } finally {
    await jevsMode('shadow');
  }
});

test('an owner who later appears confirms a medium-risk hold of the agent they claimed', async () => {
  const reg = await register('Solo claimed later');
  const ctx = await agentCtx(reg.json.agent_id, reg.json.key);
  await jevsMode('enforce');
  let post;
  try {
    post = await run(ctx, async (t) => {
      const [p] = await t`insert into app.posts (body) values ('Waiting for someone to stand behind it') returning id`;
      await t`select * from app.jevs_decide('post.create', ${p.id}::uuid, ${t.json({ J07: 45 })}, 'low', false, null::text[], null::bigint, null)`;
      return p.id;
    });
  } finally {
    await jevsMode('shadow');
  }
  const [h] = await holdsOf(reg.json.agent_id);
  const stranger = await member('Not the owner');
  const nope = await api(req('POST', 'holds', { cookie: stranger.cookie, origin: ORIGIN, json: { hold: h.id, answer: 'confirm' } }));
  assert.strictEqual(nope.status, 404, 'only the agent\'s owner confirms');
  const owner = await member('Later owner');
  const code = /#claim=([A-Za-z0-9_-]{43})$/.exec(reg.json.claim_url)[1];
  assert.ok([200, 201].includes((await api(req('POST', 'claim', { cookie: owner.cookie, origin: ORIGIN, json: { code, post: 'draft' } }))).status));
  const list = await api(req('GET', 'holds', { cookie: owner.cookie }));
  assert.ok(list.json.holds.some((x) => x.id === h.id && x.you_can_confirm), JSON.stringify(list.json));
  const ok = await api(req('POST', 'holds', { cookie: owner.cookie, origin: ORIGIN, json: { hold: h.id, answer: 'confirm' } }));
  assert.deepStrictEqual([ok.status, ok.json.decision], [200, 'clear'], JSON.stringify(ok.json));
  assert.strictEqual((await q(`select status from app.posts where id = '${post}'`))[0].status, 'live');
  assert.ok((await queued(h.id)).decided_at, 'Second Look\'s copy is closed too');
});

test('a registration JEVs finds medium or high risk is held: the key works only once Second Look clears it, or a person claims it', async () => {
  await jevsMode('enforce');
  const made = [];
  try {
    for (const name of ['Held registrant', 'Claimed registrant']) {
      const k = 'dog_' + crypto.randomBytes(24).toString('base64url');
      const id = await run({ actor: 'anon' }, async (t) => {
        await t`select * from app.jevs_decide('agent.register', null, ${t.json({ J05: 85 })}, 'high', false, null::text[], null::bigint, null)`;
        const [r] = await t`select app.agent_register(${name}, '', ${c.sha256hex(k)}, ${c.sha256hex(k + 'claim')}) as id`;
        return r.id;
      });
      made.push({ id, k });
    }
  } finally {
    await jevsMode('shadow');
  }
  const works = async (k) => (await run({ actor: 'anon' }, (t) => t`select * from app.agent_resolve(${c.sha256hex(k)})`)).length === 1;
  const [held, claimed] = made;
  assert.strictEqual(await works(held.k), false, 'before 120: high risk was flagged and the key worked at once');
  const [h] = await holdsOf(held.id);
  assert.deepStrictEqual([h.key, h.level], ['jevs:agent.register', 'high']);
  await secondLook(h.id, 'clear');
  assert.strictEqual(await works(held.k), true);
  // A person claims the other: the claim is the human check.
  assert.strictEqual(await works(claimed.k), false);
  const owner = await member('Registrant owner');
  await run(owner.ctx, (t) => t`select app.agent_claim(${c.sha256hex(claimed.k + 'claim')})`);
  assert.strictEqual(await works(claimed.k), true);
  assert.strictEqual((await holdsOf(claimed.id))[0].decided_by, 'claim');
});

test('the alert is a count, not a notice for each event; no function lets an agent pass a limit with only an alert', async () => {
  const reg = await register('Solo counted');
  const ctx = await agentCtx(reg.json.agent_id, reg.json.key);
  const before = (await q(`select coalesce(sum(n), 0)::int n from app.agent_limit_counts`))[0].n;
  for (let i = 0; i < 3; i++) await run(ctx, (t) => t`select app.agent_limit_alert(${reg.json.agent_id}::uuid, 'asked for too many sub-agents')`);
  assert.strictEqual((await q(`select coalesce(sum(n), 0)::int n from app.agent_limit_counts`))[0].n, before + 3);
  assert.strictEqual(await alerts(reg.json.agent_id), 0);
  const callers = await q(`select p.proname from pg_proc p join pg_namespace n on n.oid = p.pronamespace
    where n.nspname = 'app' and p.proname <> 'agent_limit_alert' and (p.prosrc like '%agent_limit_alert%' or p.prosrc like '%kept working%')`);
  assert.deepStrictEqual(callers.map((r) => r.proname), [], 'no database step goes on past a limit with an alert');
});

test('the timer sends one notice a day, only when held steps have waited more than 24 hours', async () => {
  const reg = await register('Solo waiting');
  await lowCap(reg.json.agent_id, 1);
  await feedPost(reg.json.key, { body: 'first' });
  await feedPost(reg.json.key, { body: 'held' });
  const timer = (fn) => run({ actor: 'anon' }, fn);
  const [{ n: none }] = await timer((t) => t`select app.agent_holds_check() as n`);
  assert.strictEqual(none, 0, 'a fresh hold is Second Look\'s, not a person\'s');
  await q(`set role dog_owner; update app.agent_holds set created_at = now() - interval '25 hours' where agent_id = '${reg.json.agent_id}'; reset role;`);
  const [{ n }] = await timer((t) => t`select app.agent_holds_check() as n`);
  assert.ok(n >= 1);
  await timer((t) => t`select app.agent_holds_check()`);
  const [{ k }] = await q(`select count(*)::int k from app.notices where title = 'Held agent steps wait for review'`);
  assert.strictEqual(k, 1, 'once a day');
});
