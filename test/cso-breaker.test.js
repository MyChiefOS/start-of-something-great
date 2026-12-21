// 119 (POA&M 38769, High): the CSO's breaker. More than 10 containments in an hour must raise the breaker notice to
// Aaron. 115 keyed that notice with an upper-case T, which the notices' key rule refuses, so the 11th containment failed
// with a check violation and nothing reached him. CB1 fails on 115's function and passes on 119's.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const postgres = require('postgres');

const SERVER = process.env.TEST_DATABASE_URL;
if (!SERVER) {
  if (process.env.CI) test('the CSO breaker test needs TEST_DATABASE_URL in CI', () => assert.fail('TEST_DATABASE_URL is not set'));
  else test('the CSO breaker test against a database', { skip: 'set TEST_DATABASE_URL to a Postgres server to run it' }, () => {});
  return;
}

const { migrate } = require('../scripts/migrate');
const NAME = 'dog_cb_' + crypto.randomBytes(4).toString('hex');
const at = (d) => { const u = new URL(SERVER); u.pathname = '/' + d; return u.toString(); };
let server, su;
const q = (s) => su.unsafe(s);

test.before(async () => {
  server = postgres(SERVER, { max: 1, ssl: false, onnotice: () => {} });
  await server.unsafe('create database ' + NAME);
  su = postgres(at(NAME), { max: 2, ssl: false, onnotice: () => {} });
  await migrate(su);
});
test.after(async () => {
  if (su) await su.end({ timeout: 5 });
  if (server) { await server.unsafe('drop database if exists ' + NAME + ' with (force)'); await server.end({ timeout: 5 }); }
});

const contain = (ref) => su.begin(async (t) => {
  await t.unsafe('set local role dog_work');
  return (await t`select app.cso_contain(${crypto.randomUUID()}::uuid, 'task', ${ref}::uuid) as r`)[0].r;
});

test('CB1: the 11th containment in an hour succeeds and raises the breaker notice to Aaron', async () => {
  await q(`alter table app.cso_items disable row level security;
    insert into app.cso_items (kind, ref, from_component, decision, status, verdict, decided_at)
      select 'task', app.uuid_v7(), 'wall', 'flag', 'decided', 'contain', now() - interval '5 minutes' from generate_series(1, 11);
    alter table app.cso_items enable row level security`);
  // A ref that names no task: the containment records nothing, but the hour's count (11) still trips the breaker.
  assert.strictEqual(await contain(crypto.randomUUID()), 'recorded');
  await q('alter table app.notices disable row level security');
  const rows = await q(`select dedupe_key, kind from app.notices where dedupe_key like 'cso:breaker:%'`);
  await q('alter table app.notices enable row level security');
  assert.strictEqual(rows.length, 1, 'one breaker notice');
  assert.match(rows[0].dedupe_key, /^cso:breaker:\d{4}-\d{2}-\d{2}t\d{2}$/);
  assert.strictEqual(rows[0].kind, 'alert');
  // A second containment the same hour: still succeeds, and the notice is not repeated.
  assert.strictEqual(await contain(crypto.randomUUID()), 'recorded');
  await q('alter table app.notices disable row level security');
  const again = await q(`select count(*)::int as n from app.notices where dedupe_key like 'cso:breaker:%'`);
  await q('alter table app.notices enable row level security');
  assert.strictEqual(again[0].n, 1);
});
