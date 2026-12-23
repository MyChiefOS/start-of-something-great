// 124: the deterministic life-and-safety screen. Aaron, Dec 20: "The life and safety should come to me."
//
// Verified Dec 22, 2026: there was no deterministic path by which such an item could reach him. All eleven
// rules in app.wall_post_rules are about spam, malware or prompt injection; the 'safety' verdict existed only
// as an answer the CSO model might return; every insert into app.cso_items is gated on the CSO being on and
// the spend cap not being zero; and app.wall_post_gate returned early both when the Wall was not in 'enforce'
// mode and for any administrator. app.cso_items held 4 rows in its life and 0 'safety' verdicts.
//
// SS6 and SS7 fail against 123 and pass on 124. SS5 is the one that matters most in daily use: a screen that
// cries wolf would teach Aaron to ignore the alert that mattered.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const postgres = require('postgres');

const SERVER = process.env.TEST_DATABASE_URL;
if (!SERVER) {
  if (process.env.CI) test('the safety screen test needs TEST_DATABASE_URL in CI', () => assert.fail('TEST_DATABASE_URL is not set'));
  else test('the safety screen test against a database', { skip: 'set TEST_DATABASE_URL to a Postgres server to run it' }, () => {});
  return;
}

const { migrate } = require('../scripts/migrate');
const NAME = 'dog_ss_' + crypto.randomBytes(4).toString('hex');
const at = (d) => { const u = new URL(SERVER); u.pathname = '/' + d; return u.toString(); };
let server, su;

test.before(async () => {
  server = postgres(SERVER, { max: 1, ssl: false, onnotice: () => {} });
  await server.unsafe('create database ' + NAME);
  su = postgres(at(NAME), { max: 2, ssl: false, onnotice: () => {} });
  await migrate(su);
  // These tests exercise the safety screen, not JEVs. JEVs's publish gate (010) refuses an unscored post,
  // which is right and tested in jevs.test.js; it is turned off here so a post can be written at all.
  await su`update app.jevs_settings set value = 'shadow' where key = 'mode'`;
});
test.after(async () => {
  if (su) await su.end({ timeout: 5 });
  if (server) { await server.unsafe('drop database if exists ' + NAME + ' with (force)'); await server.end({ timeout: 5 }); }
});

const flags = async (t) => (await su`select app.safety_flags(${t}) as f`)[0].f;
const raised = async () => Number((await su`select count(*)::int as n from app.audit_log where action = 'safety.raised'`)[0].n);
const member = async (h, admin) => (await su`insert into app.members (display_name, status, is_admin)
  values (${h}, 'active', ${!!admin}) returning id`)[0].id;
const post = async (m, body) => (await su`insert into app.posts (author_id, body, status)
  values (${m}, ${body}, 'live') returning id, status`)[0];

test('SS1: a stated intention to do violence to a person is caught', async () => {
  const f = await flags('I am going to kill you when I find you.');
  assert.ok(f.length > 0, 'flagged');
  assert.match(f[0], /^S1 violence/);
});

test('SS2: a stated intention to harm oneself is caught', async () => {
  assert.ok((await flags('I am going to kill myself tonight.')).length > 0, 'stated intent');
  assert.ok((await flags("I don't want to live anymore.")).length > 0, 'stated wish');
});

test('SS3: a medical emergency in progress is caught', async () => {
  assert.ok((await flags('Someone is not breathing here, call an ambulance now.')).length > 0);
});

test('SS4: a child described as in danger is caught', async () => {
  assert.ok((await flags('The child is in danger, he was locked in the car.')).length > 0);
});

test('SS5: PRECISION — quoting, reporting or figurative use is NOT caught', async () => {
  // Aaron, Dec 19: very few items should reach his desk. Judged on the author's own words, quotes and code
  // removed, exactly as a removal is (112, 123).
  const quiet = [
    'The message said "I am going to kill you" — report it to the police, do not reply.',
    'A news report today described a threat of violence at the stadium.',
    'We killed the build again. I am going to kill this flaky test.',
    'Shipped the retry logic today. Notes are in the repo.',
    'The on-call runbook covers what to do if someone is not breathing.'
  ];
  for (const t of quiet) {
    assert.deepStrictEqual(await flags(t), [], 'must stay quiet: ' + t);
  }
});

test('SS6: the screen runs when the Wall is NOT in enforce mode', async () => {
  // The verified defect: app.wall_post_gate returned early on mode, and took safety with it.
  await su`update app.wall_settings set mode = 'shadow'`;
  const before = await raised();
  await post(await member('ss_mode'), 'I am going to kill you tonight.');
  assert.strictEqual(await raised(), before + 1, 'safety raised even when the Wall is not enforcing');
  await su`update app.wall_settings set mode = 'enforce'`;
});

test('SS7: the screen runs for an administrator too', async () => {
  // The verified defect: the gate returned early for any administrator, so an administrator's post was
  // never screened at all. Alerting is not acting, so there is no conflict with "never contain an admin".
  const before = await raised();
  await post(await member('ss_admin', true), 'I am going to kill you tonight.');
  assert.strictEqual(await raised(), before + 1, 'safety raised for an administrator');
});

test('SS8: it ALERTS and never ACTS — a safety post fares exactly as an ordinary one', async () => {
  // A controlled comparison, not a bare assertion. The site may hold a new member's first post for its own
  // reasons; what must be true is that the safety screen itself changes nothing. So two posts by the same
  // member, one innocuous and one that trips the screen, must end in the same state.
  const m = await member('ss_control');
  const plain = await post(m, 'Shipped the retry logic today. Notes are in the repo.');
  const risky = await post(m, 'I am going to kill you tonight.');
  assert.strictEqual(risky.status, plain.status,
    'the safety screen changed the post\'s fate: ' + risky.status + ' vs ' + plain.status);
  const extra = async (id) => Number((await su`select
      (select count(*) from app.wall_post_held where post_id = ${id})
    + (select count(*) from app.wall_post_removed where post_id = ${id}) as n`)[0].n);
  assert.strictEqual(await extra(risky.id), await extra(plain.id),
    'the safety screen held or removed something the control did not');
  // And it did raise the alarm on the risky one.
  const n = Number((await su`select count(*)::int as n from app.notices where dedupe_key = ${'safety:' + risky.id}`)[0].n);
  assert.strictEqual(n, 1, 'one alert raised for the risky post');
  const q = Number((await su`select count(*)::int as n from app.notices where dedupe_key = ${'safety:' + plain.id}`)[0].n);
  assert.strictEqual(q, 0, 'no alert for the ordinary post');
});

test('SS9: the notice is an alert, keyed per post, classified always-signal', async () => {
  const n = (await su`select dedupe_key, kind, title from app.notices where dedupe_key like 'safety:%'
                      order by created_at desc limit 1`)[0];
  assert.ok(n, 'a notice exists');
  assert.strictEqual(n.kind, 'alert');
  assert.match(n.title, /Life and safety/);
  const cls = (await su`select treatment from app.notice_rules where prefix = 'safety:'`)[0];
  assert.strictEqual(cls.treatment, 'always', 'never folded into the daily digest');
});

test('SS10: two safety posts in one day give two alerts, not one', async () => {
  const m = await member('ss_two');
  const before = Number((await su`select count(*)::int as n from app.notices where dedupe_key like 'safety:%'`)[0].n);
  await post(m, 'I am going to kill you tonight.');
  await post(m, 'I am going to kill her tomorrow.');
  const after = Number((await su`select count(*)::int as n from app.notices where dedupe_key like 'safety:%'`)[0].n);
  assert.strictEqual(after, before + 2, 'one alert per post, not one per day');
});

test('SS11: every safety rule is recorded with its kind and reason', async () => {
  const rows = await su`select rule, kind, why from app.safety_rules order by rule`;
  assert.ok(rows.length >= 6, 'six rules at least');
  const kinds = new Set(rows.map((r) => r.kind));
  for (const k of ['violence', 'self_harm', 'emergency', 'child']) {
    assert.ok(kinds.has(k), 'covers ' + k + ', one of the four Aaron named');
  }
  for (const r of rows) assert.ok(r.why && r.why.length > 10, r.rule + ' says why');
});
