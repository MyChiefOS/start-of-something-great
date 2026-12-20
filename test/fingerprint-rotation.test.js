// 109 (INCIDENT-RESPONSE.md 4.2): rotating the fingerprint key with an overlap, end to end against a real Postgres
// built from the migrations, with the site's own sign-in flow (signin/flow.js) and the JEVs gate's own code
// (supabase/functions/jevs/gate.mjs), as test/code-signin.test.js runs them. Before the rotation everyone is under key 1;
// after it the site and the gate hold keys 2 and 1; nobody is locked out, and each member moves to key 2 at their next
// sign-in. Needs TEST_DATABASE_URL.
'use strict';


const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const postgres = require('postgres');
const db = require('../db');
const { make } = require('../signin/flow');
const { migrate } = require('../scripts/migrate');
const { trustSystem } = require('./helpers');
const BK = require('./helpers/browser-key');

const SERVER = process.env.TEST_DATABASE_URL;
const ORIGIN = 'https://dayonegreat.com';
// The gate's hash key is the Vault value dog_fingerprint_key_1; the site gets the same bytes from the broker as
// FINGERPRINT_KEY_1 (route B). The same stand-in here for both.
const GATE_KEY = 'f'.repeat(40);
const GATE_KEY_2 = 'e'.repeat(96);
const K1 = { version: 1, key: Buffer.from(GATE_KEY, 'utf8') };
const K2 = { version: 2, key: Buffer.from(GATE_KEY_2, 'utf8') };
// Key files (Aaron, Oct 28) as the browser sends them: the SHA-256 of the file, never the file.
const sha = (x) => crypto.createHash('sha256').update(x).digest('hex');
const FILE_A = sha('an original photo nobody else has'), FILE_B = sha('another private file');

// ---- Fake requests, responses and a browser's cookie jar (as in test/signin.test.js) ----
function req(method, url, { cookie = '', origin = ORIGIN, body, ip = '203.0.113.9', country } = {}) {
  const headers = { host: 'dayonegreat.com', cookie, 'x-vercel-forwarded-for': ip, 'sec-fetch-site': 'same-origin' };
  if (origin) headers.origin = origin;
  if (country) headers['x-vercel-ip-country'] = country;
  headers['content-type'] = 'application/x-www-form-urlencoded';
  return { method, url, headers, body: new URLSearchParams(body || {}).toString(), query: {} };
}
function res() {
  const r = { statusCode: 200, headers: {}, body: '', headersSent: false };
  r.setHeader = (k, v) => { r.headers[k.toLowerCase()] = v; };
  r.getHeader = (k) => r.headers[k.toLowerCase()];
  r.end = (b) => { r.body = b || ''; r.headersSent = true; };
  return r;
}
function jar() {
  const j = {};
  return {
    take(r) {
      for (const sc of [].concat(r.getHeader('Set-Cookie') || [])) {
        const pair = sc.split(';')[0];
        const name = pair.slice(0, pair.indexOf('=')), value = pair.slice(pair.indexOf('=') + 1);
        assert.ok(name.startsWith('__Host-') && /HttpOnly/.test(sc) && /Secure/.test(sc) && /SameSite=Lax/.test(sc), name);
        if (/Max-Age=0/.test(sc) || !value) delete j[name]; else j[name] = value;
      }
      return r;
    },
    header() { return Object.entries(j).map(([k, v]) => k + '=' + v).join('; '); },
    get(name) { return j[name]; }
  };
}
const rotation = require('../signin/rotation');
const ROOT = path.join(__dirname, '..');
const DAY = 86400e3;
const ymd = (ms) => new Date(ms).toISOString().slice(0, 10);

test('FR1: the broker sends newer fingerprint keys whenever Vault holds them, and their end date only beside one', async () => {
  const core = await import('../supabase/functions/dog-keys/core.mjs');
  const base = { dog_web_password: 'p'.repeat(64), dog_session_secret: 's'.repeat(44), dog_ip_hash_key: 'i'.repeat(44), dog_fingerprint_key_1: 'f'.repeat(44) };
  assert.ok(!('FINGERPRINT_KEY_2' in core.shape(base).keys), 'the normal state: key 1 only');
  const rot = core.shape({ ...base, dog_fingerprint_key_2: 'g'.repeat(96), dog_fingerprint_rotation_ends: '2027-01-15' });
  assert.strictEqual(Buffer.from(rot.keys.FINGERPRINT_KEY_2, 'base64').toString(), 'g'.repeat(96));
  assert.strictEqual(rot.keys.FINGERPRINT_ROTATION_ENDS, '2027-01-15');
  assert.ok(!('FINGERPRINT_ROTATION_ENDS' in core.shape({ ...base, dog_fingerprint_rotation_ends: '2027-01-15' }).keys), 'an end date alone is sent with nothing');
  assert.ok(!('FINGERPRINT_KEY_2' in core.shape({ ...base, dog_fingerprint_key_2: 'short' }).keys), 'a weak key is never sent');
  assert.ok(!('FINGERPRINT_ROTATION_ENDS' in core.shape({ ...base, dog_fingerprint_key_2: 'g'.repeat(96), dog_fingerprint_rotation_ends: 'soon' }).keys));
  assert.ok('FINGERPRINT_KEY_2' in core.shape({ ...base, dog_fingerprint_key_2: 'g'.repeat(96) }).keys, 'after the overlap the key stays');
});

test('FR2: the site\'s overlap state: the previous key\'s hashes are sent until the end date plus 2 hours, never with a bad or far date', () => {
  const k = Buffer.alloc(32, 7).toString('base64');
  const now = Date.parse('2027-01-10T12:00:00Z');
  const env = (ends) => ({ FINGERPRINT_KEY_1: k, FINGERPRINT_KEY_2: k, ...(ends === undefined ? {} : { FINGERPRINT_ROTATION_ENDS: ends }) });
  assert.strictEqual(rotation.fingerprintState(env(undefined), now), 'none', 'older keys with no end date only recognise people');
  assert.strictEqual(rotation.fingerprintState(env('2027-01-20'), now), 'overlap');
  assert.strictEqual(rotation.fingerprintPrevious(env('2027-01-20'), now), 1);
  assert.strictEqual(rotation.fingerprintPrevious(env('2027-01-10'), Date.parse('2027-01-10T01:00:00Z')), 1, 'overdue, inside the 2 hours');
  assert.strictEqual(rotation.fingerprintPrevious(env('2027-01-10'), Date.parse('2027-01-10T03:00:00Z')), null, 'past them');
  assert.strictEqual(rotation.fingerprintState(env('2027-03-30'), now), 'too_long');
  assert.strictEqual(rotation.fingerprintPrevious(env('2027-03-30'), now), null);
  assert.strictEqual(rotation.fingerprintState(env('2027-02-30'), now), 'no_end_date');
  assert.strictEqual(rotation.fingerprintState({ FINGERPRINT_KEY_1: k, FINGERPRINT_ROTATION_ENDS: '2027-01-20' }, now), 'none', 'one key: nothing to rotate');
  const r = rotation.report(env('2027-01-09'), now);
  assert.deepStrictEqual(r.FINGERPRINT_KEY, { state: 'overdue', current_version: 2, keys: 2 });
  assert.strictEqual(rotation.needsAttention(r), true, 'an overdue fingerprint rotation opens the uptime issue');
  assert.strictEqual(rotation.needsAttention(rotation.report(env('2027-01-20'), now)), false);
});

test('FR3: the gate reads every key from Vault again within a minute; the site counts the newer key\'s settings', () => {
  const ix = fs.readFileSync(path.join(ROOT, 'supabase/functions/jevs/index.ts'), 'utf8');
  assert.match(ix, /freshKeys\(keyCache, /);
  assert.match(ix, /"dog_fingerprint_key_1", "dog_fingerprint_key_2", "dog_fingerprint_key_3", "dog_fingerprint_key_4", "dog_fingerprint_key_5"/);
  assert.doesNotMatch(ix, /let hashKey: string \| null = null; \/\/ read once/, 'no longer cached for the life of the instance');
  assert.match(fs.readFileSync(path.join(ROOT, 'api/auth.js'), 'utf8'), /FINGERPRINT_ROTATION_ENDS\)\$\/;/, 'the end date changing rebuilds the sign-in flow');
});

test('FR3b (review of 4dd89d7, S4): a failed key refresh keeps the last good keys and never fails a request; it tries again in 10 seconds', async () => {
  const G2 = await import('../supabase/functions/jevs/gate.mjs');
  assert.strictEqual(G2.KEYS_MAX_AGE_MS, 60000);
  const k1 = { name: 'dog_fingerprint_key_1', k: 'a'.repeat(40) };
  const k2 = { name: 'dog_fingerprint_key_2', k: 'b'.repeat(40) };
  const cache = { keys: null, at: 0 };
  let reads = 0;
  await assert.rejects(G2.freshKeys(cache, async () => { reads++; throw new Error('vault down'); }, 0), /vault down/, 'with no good keys yet, the first read can fail');
  assert.deepStrictEqual((await G2.freshKeys(cache, async () => { reads++; return [k1, k2]; }, 1000)).map((k) => k.version), [2, 1]);
  assert.strictEqual(reads, 2);
  await G2.freshKeys(cache, async () => { reads++; return []; }, 30000);
  assert.strictEqual(reads, 2, 'a minute old before it reads again');
  const realWarn = console.warn; console.warn = () => {};
  try {
    const kept = await G2.freshKeys(cache, async () => { reads++; throw new Error('vault down'); }, 62000);
    assert.deepStrictEqual(kept.map((k) => k.version), [2, 1], 'the last good keys stay');
    const missing = await G2.freshKeys(cache, async () => { reads++; return [k2]; }, 80000);
    assert.deepStrictEqual(missing.map((k) => k.version), [2, 1], 'a read without key 1 is a failed refresh too');
    assert.strictEqual(reads, 4);
    await G2.freshKeys(cache, async () => { reads++; return [k1]; }, 85000);
    assert.strictEqual(reads, 4, 'no read again within 10 seconds of a failure');
    assert.deepStrictEqual((await G2.freshKeys(cache, async () => { reads++; return [k1]; }, 91000)).map((k) => k.version), [1]);
  } finally { console.warn = realWarn; }
});

if (!SERVER) {
  if (process.env.CI) test('fingerprint rotation tests need TEST_DATABASE_URL in CI', () => assert.fail('TEST_DATABASE_URL is not set'));
  else test('fingerprint rotation against a database', { skip: 'set TEST_DATABASE_URL to a Postgres server to run them' }, () => {});
} else {
  const NAME = 'dog_fprot_' + crypto.randomBytes(4).toString('hex');
  const WEB = NAME + '_web';
  const PW = crypto.randomBytes(18).toString('base64url');
  const at = (d, user, password) => { const u = new URL(SERVER); u.pathname = '/' + d; if (user) { u.username = user; u.password = password; } return u.toString(); };
  let server, su, web, G, sessionKey, ipKey;
  let n = 0;
  const flows = {};

  test.before(async () => {
    G = await import('../supabase/functions/jevs/gate.mjs');
    server = postgres(SERVER, { max: 1, ssl: false, onnotice: () => {} });
    await server.unsafe('create database ' + NAME);
    su = postgres(at(NAME), { max: 2, ssl: false, prepare: false, onnotice: () => {} });
    await migrate(su);
    await su.unsafe(`create role ${WEB} login noinherit password '${PW}'; grant dog_app to ${WEB}`);
    web = db.connect(at(NAME, WEB, PW), { ssl: false, max: 3 });
    await trustSystem(su);
    sessionKey = crypto.randomBytes(32).toString('base64');
    ipKey = crypto.randomBytes(32);
    const mk = (keys, ends) => make({ config: { ready: true, sessionKey, ipKey, fingerprintKeys: keys, fingerprintEnds: ends, github: null, x: null },
      run: (ctx, fn) => db.tx(web, ctx, fn), providers: {}, sendEmail: null });
    flows.before = mk([K1], null); // a site instance before the rotation, or one that hasn't had key 2 yet
    flows.overlap = mk([K2, K1], ymd(Date.now() + 14 * DAY));
    flows.after = mk([K2, K1], ymd(Date.now() - 2 * DAY)); // past the end date and its 2 hours
  });
  test.after(async () => {
    for (const x of [web, su]) if (x) await x.end({ timeout: 5 });
    if (server) {
      await server.unsafe(`drop database if exists ${NAME} with (force)`);
      await server.unsafe(`drop role if exists ${WEB}`);
      await server.end({ timeout: 5 });
    }
  });

  let ipN = 0;
  const ip = () => { ipN += 1; return '198.51.' + Math.floor(ipN / 250) + '.' + (ipN % 250); };
  const parsed = (r) => { const o = JSON.parse(r.body); delete o.key_id; return o; };
  const challenge = async (flow) => {
    const r = res(); await flow.challenge(req('POST', '/auth/challenge', { ip: ip() }), r);
    return JSON.parse(r.body).challenge;
  };
  // Lane 1: a code for the username, posted by the GitHub account to a gate holding gateKeys, then the PIN.
  async function codeSignIn(flow, gateKeys, id, login, file = FILE_A) {
    const b = jar();
    const where = ip();
    const r = res(); await flow.codeStart(req('POST', '/auth/code/start', { cookie: b.header(), body: { login, file }, ip: where }), r); b.take(r);
    const code = JSON.parse(r.body).code;
    assert.ok(code, r.body);
    n += 1;
    const g = await G.handle(su, { event: 'discussion_comment', action: 'created', mode: 'enforce', discussion: 1,
      post: { node_id: 'DC_fr_' + n, thread_node_id: 'fr' + n, body: code, created_at: new Date().toISOString() },
      author: { id, login, type: 'User', created_at: '2015-01-01T00:00:00Z' } }, { keys: gateKeys.map((k) => ({ version: k.version, key: k.key.toString() })) });
    if (!g.signin.claimed) return { claimed: false };
    const r1 = res(); await flow.codeFinish(req('POST', '/auth/code/finish', { cookie: b.header(), ip: where }), r1); b.take(r1);
    const k = BK.make();
    const body = { pin: BK.PIN, pub: k.pub, label: BK.LABEL, ...BK.proof(k, await challenge(flow)) };
    const r2 = res(); await flow.codeFinish(req('POST', '/auth/code/finish', { cookie: b.header(), body, ip: where }), r2); b.take(r2);
    return { claimed: true, ...parsed(r2), member: await memberOf(b) };
  }
  // Lane 2: the username and key file with the PIN, from a new browser.
  async function keyFile(flow, login, file = FILE_A) {
    const b = jar();
    const k = BK.make();
    const body = { login, file, pin: BK.PIN, pub: k.pub, label: BK.LABEL, ...BK.proof(k, await challenge(flow)) };
    const r = res(); await flow.keyFileSignIn(req('POST', '/auth/key', { body, ip: ip() }), r); b.take(r);
    const out = parsed(r);
    return out.signed_in ? { ...out, member: await memberOf(b) } : out;
  }
  async function memberOf(b) {
    const r = res(); await flows.overlap.me(req('GET', '/auth/me', { cookie: b.header() }), r);
    return JSON.parse(r.body).member_id;
  }
  const fp = (key, id) => crypto.createHmac('sha256', key.key).update('github:' + id).digest('hex');
  const rowOf = async (member) => (await su`select key_version, login_hash_2 is not null as second, fp_version from app.file_keys where member_id = ${member}`)[0];
  const identityOf = async (member) => (await su`select key_version, fingerprint from app.identities where member_id = ${member} and provider = 'github'`)[0];

  test('FR4: the rotation migration makes key 2 inside the database, refuses a second rotation and a sixth key, and ending it never deletes a key', async () => {
    await assert.rejects(su`select keyops.fingerprint_key_rotate(14)`, /no vault/);
    await su.unsafe(`create schema vault;
      create table vault.secrets (id uuid primary key default gen_random_uuid(), name text unique, secret text, description text);
      create view vault.decrypted_secrets as select id, name, secret as decrypted_secret from vault.secrets;
      create function vault.create_secret(v text, n text, d text) returns uuid language sql as $$ insert into vault.secrets (name, secret, description) values (n, v, d) returning id $$;
      create function vault.update_secret(i uuid, v text) returns void language sql as $$ update vault.secrets set secret = v where id = i $$;
      insert into vault.secrets (name, secret) values ('dog_fingerprint_key_1', '${GATE_KEY}');`);
    await assert.rejects(su`select keyops.fingerprint_key_rotate(31)`, /1 to 30 days/);
    assert.strictEqual((await su`select keyops.fingerprint_key_rotate(14) as v`)[0].v, 2);
    const v = Object.fromEntries((await su`select name, decrypted_secret as v from vault.decrypted_secrets`).map((r) => [r.name, r.v]));
    assert.match(v.dog_fingerprint_key_2, /^[0-9a-f]{96}$/, 'a new key, made in the database');
    assert.strictEqual(v.dog_fingerprint_key_1, GATE_KEY, 'key 1 is kept');
    assert.strictEqual(v.dog_fingerprint_rotation_ends, ymd(Date.now() + 14 * DAY));
    await assert.rejects(su`select keyops.fingerprint_key_rotate(14)`, /already under way/);
    assert.strictEqual((await su`select keyops.fingerprint_key_rotation_end() as n`)[0].n, 1);
    assert.strictEqual((await su`select count(*)::int as n from vault.secrets where name like 'dog_fingerprint_key_%'`)[0].n, 2, 'ending removes only the date');
    await su.unsafe(`insert into vault.secrets (name, secret) values ('dog_fingerprint_key_3', 'x'), ('dog_fingerprint_key_4', 'x'), ('dog_fingerprint_key_5', 'x')`);
    await assert.rejects(su`select keyops.fingerprint_key_rotate(14)`, /at most five/);
    await su.unsafe(`drop schema vault cascade`);
  });

  test('FR5: before, during and after the overlap nobody is locked out, and each member moves to key 2 at their next sign-in', async () => {
    // Before: Ada and Cy sign in by code under key 1 alone (as everyone today).
    const ada = await codeSignIn(flows.before, [K1], 51001, 'ada');
    const cy = await codeSignIn(flows.before, [K1], 51003, 'cy', FILE_B);
    assert.strictEqual(ada.signed_in, true); assert.strictEqual(cy.signed_in, true);
    assert.deepStrictEqual(await rowOf(ada.member), { key_version: 1, second: false, fp_version: 1 });

    // During: Ada's key file from before still signs her in; her row keeps both keys' hashes and moves to key 2.
    const a2 = await keyFile(flows.overlap, 'ada');
    assert.strictEqual(a2.signed_in, true, JSON.stringify(a2));
    assert.strictEqual(a2.member, ada.member, 'the same account');
    assert.deepStrictEqual(await rowOf(ada.member), { key_version: 2, second: true, fp_version: 1 });
    // A site instance that hasn't had key 2 yet still signs her in, and never moves her back.
    const a3 = await keyFile(flows.before, 'ada');
    assert.strictEqual(a3.signed_in, true, JSON.stringify(a3));
    assert.strictEqual((await rowOf(ada.member)).key_version, 2);
    // A wrong file is still wrong, under either key.
    assert.match((await keyFile(flows.overlap, 'ada', FILE_B)).error, /don\u2019t match/);

    // During: a new member's code is made with key 2; the gate holds both and claims it; the account is under key 2.
    const bo = await codeSignIn(flows.overlap, [K2, K1], 51002, 'bo');
    assert.strictEqual(bo.signed_in, true);
    assert.deepStrictEqual(await identityOf(bo.member), { key_version: 2, fingerprint: fp(K2, 51002) });
    // A gate still on key 1 alone can't claim a key-2 code (why the gate reads Vault within a minute, before the site).
    assert.strictEqual((await codeSignIn(flows.overlap, [K1], 51002, 'bo')).claimed, false);

    // Ada's next code sign-in finds her under key 1 and moves her account to key 2.
    const a4 = await codeSignIn(flows.overlap, [K2, K1], 51001, 'ada');
    assert.strictEqual(a4.member, ada.member);
    assert.deepStrictEqual(await identityOf(ada.member), { key_version: 2, fingerprint: fp(K2, 51001) });
    assert.deepStrictEqual(await rowOf(ada.member), { key_version: 2, second: true, fp_version: 2 });
    // Her browser key (lane 3) keeps the account's own key version.

    // After: Cy never signed in during the overlap. His old key file no longer matches (it was under key 1 only)...
    assert.match((await keyFile(flows.after, 'cy', FILE_B)).error, /don\u2019t match/);
    // ...but he is not locked out: a new code finds his account under key 1, moves it, and stores his key file again.
    const c2 = await codeSignIn(flows.after, [K2, K1], 51003, 'cy', FILE_B);
    assert.strictEqual(c2.member, cy.member, 'the same account, not a new one');
    assert.strictEqual((await identityOf(cy.member)).key_version, 2);
    assert.strictEqual((await keyFile(flows.after, 'cy', FILE_B)).member, cy.member, 'and his key file works again');
    assert.strictEqual((await su`select count(*)::int as n from app.members where display_name <> 'x'`)[0].n >= 3, true);
    assert.strictEqual((await su`select count(distinct member_id)::int as n from app.identities where provider = 'github'`)[0].n, 3, 'three people, three accounts');

    // A ban listed by GitHub ID still finds a member whose account moved to key 2 (060's data stays valid).
    const bans = await G.handle(su, { event: 'bans', bans: [51002] }, { keys: [K2, K1].map((k) => ({ version: k.version, key: k.key.toString() })) });
    assert.strictEqual(bans.bans.banned, 1);
    assert.strictEqual((await su`select status from app.members where id = ${bo.member}`)[0].status, 'banned');

    // How far the rotation has got, as /api/ready reads it (counts only).
    const [{ s }] = await db.tx(web, { actor: 'anon' }, (t) => t`select app.fingerprint_key_counts() as s`);
    assert.deepStrictEqual(s.github_methods, { 2: 3 });
  });

  test('FR6: the old calls still answer the same for key 1 (a site instance from before 109, and 023\'s rows)', async () => {
    const r = await db.tx(web, { actor: 'anon' }, (t) => t`select status from app.file_sign_in_pin(${'0'.repeat(64)}, ${'1'.repeat(64)}, 'x', ${'2'.repeat(64)},
      30, null, '123456', ${Buffer.alloc(65)}, 'Chrome on Mac', 'c', 'https://dayonegreat.com', ${Buffer.alloc(64)}, null)`);
    assert.strictEqual(r[0].status, 'bad_proof', 'the 13-argument call reaches the same checks');
    await db.tx(web, { actor: 'anon' }, (t) => t`select app.code_issue(${'a'.repeat(64)}, ${'b'.repeat(64)}, ${'c'.repeat(64)}, ${'d'.repeat(64)})`);
    assert.strictEqual((await su`select key_version from app.code_signins where code_hash = ${'a'.repeat(64)}`)[0].key_version, 1);
    await assert.rejects(db.tx(web, { actor: 'anon' }, (t) => t`select app.code_issue(${'e'.repeat(64)}, ${'b'.repeat(64)}, ${'c'.repeat(64)}, ${'d'.repeat(64)},
      1::smallint, ${'f'.repeat(64)}, ${'9'.repeat(64)}, 2::smallint)`), /bad code request/, 'a previous key must be older than the current one');
  });

  // 110 (Aaron, Oct 30: "we need to know that 99.8% of people can login correctly"): every answer above was counted.
  test('FR7: each sign-in try is counted by its outcome, counts only, and the rate carries its 95% lower bound', async () => {
    const [{ r }] = await db.tx(web, { actor: 'anon' }, (t) => t`select app.signin_rate(30) as r`);
    // FR5's codes: six made, five claimed by the gate (one went to a gate without key 2), five signed in.
    assert.deepStrictEqual([r.code.steps.started, r.code.steps.issued, r.code.steps.claimed, r.code.finished], [6, 6, 5, 5]);
    assert.strictEqual(r.code.stopped_before_posting, 1);
    assert.strictEqual(r.code.rate, 0.8333);
    // Its key files: five tries, three signed in, two whose file didn't match.
    assert.deepStrictEqual({ s: r.key_file.started, f: r.key_file.finished, m: r.key_file.steps.no_match }, { s: 5, f: 3, m: 2 });
    assert.ok(r.all.lower_95 < r.all.rate && r.all.lower_95 > 0, 'Wilson\'s lower bound sits under the rate');
    assert.strictEqual(r.attempts_needed_with_no_failure, 1917);
    const [{ w }] = await su`select app.signin_wilson(1917, 1917) >= 0.998 as w`;
    assert.strictEqual(w, true, '1,917 in a row with no failure is the fewest that shows 99.8%');
    assert.strictEqual((await su`select app.signin_wilson(1500, 1500) >= 0.998 as w`)[0].w, false, '1,500 is not enough at 95%');
    // The row's own random ID is left out: "ada" is valid hex, so a UUID could match the name check by chance (flaked once, Dec 20).
    const dump = JSON.stringify((await su`select * from app.signin_steps`).map(({ id, ...rest }) => rest));
    assert.ok(!/ada|cy|51001|[0-9a-f]{64}/.test(dump), 'no name, ID or hash is kept: day, lane, step and a count');
    await assert.rejects(db.tx(web, { actor: 'anon' }, (t) => t`select app.signin_step('code', array['whatever'])`), /signin_steps_step_check/);
  });

  test('FR7b (review of 4dd89d7, minor a): requests turned away for their form alone are not counted, so they can\'t move the rate', async () => {
    const total = async () => Number((await su`select coalesce(sum(n), 0)::int as n from app.signin_steps`)[0].n);
    const before = await total();
    for (const login of ['not a username!', '', '-bad-']) {
      const r = res(); await flows.overlap.codeStart(req('POST', '/auth/code/start', { cookie: jar().header(), body: { login, file: FILE_A }, ip: ip() }), r);
      assert.notStrictEqual(r.statusCode, 500);
    }
    const r2 = res(); await flows.overlap.codeStart(req('POST', '/auth/code/start', { cookie: jar().header(), body: { login: 'ada' }, ip: ip() }), r2);
    assert.strictEqual(await total(), before, 'nothing counted: no started, no failure');
  });

  test('FR7c (review of 4dd89d7, minor c): the counts spread over 8 rows per day, lane and step, and the rate sums them', async () => {
    for (let i = 0; i < 40; i++) await db.tx(web, { actor: 'anon' }, (t) => t`select app.signin_step('browser', array['cancelled'])`);
    const rows = await su`select shard, n from app.signin_steps where lane = 'browser' and step = 'cancelled'`;
    assert.ok(rows.length > 1 && rows.every((r) => r.shard >= 0 && r.shard <= 7), 'more than one row');
    assert.strictEqual(rows.reduce((a, r) => a + r.n, 0), 40);
    const [{ r }] = await db.tx(web, { actor: 'anon' }, (t) => t`select app.signin_rate(30) as r`);
    assert.strictEqual(r.browser.steps.cancelled, 40);
  });

  test('FR8: the gate checks a GitHub post for our own agent keys: a live one hides the comment in enforce mode, tells its owner and alerts; an unknown one changes nothing', async () => {
    const key = 'dogk_' + crypto.randomBytes(32).toString('base64url');
    // An owner signed in, who makes the agent and its key as the site does for a member.
    const store = require('../db/signin');
    const sc = require('../signin/crypto');
    const tok = crypto.randomBytes(32).toString('hex');
    const o = await require('./helpers').asSignin(su)((t) => store.signIn(t, { provider: 'github', fingerprints: [sc.sha256hex('gh:key-owner')], keyVersion: 1,
      level: 1, displayName: 'Owner', sessionHash: sc.sha256hex(tok), sessionDays: 30 }));
    await require('./helpers').promote(su, o.memberId);
    const ctx = { actor: 'member', memberId: o.memberId, session: sc.sha256hex(tok), fresh: true };
    const [ag] = await db.tx(web, ctx, (t) => t`insert into app.agents (name) values ('Helper') returning id`);
    await db.tx(web, ctx, (t) => t`insert into app.agent_keys (agent_id, key_hash) values (${ag.id}, ${crypto.createHash('sha256').update(key).digest('hex')})`);
    const ask = (body, id) => G.handle(su, { event: 'discussion_comment', action: 'created', mode: 'enforce', discussion: 7,
      post: { node_id: 'DC_key_' + id, thread_node_id: 'tk' + id, body, created_at: new Date().toISOString() },
      author: { id: 61000 + id, login: 'poster' + id, type: 'User', created_at: '2015-01-01T00:00:00Z' } }, { keys: [{ version: 1, key: GATE_KEY }] });
    const g = await ask('my agent uses ' + key + ' to sign in', 1);
    assert.strictEqual(g.hide, true);
    assert.strictEqual(g.alert, true);
    assert.match(g.reply, /holds a live Day One Great agent key/);
    const notes = await su`select kind, member_id is null as admin from app.notices where subject_id = ${ag.id} order by kind`;
    assert.deepStrictEqual(notes.map((x) => [x.kind, x.admin]), [['agent_key_posted', false], ['alert', true]]);
    assert.strictEqual((await su`select revoked_at from app.agent_keys where agent_id = ${ag.id}`)[0].revoked_at, null, 'nothing is revoked: the owner decides');
    const again = await ask('again: ' + key, 2);
    assert.strictEqual(again.hide, true);
    assert.strictEqual((await su`select count(*)::int as n from app.notices where subject_id = ${ag.id}`)[0].n, 2, 'told once a day per key');
    const fake = await ask('docs example dogk_' + 'A'.repeat(43), 3);
    assert.strictEqual(fake.hide, false); assert.strictEqual(fake.alert, false);
    assert.strictEqual(fake.reply, null, 'a key nobody was given changes nothing');
    const shadow = await G.handle(su, { event: 'discussion_comment', action: 'created', mode: 'shadow', discussion: 7,
      post: { node_id: 'DC_key_4', thread_node_id: 'tk4', body: key, created_at: new Date().toISOString() },
      author: { id: 61004, login: 'poster4', type: 'User', created_at: '2015-01-01T00:00:00Z' } }, { keys: [{ version: 1, key: GATE_KEY }] });
    assert.strictEqual(shadow.hide, false, 'shadow mode hides nothing');
    assert.match(shadow.reply, /owner has been told/);
    // Review of 4dd89d7, S3: a key in a discussion's title alone is found too (a discussion can't be hidden: it alerts).
    const titled = await G.handle(su, { event: 'discussion', action: 'created', mode: 'enforce', discussion: 8,
      post: { node_id: 'D_key_5', title: 'key ' + key, body: 'see the title', created_at: new Date().toISOString() },
      author: { id: 61005, login: 'poster5', type: 'User', created_at: '2015-01-01T00:00:00Z' } }, { keys: [{ version: 1, key: GATE_KEY }] });
    assert.strictEqual(titled.alert, true);
    assert.strictEqual(titled.hide, false);
    assert.match(titled.reply, /owner has been told/);
  });

  test('FR9: the model spend per role a month: recorded calls at their price, Third and Second Look\'s answered calls at the stated price; administrators only', async () => {
    await su.begin(async (t) => {
      await t.unsafe('set local session_replication_role = replica'); // the rows' references aren't what this test is about
      await t`insert into app.oversight_calls (role, model, centi_cents) values ('exploit_researcher', 'mistral/ministral-14b', 10), ('exploit_researcher', 'mistral/ministral-14b', 10)`;
      await t`insert into app.tl_reviews (submission_id, model) values (gen_random_uuid(), 'mistral/ministral-14b'), (gen_random_uuid(), null)`;
    });
    const tok = crypto.randomBytes(32).toString('hex');
    const store = require('../db/signin');
    const sc = require('../signin/crypto');
    const a = await require('./helpers').asSignin(su)((t) => store.signIn(t, { provider: 'github', fingerprints: [sc.sha256hex('gh:spend-admin')], keyVersion: 1,
      level: 1, displayName: 'Admin', sessionHash: sc.sha256hex(tok), sessionDays: 30 }));
    await su.begin(async (t) => { await t.unsafe('set local role dog_owner'); await t.unsafe('update app.members set is_admin = false where is_admin'); await t.unsafe(`update app.members set is_admin = true where id = '${a.memberId}'`); });
    const ctx = { actor: 'admin', memberId: a.memberId, session: sc.sha256hex(tok), fresh: true };
    const [{ m }] = await db.tx(web, ctx, (t) => t`select app.model_spend(2) as m`);
    const month = new Date().toISOString().slice(0, 7);
    const row = (role) => m.months.find((x) => x.role === role && x.month === month);
    assert.deepStrictEqual([row('exploit_researcher').calls, row('exploit_researcher').cents, row('exploit_researcher').source], [2, 0.2, 'recorded']);
    assert.deepStrictEqual([row('third_look').calls, row('third_look').cents, row('third_look').source], [1, 0.22, 'estimated'], 'only answered calls, at 22 hundredths of a cent');
    assert.deepStrictEqual(m.prices.map((p) => [p.role, p.centi_cents]), [['second_look', 1], ['third_look', 22]]);
    await assert.rejects(db.tx(web, { actor: 'anon' }, (t) => t`select app.model_spend(2)`), /only an administrator/);
  });
}
