// Dec 18 audit (INCIDENT-RESPONSE.md 4.2): SESSION_SECRET and IP_HASH_KEY rotate with an overlap. The current key signs;
// the previous one (<NAME>_PREVIOUS) is accepted until KEY_ROTATION_ENDS plus 2 hours (Dec 18 review, finding 4), and not
// at all with no end date or one over 30 days ahead; late and refused uses alert. With no previous setting, nothing
// changes. No database: the flow-level test is in signin.test.js.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const rotation = require('../signin/rotation');
const config = require('../signin/config');
const jevs = require('../db/jevs');
const c = require('../signin/crypto');

const key = () => crypto.randomBytes(32).toString('base64');
const DAY = 86400000;
const END = '2027-01-15';
const T_END = Date.parse(END + 'T00:00:00Z');

test('KR1: each key\'s state: none without a previous key (or a weak one, or the same one); overlap, overdue, no_end_date', () => {
  const cur = key();
  assert.strictEqual(rotation.stateOf({ SESSION_SECRET: cur }, 'SESSION_SECRET'), 'none', 'absent');
  assert.strictEqual(rotation.stateOf({ SESSION_SECRET: cur, SESSION_SECRET_PREVIOUS: 'c2hvcnQ=' }, 'SESSION_SECRET'), 'none', 'too short to be a key');
  assert.strictEqual(rotation.stateOf({ SESSION_SECRET: cur, SESSION_SECRET_PREVIOUS: cur }, 'SESSION_SECRET'), 'none', 'the same key');
  const env = { IP_HASH_KEY: key(), IP_HASH_KEY_PREVIOUS: key(), KEY_ROTATION_ENDS: END };
  assert.strictEqual(rotation.stateOf(env, 'IP_HASH_KEY', T_END - DAY), 'overlap');
  assert.strictEqual(rotation.stateOf(env, 'IP_HASH_KEY', T_END), 'overdue');
  assert.strictEqual(rotation.stateOf(env, 'IP_HASH_KEY', T_END - 31 * DAY), 'too_long', 'over 30 days ahead');
  assert.strictEqual(rotation.stateOf(env, 'IP_HASH_KEY', T_END - 30 * DAY), 'overlap', 'exactly 30 days ahead');
  for (const bad of [undefined, '', '2027-02-30', '15/01/2027', '2027-01-15T00:00:00Z']) {
    assert.strictEqual(rotation.stateOf({ ...env, KEY_ROTATION_ENDS: bad }, 'IP_HASH_KEY', T_END - DAY), 'no_end_date', String(bad));
  }
});

test('KR2: a use is counted; past the end it warns at most once an hour per key, accepted for 2 hours, then refused', () => {
  rotation._reset();
  const lines = [];
  const log = (l) => lines.push(JSON.parse(l));
  const env = { SESSION_SECRET: key(), SESSION_SECRET_PREVIOUS: key(), KEY_ROTATION_ENDS: END };
  assert.strictEqual(rotation.used('SESSION_SECRET', env, { now: T_END - DAY, log }), true, 'in the overlap: accepted');
  assert.deepStrictEqual(lines, [], 'no warning in the overlap');
  assert.strictEqual(rotation.used('SESSION_SECRET', env, { now: T_END + 1, log }), true);
  assert.strictEqual(rotation.used('SESSION_SECRET', env, { now: T_END + 2, log }), true);
  assert.strictEqual(lines.length, 1, 'one warning within the hour');
  assert.deepStrictEqual([lines[0].alert, lines[0].key], ['key_rotation', 'SESSION_SECRET']);
  assert.ok(!JSON.stringify(lines).includes(env.SESSION_SECRET_PREVIOUS) && !JSON.stringify(lines).includes(env.SESSION_SECRET), 'never a value');
  assert.strictEqual(rotation.used('SESSION_SECRET', env, { now: T_END + 3600001, log }), true, 'still inside the 2 hours');
  assert.strictEqual(lines.length, 2, 'again after an hour');
  assert.strictEqual(rotation.used('IP_HASH_KEY', { IP_HASH_KEY_PREVIOUS: key() }, { now: 0, log }), false, 'no end date: refused');
  assert.deepStrictEqual([lines[2].state, lines[2].accepted], ['no_end_date', false]);
  const r = rotation.report(env, T_END + 1);
  assert.deepStrictEqual(r.SESSION_SECRET, { state: 'overdue', overlap_uses: 1, late_uses: 3, refused_uses: 0 });
  assert.deepStrictEqual(r.IP_HASH_KEY, { state: 'none', overlap_uses: 0, late_uses: 0, refused_uses: 1 });
  assert.strictEqual(rotation.used('NOT_A_KEY', env, { log }), false);
  assert.doesNotThrow(() => rotation.used('SESSION_SECRET', env, { now: T_END + 9e9, log: () => { throw new Error('log down'); } }), 'logging never stops a request');
  rotation._reset();
});

test('KR3: the report says states and counts only; the uptime monitor flags overdue, no end date and late uses, and passes otherwise', () => {
  rotation._reset();
  const none = rotation.report({ SESSION_SECRET: key(), IP_HASH_KEY: key(), FINGERPRINT_KEY_1: key() });
  // 109: and the fingerprint key's overlap: none, with key 1 alone.
  assert.deepStrictEqual(none, { SESSION_SECRET: { state: 'none', overlap_uses: 0, late_uses: 0, refused_uses: 0 }, IP_HASH_KEY: { state: 'none', overlap_uses: 0, late_uses: 0, refused_uses: 0 },
    FINGERPRINT_KEY: { state: 'none', current_version: 1, keys: 1 } });
  assert.strictEqual(rotation.needsAttention(none), false);
  assert.strictEqual(rotation.needsAttention(undefined), false, 'an older deployment without the field passes');
  const prev = key();
  const overlap = rotation.report({ SESSION_SECRET: key(), SESSION_SECRET_PREVIOUS: prev, KEY_ROTATION_ENDS: END }, T_END - DAY);
  assert.ok(!JSON.stringify(overlap).includes(prev) && !JSON.stringify(overlap).includes(END), 'never a value or the date');
  assert.strictEqual(rotation.needsAttention(overlap), false);
  assert.strictEqual(rotation.needsAttention(rotation.report({ SESSION_SECRET: key(), SESSION_SECRET_PREVIOUS: prev, KEY_ROTATION_ENDS: END }, T_END)), true);
  assert.strictEqual(rotation.needsAttention(rotation.report({ IP_HASH_KEY: key(), IP_HASH_KEY_PREVIOUS: prev })), true);
  assert.strictEqual(rotation.needsAttention({ ...none, IP_HASH_KEY: { state: 'none', overlap_uses: 0, late_uses: 2 } }), true);
  assert.strictEqual(rotation.needsAttention({ ...none, IP_HASH_KEY: { state: 'none', overlap_uses: 0, late_uses: 0, refused_uses: 1 } }), true);
  assert.strictEqual(rotation.needsAttention(rotation.report({ SESSION_SECRET: key(), SESSION_SECRET_PREVIOUS: prev, KEY_ROTATION_ENDS: END }, T_END - 40 * DAY)), true, 'too_long alerts');
  // The uptime check: alerts (opens the issue) only; it reads /api/ready like the others, only while the site is open.
  const src = require('fs').readFileSync(require.resolve('../scripts/uptime.js'), 'utf8');
  assert.match(src, /name: 'Key rotation window', path: '\/api\/ready', when: \(ctx\) => ctx\.stage === 'public'/);
  assert.match(src, /needsAttention\(JSON\.parse\(t\)\.key_rotation\)/);
  assert.match(require('fs').readFileSync(require.resolve('../api/ready.js'), 'utf8'), /key_rotation: require\('\.\.\/signin\/rotation'\)\.report\(env\)/);
});

test('KR4: config: both keys, previous only, and absent', () => {
  const fp = key();
  const cur = key();
  const prev = key();
  const both = config.load({ SESSION_SECRET: cur, SESSION_SECRET_PREVIOUS: prev, IP_HASH_KEY: key(), FINGERPRINT_KEY_1: fp });
  assert.deepStrictEqual([both.ready, both.sessionKey, both.sessionKeyPrevious], [true, cur, prev], 'signs with the current key');
  const absent = config.load({ SESSION_SECRET: cur, IP_HASH_KEY: key(), FINGERPRINT_KEY_1: fp });
  assert.deepStrictEqual([absent.ready, absent.sessionKey, absent.sessionKeyPrevious], [true, cur, null], 'as before this change');
  const prevOnly = config.load({ SESSION_SECRET_PREVIOUS: prev, IP_HASH_KEY: key(), FINGERPRINT_KEY_1: fp });
  assert.deepStrictEqual([prevOnly.ready, prevOnly.sessionKey], [false, null], 'the previous key alone never signs');
});

// The resident cookie (the one long-lived value made with IP_HASH_KEY) through jevs.facts, as every route reads it.
function residentReq(tagKey) {
  const token = c.token(32);
  const tag = jevs.residentTag(Buffer.from(tagKey, 'base64'), c.sha256hex(token));
  return { headers: { cookie: '__Host-dog_session=' + token + '; ' + jevs.RESIDENT + '=' + tag, 'x-vercel-forwarded-for': '203.0.113.5' } };
}
function withEnv(over, fn) {
  const saved = {};
  for (const k of Object.keys(over)) { saved[k] = process.env[k]; if (over[k] === undefined) delete process.env[k]; else process.env[k] = over[k]; }
  try { return fn(); } finally { for (const k of Object.keys(saved)) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; } }
}

test('KR5: IP_HASH_KEY: a resident tag made with the current key counts; one made with the previous key counts while it is set (and is counted); without it, it does not', () => {
  rotation._reset();
  const cur = key();
  const prev = key();
  const ipKey = Buffer.from(cur, 'base64');
  const facts = (r, env) => withEnv(env, () => jevs.facts(r, ipKey).confirmed);
  // Both keys set.
  const soon = new Date(Date.now() + 10 * DAY).toISOString().slice(0, 10);
  const both = { IP_HASH_KEY: cur, IP_HASH_KEY_PREVIOUS: prev, KEY_ROTATION_ENDS: soon };
  assert.strictEqual(facts(residentReq(cur), both), true, 'current');
  assert.strictEqual(facts(residentReq(prev), both), true, 'previous, in the overlap');
  assert.strictEqual(rotation.report(both).IP_HASH_KEY.overlap_uses, 1);
  // Absent: only the current key's tags (as before this change).
  const absent = { IP_HASH_KEY: cur, IP_HASH_KEY_PREVIOUS: undefined, KEY_ROTATION_ENDS: undefined };
  assert.strictEqual(facts(residentReq(cur), absent), true);
  assert.strictEqual(facts(residentReq(prev), absent), false);
  // A key from elsewhere never pairs with the previous setting; nor does a forged tag.
  assert.strictEqual(withEnv(both, () => jevs.facts(residentReq(prev), crypto.randomBytes(32)).confirmed), false);
  assert.strictEqual(facts(residentReq(key()), both), false);
  // Past the end by more than 2 hours: refused (the person confirms again), counted.
  assert.strictEqual(facts(residentReq(prev), { ...both, KEY_ROTATION_ENDS: '2000-01-01' }), false);
  assert.strictEqual(rotation.report(both).IP_HASH_KEY.refused_uses, 1);
  rotation._reset();
});

test('KR6: a resident cookie that is not 64 hex characters is simply not a tag (a multibyte one used to throw)', () => {
  const ipKey = crypto.randomBytes(32);
  const token = c.token(32);
  for (const tag of ['\u00e9'.repeat(64), 'g'.repeat(64), 'A'.repeat(64)]) {
    const r = { headers: { cookie: '__Host-dog_session=' + token + '; ' + jevs.RESIDENT + '=' + tag, 'x-vercel-forwarded-for': '203.0.113.5' } };
    assert.doesNotThrow(() => jevs.facts(r, ipKey));
    assert.strictEqual(jevs.facts(r, ipKey).confirmed, false);
  }
});

test('KR7 (Dec 18 review, finding 4): the previous key is refused from KEY_ROTATION_ENDS plus 2 hours, and with an end over 30 days ahead; the current key always works', () => {
  rotation._reset();
  const env = { SESSION_SECRET: key(), SESSION_SECRET_PREVIOUS: key(), KEY_ROTATION_ENDS: END };
  const log = () => {};
  assert.strictEqual(rotation.accepts(env, 'SESSION_SECRET', T_END - DAY), true);
  assert.strictEqual(rotation.accepts(env, 'SESSION_SECRET', T_END + rotation.GRACE_MS - 1), true, 'inside the 2 hours');
  assert.strictEqual(rotation.accepts(env, 'SESSION_SECRET', T_END + rotation.GRACE_MS), false, 'from 2 hours past the end');
  assert.strictEqual(rotation.used('SESSION_SECRET', env, { now: T_END + 5 * DAY, log }), false, 'an old key forever was the finding');
  assert.strictEqual(rotation.accepts(env, 'SESSION_SECRET', T_END - 31 * DAY), false, 'a window over 30 days is no window');
  assert.strictEqual(rotation.accepts({ ...env, KEY_ROTATION_ENDS: undefined }, 'SESSION_SECRET', T_END), false, 'no end date');
  assert.strictEqual(rotation.accepts({ SESSION_SECRET: env.SESSION_SECRET }, 'SESSION_SECRET', T_END), false, 'nothing to accept without a previous key');
  // The region-cookie forgery the review described: a confirmation sealed with an old key no longer opens once its
  // window is over (signin/flow.js openSealed returns null; the flow test drives it through a sign-in).
  const src = require('fs').readFileSync(require.resolve('../signin/flow.js'), 'utf8');
  assert.match(src, /return rotation\.used\('SESSION_SECRET'\) \? old : null;/);
  rotation._reset();
});

test('KR8 (Dec 18 confirming review, B1): a rotation reaches a warm instance: the cached sign-in flow is rebuilt with the new keys, and the previous key is refused there after ENDS plus 2 hours', () => {
  rotation._reset();
  const auth = require('../api/auth');
  auth._reset();
  const made = [];
  const makeFlow = (deps) => { made.push(deps.config); return { config: deps.config }; };
  const fp = key();
  const k1 = key();
  const k2 = key();
  const env = { SESSION_SECRET: k1, IP_HASH_KEY: key(), FINGERPRINT_KEY_1: fp };
  const get = () => auth._get({ env, configured: () => true, makeFlow });
  const f1 = get();
  assert.strictEqual(get(), f1, 'kept while nothing changes');
  assert.strictEqual(made.length, 1);
  // The broker's refresh rotates the keys in process.env under the same warm instance.
  Object.assign(env, { SESSION_SECRET: k2, SESSION_SECRET_PREVIOUS: k1, KEY_ROTATION_ENDS: END });
  const f2 = get();
  assert.notStrictEqual(f2, f1, 'rebuilt');
  assert.deepStrictEqual([f2.config.sessionKey, f2.config.sessionKeyPrevious], [k2, k1], 'seals with the new key, opens with the old');
  // A value sealed with the old key opens under the rebuilt flow only inside the window.
  const sealed = c.seal(c.subkey(k1, 'region confirmation'), 'yes');
  const open = (now) => {
    const old = c.open(c.subkey(f2.config.sessionKeyPrevious, 'region confirmation'), sealed);
    return old !== null && rotation.used('SESSION_SECRET', env, { now, log: () => {} }) ? old : null;
  };
  assert.strictEqual(open(T_END - DAY), 'yes');
  assert.strictEqual(open(T_END + rotation.GRACE_MS), null, 'refused after ENDS plus 2 hours on the same instance');
  // The end of the rotation reaches it too.
  delete env.SESSION_SECRET_PREVIOUS; delete env.KEY_ROTATION_ENDS;
  assert.strictEqual(get().config.sessionKeyPrevious, null);
  // Off is never kept: with no database yet the flow is off, and it comes on at the next request once there is one.
  auth._reset();
  assert.strictEqual(auth._get({ env, configured: () => false, makeFlow }), null);
  assert.ok(auth._get({ env, configured: () => true, makeFlow }));
  auth._reset();
  rotation._reset();
});

test('KR9 (Dec 18 third review, fix 1): a resident tag reissued 10 days past the end is counted as a late use, and alerts', () => {
  rotation._reset();
  const cur = key();
  const prev = key();
  const ipKey = Buffer.from(cur, 'base64');
  const token = c.token(32);
  const req = { headers: { cookie: '__Host-dog_session=' + token + '; ' + jevs.RESIDENT + '=' + jevs.residentTag(Buffer.from(prev, 'base64'), c.sha256hex(token)) } };
  const env = { IP_HASH_KEY: cur, IP_HASH_KEY_PREVIOUS: prev, KEY_ROTATION_ENDS: END };
  const lines = [];
  const realWarn = console.warn;
  console.warn = (l) => lines.push(JSON.parse(l));
  try {
    assert.ok(jevs.residentRetag(req, ipKey, env, T_END + 10 * DAY), 'reissued');
  } finally { console.warn = realWarn; }
  assert.strictEqual(rotation.report(env, T_END + 10 * DAY).IP_HASH_KEY.late_uses, 1);
  assert.deepStrictEqual([lines.length, lines[0] && lines[0].key, lines[0] && lines[0].accepted], [1, 'IP_HASH_KEY', true], 'one alert line');
  assert.strictEqual(jevs.residentRetag(req, ipKey, env, T_END + 31 * DAY), null, 'past its window: not reissued');
  assert.strictEqual(rotation.report(env).IP_HASH_KEY.refused_uses, 1);
  rotation._reset();
});
