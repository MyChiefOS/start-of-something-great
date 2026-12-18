// Dec 18 review, finding 1: a key rotation under route B. Migration 106's keyops.site_key_rotate moves a key to
// <name>_previous and makes a new one inside the database (a stand-in Vault here, with Supabase's function names); the
// key broker then sends the previous keys and the end date (dog-keys/core.mjs), and the site takes them in and drops
// them when the broker stops sending them (db/sitekeys.js). Nobody handles a key.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const postgres = require('postgres');

test('the broker sends a rotation\'s previous keys only beside a well-formed end date, and never asks it to be there', async () => {
  const core = await import('../supabase/functions/dog-keys/core.mjs');
  const base = { dog_web_password: 'p'.repeat(64), dog_session_secret: 's'.repeat(44), dog_ip_hash_key: 'i'.repeat(44), dog_fingerprint_key_1: 'f'.repeat(44) };
  assert.deepStrictEqual(Object.keys(core.shape(base).keys).sort(), ['FINGERPRINT_KEY_1', 'IP_HASH_KEY', 'SESSION_SECRET'], 'the normal state: as before');
  const rot = core.shape({ ...base, dog_session_secret_previous: 'o'.repeat(44), dog_key_rotation_ends: '2027-01-15' });
  assert.deepStrictEqual(Object.keys(rot.keys).sort(), ['FINGERPRINT_KEY_1', 'IP_HASH_KEY', 'KEY_ROTATION_ENDS', 'SESSION_SECRET', 'SESSION_SECRET_PREVIOUS']);
  assert.strictEqual(Buffer.from(rot.keys.SESSION_SECRET_PREVIOUS, 'base64').toString(), 'o'.repeat(44));
  assert.strictEqual(rot.keys.KEY_ROTATION_ENDS, '2027-01-15');
  for (const ends of [undefined, 'soon', '2027-1-15']) {
    assert.ok(!('SESSION_SECRET_PREVIOUS' in core.shape({ ...base, dog_session_secret_previous: 'o'.repeat(44), dog_key_rotation_ends: ends }).keys), String(ends));
  }
  assert.ok(!('KEY_ROTATION_ENDS' in core.shape({ ...base, dog_key_rotation_ends: '2027-01-15' }).keys), 'an end date alone is sent with nothing');
  assert.ok(!('IP_HASH_KEY_PREVIOUS' in core.shape({ ...base, dog_ip_hash_key_previous: 'short', dog_key_rotation_ends: '2027-01-15' }).keys), 'a weak previous key is not sent');
  let asked;
  await core.read((strings, names) => { asked = names; return Promise.resolve([]); });
  assert.deepStrictEqual(asked.slice().sort(), ['dog_fingerprint_key_1', 'dog_fingerprint_key_2', 'dog_fingerprint_key_3', 'dog_fingerprint_key_4', 'dog_fingerprint_key_5', 'dog_fingerprint_rotation_ends', 'dog_ip_hash_key', 'dog_ip_hash_key_previous', 'dog_key_rotation_ends', 'dog_session_secret', 'dog_session_secret_previous', 'dog_web_password']);
});

test('the site takes a rotation\'s settings from the broker when they appear, and drops them when they go; Vercel\'s own are never touched', async () => {
  const sk = require('../db/sitekeys');
  sk._reset();
  const db = { ok: true, database: { user: 'dog_web.ref', password: 'p'.repeat(36), hosts: ['aws-0-us-east-1.pooler.supabase.com'], port: 6543, database: 'postgres' } };
  let keys = { SESSION_SECRET: 'bmV3', IP_HASH_KEY: 'aXA=', FINGERPRINT_KEY_1: 'ZnA=' };
  const fetchImpl = async () => ({ status: 200, json: async () => ({ ...db, keys }) });
  const tok = () => ({ headers: { 'x-vercel-oidc-token': 'header.' + 'x'.repeat(40) + '.good' } });
  const env = {};
  const pub = () => 'public';
  const realNow = Date.now;
  let shift = 0;
  const later = async () => { shift += 11 * 60_000; Date.now = () => realNow() + shift; try { await sk.ensure(tok(), { fetchImpl, env, stage: pub }); } finally { Date.now = realNow; } };
  try {
    await sk.ensure(tok(), { fetchImpl, env, stage: pub });
    assert.strictEqual(env.SESSION_SECRET_PREVIOUS, undefined);
    keys = { ...keys, SESSION_SECRET: 'bmV3ZXI=', SESSION_SECRET_PREVIOUS: 'bmV3', KEY_ROTATION_ENDS: '2027-01-15' };
    await later();
    assert.deepStrictEqual([env.SESSION_SECRET, env.SESSION_SECRET_PREVIOUS, env.KEY_ROTATION_ENDS], ['bmV3ZXI=', 'bmV3', '2027-01-15'], 'the rotation reaches a running site');
    keys = { SESSION_SECRET: 'bmV3ZXI=', IP_HASH_KEY: 'aXA=', FINGERPRINT_KEY_1: 'ZnA=' };
    await later();
    assert.deepStrictEqual([env.SESSION_SECRET_PREVIOUS, env.KEY_ROTATION_ENDS], [undefined, undefined], 'its end reaches it too');
    // One source, never mixed (the confirming review, minor c): a previous key set in Vercel means Vercel's rotation
    // settings are used and none of the broker's, even an end date Vercel lacks.
    env.IP_HASH_KEY_PREVIOUS = 'dmVyY2Vs';
    keys = { ...keys, SESSION_SECRET_PREVIOUS: 'bmV3', KEY_ROTATION_ENDS: '2027-01-15' };
    await later();
    assert.deepStrictEqual([env.IP_HASH_KEY_PREVIOUS, env.SESSION_SECRET_PREVIOUS, env.KEY_ROTATION_ENDS], ['dmVyY2Vs', undefined, undefined], 'Vercel\'s only');
    // Vercel's gone: the broker's three, together.
    delete env.IP_HASH_KEY_PREVIOUS;
    await later();
    assert.deepStrictEqual([env.IP_HASH_KEY_PREVIOUS, env.SESSION_SECRET_PREVIOUS, env.KEY_ROTATION_ENDS], [undefined, 'bmV3', '2027-01-15'], 'the broker\'s only');
  } finally { Date.now = realNow; sk._reset(); }
});

const SERVER = process.env.TEST_DATABASE_URL;
if (!SERVER) {
  if (process.env.CI) test('the rotation migration tests need TEST_DATABASE_URL in CI', () => assert.fail('TEST_DATABASE_URL is not set'));
  else test('the rotation migration against a database', { skip: 'set TEST_DATABASE_URL to a Postgres server to run them' }, () => {});
  return;
}
const { migrate } = require('../scripts/migrate');
const NAME = 'dog_kr_' + crypto.randomBytes(4).toString('hex');
const at = (d) => { const u = new URL(SERVER); u.pathname = '/' + d; return u.toString(); };
let server, su;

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

const vaultValue = async (name) => (await su`select decrypted_secret as v from vault.decrypted_secrets where name = ${name}`)[0]?.v;

test('106: without a Vault nothing happens; with one, a rotation moves the key to previous, makes a new one and an end date; capped at 30 days; one at a time; ended cleanly; no site role may run it', async () => {
  await assert.rejects(su`select keyops.site_key_rotate(array['session_secret'], 14)`, /no vault/);
  // A stand-in Vault with Supabase's names (vault.secrets, decrypted_secrets, create_secret, update_secret).
  await su.unsafe(`create schema vault;
    create table vault.secrets (id uuid primary key default gen_random_uuid(), name text unique, secret text, description text);
    create view vault.decrypted_secrets as select id, name, secret as decrypted_secret from vault.secrets;
    create function vault.create_secret(v text, n text, d text) returns uuid language sql as $$ insert into vault.secrets (name, secret, description) values (n, v, d) returning id $$;
    create function vault.update_secret(i uuid, v text) returns void language sql as $$ update vault.secrets set secret = v where id = i $$;
    insert into vault.secrets (name, secret) values ('dog_session_secret', '${'s'.repeat(44)}'), ('dog_ip_hash_key', '${'i'.repeat(44)}');`);
  for (const [keys, days, err] of [[['session_secret'], 31, /1 to 30 days/], [['session_secret'], 0, /1 to 30 days/], [['fingerprint_key_1'], 14, /keys must be/], [[], 14, /keys must be/]]) {
    await assert.rejects(su`select keyops.site_key_rotate(${keys}::text[], ${days})`, err);
  }
  const [{ ends }] = await su`select keyops.site_key_rotate(array['session_secret'], 14) as ends`;
  const want = new Date(Date.now() + 14 * 86400000).toISOString().slice(0, 10);
  assert.ok([want, new Date(Date.now() + 13 * 86400000).toISOString().slice(0, 10)].includes(ends), ends);
  assert.strictEqual(await vaultValue('dog_session_secret_previous'), 's'.repeat(44), 'the old key is kept as previous');
  const fresh = await vaultValue('dog_session_secret');
  assert.match(fresh, /^[0-9a-f]{96}$/, 'a new key made in the database');
  assert.strictEqual(await vaultValue('dog_ip_hash_key'), 'i'.repeat(44), 'a key not named is untouched');
  assert.strictEqual(await vaultValue('dog_key_rotation_ends'), ends);
  await assert.rejects(su`select keyops.site_key_rotate(array['ip_hash_key'], 7)`, /already under way/, 'a previous key is never overwritten mid-rotation');
  // What the broker would send now.
  const core = await import('../supabase/functions/dog-keys/core.mjs');
  const all = Object.fromEntries((await su`select name, decrypted_secret as v from vault.decrypted_secrets`).map((r) => [r.name, r.v]));
  const out = core.shape({ ...all, dog_web_password: 'p'.repeat(64), dog_fingerprint_key_1: 'f'.repeat(44) });
  assert.deepStrictEqual([Buffer.from(out.keys.SESSION_SECRET_PREVIOUS, 'base64').toString(), out.keys.KEY_ROTATION_ENDS], ['s'.repeat(44), ends]);
  assert.strictEqual((await su`select keyops.site_key_rotation_end() as n`)[0].n, 2);
  assert.strictEqual(await vaultValue('dog_session_secret_previous'), undefined);
  assert.strictEqual(await vaultValue('dog_session_secret'), fresh, 'ending keeps the new key');
  for (const role of ['dog_app', 'dog_owner', 'dog_signin']) {
    const [{ ok }] = await su`select has_function_privilege(${role}, 'keyops.site_key_rotate(text[], integer)', 'execute') or has_function_privilege(${role}, 'keyops.site_key_rotation_end()', 'execute') as ok`;
    assert.strictEqual(ok, false, role);
  }
});
