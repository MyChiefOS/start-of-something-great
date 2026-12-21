// 123, the two free keyed threat services (Aaron, Dec 20, 2026: "Go set the free ones up: Google Web Risk, and
// AbuseIPDB"). No network and no real key: every fetch is simulated, and the keys are made-up strings.
//   TS1 without a key each service is off (counts, /api/status) and sends nothing
//   TS2 AbuseIPDB's blacklist becomes ip indicators; odd rows are dropped; the key goes in a header, never the address
//   TS3 AbuseIPDB is read at most once a day (twice when its first read is due), under the free plan's 5 calls
//   TS4 no key value reaches a log or a request address
//   TS5 (database) a Google Web Risk positive holds a post for Second Look (W63), never removes it; on work, W63 acts
//       as W28 does (refused); the click-time check stops it
//   TS6 (database) answers are cached: a repeat costs nothing; an expired listing is asked again
//   TS7 (database) the monthly cap: the 50,001st lookup is refused and never sent; the table can't hold more
//   TS8 (database) a lookup with no answer in 2 seconds is "not checked", recorded, and the post goes up
//   TS9 (database) AbuseIPDB's addresses are score-only: W28b in text, the firewall's flag list (W38b), never its
//       refusing list (W38); carried over when a read fails
//   TS10 the firewall flags a request from an AbuseIPDB address (W38b) and lets it through, an administrator's too;
//       a refusing rule still refuses from that address
//   TS11 every source host the security wiki reads is on the outbound allowlist
//   TS12 (database) one member or agent can cause at most 200 lookups a day; another is unaffected
//   TS13 (database) the administrators are alerted once at 80% of the month's cap and once at the cap
//   TS14 (database) a link another request is still looking up is waited on; if no answer comes, the text is held
//       (W63b), never published unchecked
//   TS15 (database) the wiki's churn cap never freezes a score-only list (AbuseIPDB), and still holds a blocking one
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const sync = require('../wiki/sync');
const webrisk = require('../wiki/webrisk');
const status = require('../api/status');

const FAKE_ABUSE = 'abuseipdb-test-' + crypto.randomBytes(6).toString('hex');
const FAKE_GOOGLE = 'webrisk-test-' + crypto.randomBytes(6).toString('hex');
const MORNING = () => Date.parse('2026-12-20T06:00:00Z');
const EVENING = () => Date.parse('2026-12-20T18:00:00Z');
const res = (body, status = 200) => ({ status, ok: status === 200, text: async () => (typeof body === 'string' ? body : JSON.stringify(body)), json: async () => (typeof body === 'string' ? JSON.parse(body) : body) });
const values = (f, source) => (f.groups.find((g) => g.source === source) || { values: [] }).values;
const BLACKLIST = { meta: { generatedAt: '2026-12-20T05:00:00+00:00' }, data: [
  { ipAddress: '203.0.113.50', abuseConfidenceScore: 100 }, { ipAddress: '198.51.100.23', abuseConfidenceScore: 100 },
  { ipAddress: '999.1.1.1' }, { ipAddress: 'x; drop table' }, { ipAddress: '2001:db8::1' }, null] };
function abuseStub(seen, answer = () => res(BLACKLIST)) {
  return async (url, init) => {
    seen.push({ url: String(url), headers: (init && init.headers) || {} });
    if (String(url).startsWith('https://api.abuseipdb.com/')) return answer();
    return res('', 404);
  };
}

test('TS1: without its key each service is off, in the counts and /api/status, and nothing is sent', async () => {
  const seen = [];
  const f = await sync.feeds({ key: '', abuseipdbKey: '', now: MORNING, fetchImpl: abuseStub(seen) });
  assert.strictEqual(f.counts.abuseipdb, 'off');
  assert.ok(!seen.some((s) => s.url.includes('abuseipdb')), 'no AbuseIPDB call without its key');
  assert.ok(!f.carry.includes('abuseipdb'), 'nothing carried over: a removed key empties it');
  assert.deepStrictEqual(values(f, 'abuseipdb'), []);
  let ran = false;
  let fetched = false;
  const r = await webrisk.prefetch(async () => { ran = true; return [{}]; }, 'see https://evil.example/x', { key: '', fetchImpl: async () => { fetched = true; } });
  assert.deepStrictEqual(r, { state: 'off' });
  assert.ok(!ran && !fetched, 'no database step and no lookup without the key');
  assert.deepStrictEqual(status.threatServices({}), { google_web_risk: 'off', abuseipdb: 'off' });
  assert.deepStrictEqual(status.threatServices({ WEB_RISK_API_KEY: 'x', ABUSEIPDB_API_KEY: 'y' }), { google_web_risk: 'on', abuseipdb: 'on' });
  assert.strictEqual(webrisk.on({}), false);
  // The privacy page says links are checked with Google Web Risk, and names Google among the providers.
  const privacy = require('fs').readFileSync(require('path').join(__dirname, '..', 'privacy.html'), 'utf8');
  assert.match(privacy, /each link in what is posted or submitted \(the link only, never who wrote it or the rest of the text\) is checked against Google Web Risk/);
  assert.match(privacy, /Google \(Web Risk: the links in posts and work, as above\)/);
});

test('TS2: AbuseIPDB\'s blacklist becomes ip indicators; odd rows are dropped; the key is a header, never in the address', async () => {
  const seen = [];
  const f = await sync.feeds({ key: '', abuseipdbKey: FAKE_ABUSE, now: MORNING, fetchImpl: abuseStub(seen) });
  assert.deepStrictEqual(values(f, 'abuseipdb'), ['203.0.113.50', '198.51.100.23']);
  assert.strictEqual(f.counts.abuseipdb, 2);
  assert.ok(!f.carry.includes('abuseipdb'));
  const calls = seen.filter((s) => s.url.includes('abuseipdb'));
  assert.strictEqual(calls.length, 1);
  assert.strictEqual(calls[0].url, sync.ABUSEIPDB);
  assert.match(calls[0].url, /^https:\/\/api\.abuseipdb\.com\/api\/v2\/blacklist\?confidenceMinimum=90&limit=10000&ipVersion=4$/);
  assert.strictEqual(calls[0].headers.Key, FAKE_ABUSE);
  assert.ok(!calls[0].url.includes(FAKE_ABUSE));
  // A list past the free plan's 10,000 is cut there.
  const big = { data: Array.from({ length: 10500 }, (_, i) => ({ ipAddress: '10.' + (i >> 16) + '.' + ((i >> 8) & 255) + '.' + (i & 255) })) };
  const g = await sync.feeds({ key: '', abuseipdbKey: FAKE_ABUSE, now: MORNING, fetchImpl: abuseStub([], () => res(big)) });
  assert.ok(values(g, 'abuseipdb').length <= sync.ABUSEIPDB_MAX);
  // A failed read (an error, AbuseIPDB's 429 past the daily limit, a body that isn't the list) keeps the last copy.
  for (const bad of [() => res('', 500), () => res('{"errors":[{"detail":"Daily rate limit of 5 requests exceeded"}]}', 429), () => res('{"nope":1}')]) {
    const h = await sync.feeds({ key: '', abuseipdbKey: FAKE_ABUSE, now: MORNING, fetchImpl: abuseStub([], bad) });
    assert.ok(h.carry.includes('abuseipdb'));
    assert.deepStrictEqual(values(h, 'abuseipdb'), []);
  }
  // The whole run's counts say how many, and the wiki's sources record it.
  const run = await sync.gather({ key: '', abuseipdbKey: FAKE_ABUSE, nvdKey: '', now: MORNING, pause: async () => {},
    fetchImpl: async (url, init) => (String(url).includes('nvd') ? res({ vulnerabilities: [] }) : abuseStub([])(url, init)) });
  assert.strictEqual(run.sources.abuseipdb, 2);
  assert.deepStrictEqual(run.indicator_groups.find((x) => x.source === 'abuseipdb').values, ['203.0.113.50', '198.51.100.23']);
});

test('TS3: AbuseIPDB is read at most once a day (its first read may add one), under the free plan\'s 5 blacklist calls', async () => {
  const seen = [];
  const count = () => seen.filter((s) => s.url.includes('abuseipdb')).length;
  // A day of two runs, the second after noon with the list held: one call.
  await sync.feeds({ key: '', abuseipdbKey: FAKE_ABUSE, now: MORNING, held: ['abuseipdb'], fetchImpl: abuseStub(seen) });
  const evening = await sync.feeds({ key: '', abuseipdbKey: FAKE_ABUSE, now: EVENING, held: ['abuseipdb', 'feodo'], fetchImpl: abuseStub(seen) });
  assert.strictEqual(count(), 1, 'one call a day');
  assert.ok(evening.carry.includes('abuseipdb'), 'the afternoon run carries the morning\'s copy over');
  // The key's first day, set in the afternoon: the first run reads it (the active version holds none), the next doesn't.
  seen.length = 0;
  await sync.feeds({ key: '', abuseipdbKey: FAKE_ABUSE, now: EVENING, held: ['feodo'], fetchImpl: abuseStub(seen) });
  await sync.feeds({ key: '', abuseipdbKey: FAKE_ABUSE, now: EVENING, held: ['feodo', 'abuseipdb'], fetchImpl: abuseStub(seen) });
  assert.strictEqual(count(), 1);
  // The most a day can take is its two runs: under 5.
  seen.length = 0;
  await sync.feeds({ key: '', abuseipdbKey: FAKE_ABUSE, now: MORNING, held: [], fetchImpl: abuseStub(seen) });
  await sync.feeds({ key: '', abuseipdbKey: FAKE_ABUSE, now: EVENING, held: [], fetchImpl: abuseStub(seen) });
  assert.ok(count() <= 2 && count() < 5);
});

test('TS4: no key value reaches a log or a request address, even when a lookup fails', async () => {
  const logged = [];
  const saved = {};
  for (const k of ['log', 'warn', 'error', 'info', 'debug']) { saved[k] = console[k]; console[k] = (...a) => logged.push(a.map(String).join(' ')); }
  const urls = [];
  const headers = [];
  const out = require('../api/_outbound');
  try {
    // Google: every answer kind, and a fetch that throws an error naming its address.
    const answers = [res({}), res({ threat: { threatTypes: ['MALWARE'], expireTime: '2030-01-01T00:00:00Z' } }), res('', 403)];
    let i = 0;
    const fetchImpl = async (url, init) => {
      urls.push(String(url)); headers.push(init.headers);
      out.note(url, { env: {}, log: (m) => logged.push(m) });
      if (i >= answers.length) throw new Error('fetch failed for ' + url);
      return answers[i++];
    };
    for (let k = 0; k < 4; k++) await webrisk.lookup('https://evil.example/' + k, FAKE_GOOGLE, { fetchImpl });
    const plans = [[{ p: { check: [{ key: 'https://a.example/x', url: 'https://a.example/x' }] } }], [1]];
    await webrisk.prefetch(async () => plans.shift() || [1], 'https://a.example/x', { key: FAKE_GOOGLE, fetchImpl: async () => { throw new Error('boom ' + FAKE_GOOGLE.length); } });
    // AbuseIPDB, answered and failing.
    await sync.feeds({ key: '', abuseipdbKey: FAKE_ABUSE, now: MORNING, fetchImpl: async (url, init) => { urls.push(String(url)); headers.push(init.headers); out.note(url, { env: {}, log: (m) => logged.push(m) }); return res(BLACKLIST); } });
    await sync.feeds({ key: '', abuseipdbKey: FAKE_ABUSE, now: MORNING, fetchImpl: async (url) => { urls.push(String(url)); throw new Error('fetch failed for ' + url); } });
  } finally {
    for (const k of Object.keys(saved)) console[k] = saved[k];
    out._reset();
  }
  assert.ok(urls.length >= 6);
  for (const u of urls) for (const key of [FAKE_GOOGLE, FAKE_ABUSE]) assert.ok(!u.includes(key), 'a key in an address: ' + u.slice(0, 60));
  assert.ok(urls.filter((u) => u.startsWith(webrisk.ENDPOINT)).every((u) => !/[?&]key=/.test(u)), 'Google\'s key= parameter is never used');
  assert.ok(headers.some((h) => h && h['x-goog-api-key'] === FAKE_GOOGLE), 'Google\'s key travels in its header');
  for (const line of logged) for (const key of [FAKE_GOOGLE, FAKE_ABUSE]) assert.ok(!line.includes(key), 'a key in a log line');
  assert.strictEqual(webrisk.TIMEOUT_MS, 2000);
  assert.strictEqual(webrisk.MONTHLY_CAP, 50000);
  // The outbound allowlist names both hosts, so their calls never raise an off-list alert.
  assert.ok(out.HOSTS.includes('webrisk.googleapis.com') && out.HOSTS.includes('api.abuseipdb.com'));
});

test('TS10: a request from an AbuseIPDB address is flagged (W38b) and goes through, an administrator\'s too; refusing rules still refuse', () => {
  const firewall = require('../wall/firewall');
  const LONG_AGO = '2026-01-01T00:00:00Z'; // past every rule's first week, so refusing rules enforce
  const lists = { badAddresses: ['192.0.2.0/24'], scoreAddresses: ['203.0.113.50'], since: LONG_AGO, now: Date.parse('2026-12-20T12:00:00Z') };
  const base = { method: 'GET', path: '/', query: '', ua: 'Mozilla/5.0', country: 'US', headers: {}, body: '' };
  const flagged = firewall.decide({ ...base, ip: '203.0.113.50' }, lists);
  assert.deepStrictEqual([flagged.rule, flagged.action, flagged.status, flagged.enforced], ['W38b', 'flag', 200, false], 'flagged, never refused');
  // An administrator browsing from that address, signed in, on the admin pages: still through.
  const admin = firewall.decide({ ...base, ip: '203.0.113.50', path: '/admin/review', headers: { cookie: 'dog_session=abc123' } }, lists);
  assert.strictEqual(admin.rule, 'W38b');
  assert.notStrictEqual(admin.action, 'block');
  assert.strictEqual(admin.enforced, false);
  // IPv4-mapped IPv6 reads the same.
  assert.strictEqual(firewall.decide({ ...base, ip: '::ffff:203.0.113.50' }, lists).rule, 'W38b');
  // The flag never hides a refusal: an attack from that address is still refused, and a W38 address still is.
  const attack = firewall.decide({ ...base, ip: '203.0.113.50', path: '/../../etc/passwd' }, lists);
  assert.ok(attack.action === 'block' && attack.enforced, JSON.stringify(attack));
  assert.strictEqual(firewall.decide({ ...base, ip: '192.0.2.7' }, lists).rule, 'W38');
  assert.strictEqual(firewall.decide({ ...base, ip: '198.51.100.1' }, lists).action, 'allow');
  // Without a score list, nothing changes.
  assert.strictEqual(firewall.decide({ ...base, ip: '203.0.113.50' }, { badAddresses: [], since: LONG_AGO }).action, 'allow');
});

test('TS11: every source host the security wiki reads is on the outbound allowlist, so none raises an off-list alert', () => {
  const fs = require('fs');
  const path = require('path');
  const out = require('../api/_outbound');
  const src = fs.readFileSync(path.join(__dirname, '..', 'wiki', 'sync.js'), 'utf8') + fs.readFileSync(path.join(__dirname, '..', 'wiki', 'webrisk.js'), 'utf8');
  const hosts = new Set([...src.matchAll(/https:\/\/([a-z0-9.-]+)/g)].map((m) => m[1]));
  hosts.add(new URL(require('../scripts/kev').KEV_URL).hostname);
  assert.ok(hosts.size >= 14, [...hosts].join(' '));
  const logged = [];
  out._reset();
  for (const h of hosts) assert.ok(out.note('https://' + h + '/x', { env: {}, log: (m) => logged.push(m) }), h + ' is off the list');
  assert.deepStrictEqual(logged, []);
  out._reset();
});

// ---- Against a database ----
const SERVER = process.env.TEST_DATABASE_URL;
if (!SERVER) {
  if (process.env.CI) test('the threat-services database tests need TEST_DATABASE_URL in CI', () => assert.fail('TEST_DATABASE_URL is not set'));
  else test('the threat-services database tests', { skip: 'set TEST_DATABASE_URL to a Postgres server to run them' }, () => {});
  return;
}

const postgres = require('postgres');
const db = require('../db');
const c = require('../signin/crypto');
const store = require('../db/signin');
const posts = require('../db/posts');
const jevs = require('../db/jevs');
const { asSignin, promote } = require('./helpers');
const { migrate } = require('../scripts/migrate');
const NAME = 'dog_ts_' + crypto.randomBytes(4).toString('hex');
const WEB = NAME + '_web';
const PW = crypto.randomBytes(18).toString('base64url');
const at = (d, user, password) => { const u = new URL(SERVER); u.pathname = '/' + d; if (user) { u.username = user; u.password = password; } return u.toString(); };
let web, server, su;
const q = (s) => su.unsafe(s);
const run = (ctx, fn) => db.tx(web, ctx, fn);
let n = 0;
async function poster(name) {
  const token = c.token(32);
  const out = await asSignin(su)((t) => store.signIn(t, { provider: 'github', fingerprints: [c.sha256hex('gh:' + name + (n++))], keyVersion: 1,
    level: 1, displayName: name, sessionHash: c.sha256hex(token), sessionDays: 30 }));
  await promote(su, out.memberId);
  return { id: out.memberId, session: c.sha256hex(token) };
}
// As the site posts (api/feed.js): the post, then JEVs's check of it, in one transaction.
const post = (m, body) => run({ actor: 'member', memberId: m.id, session: m.session }, async (t) => {
  const r = await posts.create(t, { body });
  if (r.id) await jevs.check(t, { action: 'post.create', subject: r.id, body });
  return r;
});
const statusOf = async (id) => (await q(`select status from app.posts where id = '${id}'`))[0].status;
// Not held or removed by the Wall (JEVs may still challenge a new account's post with a link: that is its own layer).
const wallLeft = async (id) => (await q(`select (select count(*)::int from app.wall_post_held where post_id = '${id}') + (select count(*)::int from app.wall_post_removed where post_id = '${id}') as n`))[0].n === 0
  && (await statusOf(id)) !== 'removed';
const flagsOf = async (id) => (await q(`select flags from app.wall_decisions where kind = 'post' and ref = '${id}' order by created_at desc limit 1`))[0].flags;
const month = async () => (await q(`select * from app.webrisk_calls where month = date_trunc('month', now() at time zone 'UTC')::date`))[0];
// A simulated Google: listed links answer with a threat; every call is counted.
function google(listed = {}, calls = []) {
  return async (url, init) => {
    const uri = decodeURIComponent(new URL(url).searchParams.get('uri'));
    calls.push({ uri, key: init.headers['x-goog-api-key'] });
    return listed[uri] ? res({ threat: { threatTypes: [listed[uri]], expireTime: new Date(Date.now() + 3600000).toISOString() } }) : res({});
  };
}

test.before(async () => {
  server = postgres(SERVER, { max: 1, ssl: false, onnotice: () => {} });
  await server.unsafe('create database ' + NAME);
  su = postgres(at(NAME), { max: 3, ssl: false, onnotice: () => {} });
  await migrate(su);
  await su.unsafe(`create role ${WEB} login noinherit password '${PW}'; grant dog_app to ${WEB}`);
  web = db.connect(at(NAME, WEB, PW), { ssl: false, max: 3 });
  await q(`alter table app.wall_settings disable row level security; update app.wall_settings set mode = 'enforce'; alter table app.wall_settings enable row level security`);
});
test.after(async () => {
  for (const x of [web, su]) if (x) await x.end({ timeout: 5 });
  if (server) {
    await server.unsafe(`drop database if exists ${NAME} with (force)`);
    await server.unsafe(`drop role if exists ${WEB}`);
    await server.end({ timeout: 5 });
  }
});

test('TS5: a Web Risk positive holds the post for Second Look (W63), never removes it; on work W63 refuses as W28 does; /go stops it', async () => {
  const BAD = 'https://phish.example.net/Login?next=Bank';
  const calls = [];
  const body = 'Please update your account details at ' + BAD + ' before Friday.';
  const r1 = await webrisk.prefetch(run, body, { key: FAKE_GOOGLE, fetchImpl: google({ [BAD]: 'SOCIAL_ENGINEERING' }, calls) });
  assert.strictEqual(r1.state, 'checked');
  assert.strictEqual(r1.listed, 1);
  assert.deepStrictEqual(calls.map((x) => x.uri), [BAD], 'Google is asked about the link as written');
  const p = await post(await poster('Phisher'), body);
  assert.strictEqual(await statusOf(p.id), 'waiting', 'held, unpublished');
  assert.ok(p.wall && p.wall.held && p.wall.rules.includes('W63'), JSON.stringify(p));
  assert.ok((await flagsOf(p.id)).some((f) => f.startsWith('W63 google web risk social_engineering https://phish.example.net/login')));
  assert.strictEqual((await q(`select count(*)::int as n from app.wall_post_held where post_id = '${p.id}' and decided_at is null`))[0].n, 1);
  assert.strictEqual((await q(`select count(*)::int as n from app.wall_post_removed where post_id = '${p.id}'`))[0].n, 0, 'never removed');
  assert.strictEqual((await q(`select count(*)::int as n from app.review_flags where post_id = '${p.id}' and classifier = 'wall'`))[0].n, 1, 'in the reviewers\' queue');
  // As with W28: a working link holds wherever it is written (the feed makes it clickable, even in a quote); a defanged
  // one (hxxps, [.]) is written to be discussed, so it only flags.
  const quoted = await post(await poster('Quoter'), 'Heads up: a phishing mail is going around.\n> update your details at ' + BAD + '\nDo not click it.');
  assert.ok(!(await wallLeft(quoted.id)), 'a working link holds even in a quote');
  const defanged = await post(await poster('Defanger'), 'Heads up: a phishing mail is going around that sends you to hxxps://phish.example[.]net/Login?next=Bank, do not sign in there.');
  assert.ok(await wallLeft(defanged.id), 'a defanged link only flags');
  assert.ok((await flagsOf(defanged.id)).some((f) => f.startsWith('W63 ')), JSON.stringify(await flagsOf(defanged.id)));
  assert.ok((await flagsOf(quoted.id)).some((f) => f.startsWith('W63 ')));
  // On work: the Wall's lookups name W63, and W63 is a refusing rule where W28 is.
  const [{ f }] = await q(`select app.wall_intel_flags($$task: fix ${BAD}$$) as f`);
  assert.ok(f.some((x) => x.startsWith('W63 ')), JSON.stringify(f));
  const eff = await q(`select rule, effect from app.wall_rules where rule in ('W28', 'W63') order by rule`);
  assert.deepStrictEqual(eff.map((x) => x.effect), ['block', 'block']);
  assert.deepStrictEqual((await q(`select effect from app.wall_post_rules where rule = 'W63'`)).map((x) => x.effect), ['hold']);
  const [{ v }] = await run({ actor: 'anon' }, (t) => t`select app.wall_link_check(${BAD}) as v`);
  assert.strictEqual(v.verdict, 'blocked');
  // A clean link is checked, cached and posts as usual.
  const ok = await post(await poster('Honest'), 'Docs at https://docs.example.org/guide');
  assert.ok(await wallLeft(ok.id));
});

test('TS6: answers are cached: a repeat costs nothing; a clean answer lasts 24 hours; an expired listing is asked again', async () => {
  const calls = [];
  const fetchImpl = google({ 'https://malware.example.com/a.exe': 'MALWARE' }, calls);
  const text = 'get https://malware.example.com/a.exe and https://clean.example.com/page';
  const first = await webrisk.prefetch(run, text, { key: FAKE_GOOGLE, fetchImpl });
  assert.strictEqual(calls.length, 2);
  assert.deepStrictEqual([first.checked, first.listed], [2, 1]);
  const again = await webrisk.prefetch(run, text + ' (again: https://clean.example.com/page)', { key: FAKE_GOOGLE, fetchImpl });
  assert.strictEqual(calls.length, 2, 'no new lookup');
  assert.strictEqual(again.cached, 2);
  const rows = await q(`select key, verdict, threat, expires_at > now() + interval '23 hours' as day, expires_at < now() + interval '2 hours' as by_google
                          from app.webrisk_cache where key in ('https://malware.example.com/a.exe', 'https://clean.example.com/page') order by key`);
  assert.deepStrictEqual(rows.map((r) => [r.key, r.verdict]), [['https://clean.example.com/page', 'clean'], ['https://malware.example.com/a.exe', 'listed']]);
  assert.ok(rows[0].day, 'clean for 24 hours');
  assert.ok(rows[1].by_google && !rows[1].day, 'listed until Google\'s expireTime');
  // Past its expiry a listing no longer flags, and the next text asks Google again.
  await q(`update app.webrisk_cache set expires_at = now() - interval '1 second' where key = 'https://malware.example.com/a.exe'`);
  assert.deepStrictEqual((await q(`select app.webrisk_flags('https://malware.example.com/a.exe') as f`))[0].f, []);
  await webrisk.prefetch(run, text, { key: FAKE_GOOGLE, fetchImpl });
  assert.strictEqual(calls.length, 3);
  assert.strictEqual((await q(`select app.webrisk_flags('https://malware.example.com/a.exe') as f`))[0].f.length, 1);
  // Only the site's timer actor may plan or record, and only a pending claim can be answered (no forged negatives).
  const m = await poster('Forger');
  await assert.rejects(run({ actor: 'member', memberId: m.id, session: m.session }, (t) => t`select app.webrisk_plan('https://x.example.com/', 'member:x')`), /only the site/);
  const [{ k }] = await run({ actor: 'anon' }, (t) => t`select app.webrisk_record(${JSON.stringify([{ key: 'https://malware.example.com/a.exe', result: 'clean' }])}::text::jsonb) as k`);
  assert.strictEqual(k, 0);
  assert.strictEqual((await q(`select verdict from app.webrisk_cache where key = 'https://malware.example.com/a.exe'`))[0].verdict, 'listed');
});

test('TS7: the monthly cap: the 50,001st lookup is refused and never sent, and the table can\'t hold more than 50,000', async () => {
  await q(`update app.webrisk_calls set calls = 49999 where month = date_trunc('month', now() at time zone 'UTC')::date`);
  const calls = [];
  const r = await webrisk.prefetch(run, 'https://cap-one.example.com/a then https://cap-two.example.com/b', { key: FAKE_GOOGLE, fetchImpl: google({}, calls) });
  assert.strictEqual(calls.length, 1, 'the 50,000th is sent');
  assert.deepStrictEqual([r.checked, r.capped], [1, 1], 'the 50,001st is refused');
  assert.strictEqual((await month()).calls, 50000);
  const more = await webrisk.prefetch(run, 'https://cap-three.example.com/c', { key: FAKE_GOOGLE, fetchImpl: google({}, calls) });
  assert.strictEqual(calls.length, 1, 'nothing sent past the cap');
  assert.strictEqual(more.capped, 1);
  assert.strictEqual((await month()).calls, 50000);
  await assert.rejects(q(`update app.webrisk_calls set calls = 50001`), /webrisk_calls_calls_check/);
  // A capped link isn't cached: next month it is looked up.
  assert.deepStrictEqual((await q(`select app.webrisk_flags('https://cap-two.example.com/b') as f`))[0].f, []);
  // A post written while capped goes up as usual.
  const p = await post(await poster('Capped'), 'see https://cap-four.example.com/d');
  assert.ok(await wallLeft(p.id));
  await q(`update app.webrisk_calls set calls = 0`);
});

test('TS8: no answer within 2 seconds is "not checked", recorded, and the post still goes up', async () => {
  await q(`update app.webrisk_calls set calls = 0`);
  const hang = (url, init) => new Promise((_, reject) => init.signal.addEventListener('abort', () => reject(init.signal.reason)));
  const before = (await month()).not_checked;
  const t0 = Date.now();
  const r = await webrisk.prefetch(run, 'slow: https://slow.example.com/x', { key: FAKE_GOOGLE, fetchImpl: hang });
  const took = Date.now() - t0;
  assert.ok(took >= 1900 && took < 4000, 'gave up at 2 seconds: ' + took + ' ms');
  assert.deepStrictEqual([r.state, r.checked, r.not_checked], ['checked', 1, 1]);
  assert.strictEqual((await month()).not_checked, before + 1, 'recorded');
  assert.strictEqual((await q(`select verdict from app.webrisk_cache where key = 'https://slow.example.com/x'`))[0].verdict, 'unchecked');
  const p = await post(await poster('Slow'), 'slow: https://slow.example.com/x');
  assert.ok(await wallLeft(p.id), 'Google being slow never blocks a post');
  assert.ok(!(await flagsOf(p.id)).some((x) => x.startsWith('W63 ')));
  // A database that refuses (or any other failure) is an error here, never a thrown one.
  const e = await webrisk.prefetch(async () => { throw new Error('down'); }, 'https://a.example.com/', { key: FAKE_GOOGLE, fetchImpl: hang });
  assert.deepStrictEqual(e, { state: 'error' });
});

test('TS9: AbuseIPDB\'s addresses are score-only: W28b in text and the firewall\'s flag list (W38b), never W38; carried over when a read fails', async () => {
  const record = async (payload) => {
    await q(`update app.wiki_settings set last_run_at = now() - interval '13 hours', claim_hash = null, claim_until = null`);
    const [{ c: claim }] = await run({ actor: 'anon' }, (t) => t`select app.wiki_claim() as c`);
    const [{ r }] = await run({ actor: 'anon' }, (t) => t`select app.wiki_record(${claim}, ${JSON.stringify(Object.assign({ entries: [], packages: [], sources: {} }, payload))}::text::jsonb) as r`);
    return r;
  };
  const f = await sync.feeds({ key: '', abuseipdbKey: FAKE_ABUSE, now: MORNING, fetchImpl: abuseStub([]) });
  assert.strictEqual(await record({ indicator_groups: f.groups.concat([{ kind: 'ip', source: 'feodo', values: ['192.0.2.200'] }]) }), 'active');
  const edge = async () => (await run({ actor: 'anon' }, (t) => t`select app.wall_edge_addresses() as d`))[0].d;
  let e = await edge();
  assert.ok(!e.addresses.includes('203.0.113.50'), 'never on the refusing list (W38)');
  assert.ok(e.addresses.includes('192.0.2.200'), 'Feodo Tracker still refuses');
  assert.deepStrictEqual(e.score_addresses, ['198.51.100.23', '203.0.113.50'], 'on the flag list (W38b)');
  const [{ w }] = await q(`select app.wall_intel_flags('connect to 198.51.100.23') as w`);
  assert.deepStrictEqual(w.map((x) => x.split(' ')[0]), ['W28b'], JSON.stringify(w));
  assert.deepStrictEqual((await q(`select effect from app.wall_rules where rule in ('W28b', 'W38b') order by rule`)).map((x) => x.effect), ['flag', 'flag']);
  // The click-time check (/go) warns for a link to an AbuseIPDB address; it never stops it.
  const [{ v }] = await run({ actor: 'anon' }, (t) => t`select app.wall_link_check('http://198.51.100.23/download') as v`);
  assert.strictEqual(v.verdict, 'warn', JSON.stringify(v));
  const [{ v: feo }] = await run({ actor: 'anon' }, (t) => t`select app.wall_link_check('http://192.0.2.200/download') as v`);
  assert.strictEqual(feo.verdict, 'blocked', 'Feodo Tracker still stops it');
  // The next read fails: the list is carried over, never emptied.
  const g = await sync.feeds({ key: '', abuseipdbKey: FAKE_ABUSE, now: MORNING, fetchImpl: abuseStub([], () => res('', 429)) });
  assert.ok(g.carry.includes('abuseipdb'));
  assert.strictEqual(await record({ indicator_groups: g.groups, carry: g.carry }), 'active');
  e = await edge();
  assert.ok(e.score_addresses.includes('203.0.113.50'), 'carried over');
  // Without a key (removed), nothing is carried: the next version holds none.
  assert.strictEqual(await record({ indicator_groups: [], carry: [] }), 'active');
  assert.deepStrictEqual((await edge()).score_addresses, []);
});

const actorRow = (actor) => crypto.createHash('sha256').update('webrisk|' + actor).digest('hex');

test('TS12: one member or agent can cause at most 200 lookups a day; another is unaffected', async () => {
  await q(`update app.webrisk_calls set calls = 0`);
  const greedy = 'agent:' + crypto.randomUUID();
  await q(`insert into app.webrisk_actor_calls (day, actor, calls) values ((now() at time zone 'UTC')::date, '${actorRow(greedy)}', 199)`);
  const calls = [];
  const r = await webrisk.prefetch(run, 'https://budget-a.example.com/1 https://budget-b.example.com/2', { key: FAKE_GOOGLE, actor: greedy, fetchImpl: google({}, calls) });
  assert.deepStrictEqual([calls.length, r.checked, r.over_budget], [1, 1, 1], 'the 200th is sent, the 201st is not');
  assert.strictEqual((await q(`select calls from app.webrisk_actor_calls where actor = '${actorRow(greedy)}'`))[0].calls, 200);
  const more = await webrisk.prefetch(run, 'https://budget-c.example.com/3', { key: FAKE_GOOGLE, actor: greedy, fetchImpl: google({}, calls) });
  assert.deepStrictEqual([calls.length, more.over_budget], [1, 1]);
  // Someone else still gets their lookups.
  const other = await webrisk.prefetch(run, 'https://budget-c.example.com/3', { key: FAKE_GOOGLE, actor: 'member:' + crypto.randomUUID(), fetchImpl: google({}, calls) });
  assert.deepStrictEqual([calls.length, other.checked], [2, 1]);
  // The table holds a hash of who acted, never their ID.
  assert.strictEqual((await q(`select count(*)::int as n from app.webrisk_actor_calls where actor like '%agent%' or actor like '%member%'`))[0].n, 0);
  assert.ok((await month()).over_budget >= 2);
  await assert.rejects(q(`update app.webrisk_actor_calls set calls = 201 where actor = '${actorRow(greedy)}'`), /webrisk_actor_calls_calls_check/);
});

test('TS13: the administrators are alerted once at 80% of the month\'s cap and once at the cap', async () => {
  const alerts = async (k) => (await q(`select count(*)::int as n from app.notices where dedupe_key like 'webrisk:${k}:%'`))[0].n;
  await q(`delete from app.notices where dedupe_key like 'webrisk:%'`); // TS7 reached the cap earlier this month
  await q(`update app.webrisk_calls set calls = 39998`);
  await webrisk.prefetch(run, 'https://eighty-a.example.com/', { key: FAKE_GOOGLE, fetchImpl: google({}) });
  assert.strictEqual(await alerts('80'), 0, 'not yet at 80%');
  await webrisk.prefetch(run, 'https://eighty-b.example.com/ https://eighty-c.example.com/', { key: FAKE_GOOGLE, fetchImpl: google({}) });
  assert.strictEqual(await alerts('80'), 1, 'once at 80%');
  assert.strictEqual(await alerts('cap'), 0);
  await q(`update app.webrisk_calls set calls = 49999`);
  await webrisk.prefetch(run, 'https://cap-alert-a.example.com/', { key: FAKE_GOOGLE, fetchImpl: google({}) });
  await webrisk.prefetch(run, 'https://cap-alert-b.example.com/', { key: FAKE_GOOGLE, fetchImpl: google({}) });
  assert.strictEqual(await alerts('cap'), 1, 'once at the cap');
  assert.strictEqual(await alerts('80'), 1, 'still once');
  await q(`update app.webrisk_calls set calls = 0`);
});

test('TS14: a link another request is still looking up is waited on; with no answer the text is held (W63b), never published unchecked', async () => {
  const LINK = 'https://racing.example.com/landing';
  // Another request claimed the link a moment ago and hasn't answered.
  await q(`insert into app.webrisk_cache (key, verdict, expires_at) values ('${LINK}', 'pending', now() + interval '2 minutes')`);
  const calls = [];
  const t0 = Date.now();
  const r = await webrisk.prefetch(run, 'see ' + LINK, { key: FAKE_GOOGLE, fetchImpl: google({}, calls) });
  const took = Date.now() - t0;
  assert.strictEqual(calls.length, 0, 'not looked up twice');
  assert.deepStrictEqual([r.waited, r.still_pending], [1, 1]);
  assert.ok(took >= 1800 && took < 4000, 'waited up to 2 seconds: ' + took);
  const p = await post(await poster('Racer'), 'see ' + LINK);
  assert.strictEqual(await statusOf(p.id), 'waiting', 'held, not published unchecked');
  assert.ok((await flagsOf(p.id)).some((f) => f.startsWith('W63b google web risk check pending ' + LINK)));
  assert.ok(p.wall && p.wall.held && p.wall.rules.includes('W63b'), JSON.stringify(p));
  assert.deepStrictEqual((await q(`select effect from app.wall_rules where rule = 'W63b'`)).map((x) => x.effect), ['flag'], 'work is never refused for it');
  // The other request's answer arrives while this one waits: it uses it, and doesn't wait the full time.
  const LINK2 = 'https://racing.example.com/second';
  await q(`insert into app.webrisk_cache (key, verdict, expires_at) values ('${LINK2}', 'pending', now() + interval '2 minutes')`);
  setTimeout(() => { q(`update app.webrisk_cache set verdict = 'listed', threat = 'MALWARE', expires_at = now() + interval '1 hour' where key = '${LINK2}'`).catch(() => {}); }, 300);
  const t1 = Date.now();
  const r2 = await webrisk.prefetch(run, 'see ' + LINK2, { key: FAKE_GOOGLE, fetchImpl: google({}, calls) });
  assert.ok(Date.now() - t1 < 1500, 'stopped waiting once answered');
  assert.deepStrictEqual([r2.waited, r2.still_pending, calls.length], [1, 0, 0]);
  const p2 = await post(await poster('Racer2'), 'see ' + LINK2);
  assert.ok((await flagsOf(p2.id)).some((f) => f.startsWith('W63 google web risk malware ' + LINK2)));
  assert.strictEqual(await statusOf(p2.id), 'waiting');
});

test('TS15: the wiki\'s churn cap never freezes a score-only list (AbuseIPDB), and still holds a blocking one', async () => {
  const record = async (groups) => {
    await q(`update app.wiki_settings set last_run_at = now() - interval '13 hours', claim_hash = null, claim_until = null`);
    const [{ c: claim }] = await run({ actor: 'anon' }, (t) => t`select app.wiki_claim() as c`);
    const [{ r }] = await run({ actor: 'anon' }, (t) => t`select app.wiki_record(${claim}, ${JSON.stringify({ entries: [], packages: [], sources: {}, indicator_groups: groups })}::text::jsonb) as r`);
    return r;
  };
  const ips = (a) => Array.from({ length: 30 }, (_, i) => '198.18.' + a + '.' + (i + 1));
  assert.strictEqual(await record([{ kind: 'ip', source: 'abuseipdb', values: ips(1) }, { kind: 'ip', source: 'feodo', values: ips(2) }]), 'active');
  // The next day every address is new, in both lists.
  assert.strictEqual(await record([{ kind: 'ip', source: 'abuseipdb', values: ips(3) }, { kind: 'ip', source: 'feodo', values: ips(4) }]), 'active');
  const held = async (source) => (await q(`select i.value from app.wiki_indicators i join app.wiki_versions v on v.id = i.version_id and v.status = 'active'
                                             where i.source = '${source}' order by i.value limit 1`))[0].value;
  assert.ok((await held('abuseipdb')).startsWith('198.18.3.'), 'AbuseIPDB takes the new list');
  assert.ok((await held('feodo')).startsWith('198.18.2.'), 'a blocking list that swings is still held');
});

