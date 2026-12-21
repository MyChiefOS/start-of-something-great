// 122: notices are signal only (Aaron, Dec 20: "Too many notices (73 this week) should be noise not signal"; "The life
// and safety should come to me"). NS1 a repeating condition is one notice when it starts; NS2 one more when it clears;
// NS3 life and safety, attacks on the controls and a tripped breaker always arrive, every time; NS4 daily reports and open conditions go into the one daily summary; NS5 members'
// notices are untouched; NS6 a model no reviewer uses is a status, not an alert; NS7 and NS8 Feodo is judged by its own
// rhythm: an old or empty list is upstream being quiet, recorded, not alerted; other feeds still alert. After the
// independent review of #218: NS9 every dated administrators' alert key in db/migrations is classified (always, a
// daily report, or a reviewed condition); NS10 a repeat that says something new is sent; NS11 an older stamp never
// moves a condition back (the broker's watch); NS12 folded reports reach the SIEM; NS13 a one-off dated event gets no
// "Cleared" notice.
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const postgres = require('postgres');
const db = require('../db');

const SERVER = process.env.TEST_DATABASE_URL;
if (!SERVER) {
  if (process.env.CI) test('the notice signal tests need TEST_DATABASE_URL in CI', () => assert.fail('TEST_DATABASE_URL is not set'));
  else test('the notice signal tests against a database', { skip: 'set TEST_DATABASE_URL to a Postgres server to run them' }, () => {});
  return;
}
const fs = require('fs');
const path = require('path');
const { migrate } = require('../scripts/migrate');
const { trustSystem } = require('./helpers');
const NAME = 'dog_nsg_' + crypto.randomBytes(4).toString('hex');
const WEB = NAME + '_web';
const PW = crypto.randomBytes(18).toString('base64url');
const at = (d, user, password) => { const u = new URL(SERVER); u.pathname = '/' + d; if (user) { u.username = user; u.password = password; } return u.toString(); };
let server, su, web;
const q = (s, p) => su.unsafe(s, p);
const anon = (fn) => db.tx(web, { actor: 'anon' }, fn);
// The one way the database leaves a notice (011), as the producers call it.
const notify = async (key, title = 'T ' + key) => (await q(`select app.notify(null, 'alert', $1, 'body', '/admin', null, null, $2) as ok`, [title, key]))[0].ok;
const sent = async (like) => (await q(`select dedupe_key, title, body from app.notices where member_id is null and dedupe_key like $1 order by created_at, dedupe_key`, [like]));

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

test('NS1 a condition sent again each day is one notice when it starts; later days are counted, not sent', async () => {
  assert.strictEqual(await notify('invariant:b:2026-12-14', 'A rule that must never break: a level nobody gave'), true);
  assert.strictEqual(await notify('invariant:b:2026-12-14'), false, 'the same day again: already sent, as before');
  for (const d of ['15', '16', '17', '18', '19', '20']) await notify('invariant:b:2026-12-' + d, 'A rule that must never break: a level nobody gave');
  assert.strictEqual(await notify('invariant:b:2026-12-20'), false, 'a repeat inside a counted day is still "already sent"');
  const n = await sent('invariant:b:%');
  assert.strictEqual(n.length, 1, 'seven days, one notice: ' + JSON.stringify(n.map((x) => x.dedupe_key)));
  assert.match(n[0].body, /Sent once while this lasts/);
  const [c] = await q(`select open, periods, period::text from app.notice_conditions where cond_key = 'invariant:b'`);
  assert.deepStrictEqual([c.open, c.periods, c.period], [true, 7, '1 day']);
  // The same rule applies to every family, the agent-limit alerts included, and to hourly keys.
  const a = crypto.randomUUID();
  for (const d of ['2026-12-19', '2026-12-20']) await notify(`agentlimit:${a}:${'f'.repeat(32)}:${d}`, 'This agent reached its limit');
  assert.strictEqual((await sent('agentlimit:%')).length, 1);
  for (const h of ['2026122010', '2026122011', '2026122012']) await notify('alert:volume:o1:' + h, 'Unusual volume from one owner');
  assert.strictEqual((await sent('alert:volume:o1:%')).length, 1);
  assert.strictEqual((await q(`select period::text p from app.notice_conditions where cond_key = 'alert:volume:o1'`))[0].p, '01:00:00');
  // A key with no period stamp is a single event: always sent.
  for (const id of [crypto.randomUUID(), crypto.randomUUID()]) await notify('route:human:' + id);
  assert.strictEqual((await sent('route:human:%')).length, 2);
});

test('NS2 a condition not seen for a period and a half clears with one notice, and can start again', async () => {
  await notify('route:person:20261218', 'Items wait in the person\'s inbox');
  await notify('route:person:20261219', 'Items wait in the person\'s inbox');
  assert.strictEqual((await anon((t) => t`select app.notice_sweep() as n`))[0].n >= 0, true);
  assert.strictEqual((await sent('notice-cleared:%')).filter((x) => /person/.test(x.title)).length, 0, 'still within its period');
  await q(`update app.notice_conditions set last_seen = now() - interval '37 hours' where cond_key = 'route:person'`);
  await anon((t) => t`select app.notice_sweep()`);
  await anon((t) => t`select app.notice_sweep()`);
  const cl = (await sent('notice-cleared:%')).filter((x) => /person/.test(x.title));
  assert.strictEqual(cl.length, 1, 'one notice when it clears');
  assert.match(cl[0].title, /^Cleared: Items wait/);
  assert.match(cl[0].body, /on 2 days/);
  await notify('route:person:20261222', 'Items wait in the person\'s inbox');
  assert.strictEqual((await sent('route:person:%')).length, 2, 'starting again is a new notice');
  // Only the timer sweeps.
  await assert.rejects(db.tx(web, { actor: 'admin', memberId: crypto.randomUUID(), session: 'x', fresh: true }, (t) => t`select app.notice_sweep()`), /./);
});

test('NS3 life and safety, attacks on the controls and a tripped breaker always arrive, every time', async () => {
  for (const d of ['2026-12-19t13', '2026-12-19t14']) {
    // An hourly key (115's, lower-cased by 119): every hour's breaker alert is sent.
    assert.strictEqual(await notify('cso:breaker:' + d, 'The CSO\'s breaker: more than 10 containments in an hour'), true);
  }
  assert.deepStrictEqual((await sent('cso:breaker:%')).map((x) => x.dedupe_key), ['cso:breaker:2026-12-19t13', 'cso:breaker:2026-12-19t14']);
  for (const k of ['route:off:post:20261219', 'route:off:post:20261220', 'audit:fail:x:y:2026121913', 'audit:fail:x:y:2026121914',
    'wall-failopen-spike:2026-12-19t13', 'wall-failopen-spike:2026-12-19t14', 'watch:hours:' + crypto.randomUUID() + ':2026-12-19']) await notify(k);
  assert.strictEqual((await sent('route:off:%')).length, 2);
  assert.strictEqual((await sent('audit:fail:%')).length, 2);
  assert.strictEqual((await sent('wall-failopen-spike:%')).length, 2);
  for (const id of [crypto.randomUUID(), crypto.randomUUID()]) await notify('cso:safety:' + id, 'Life or safety: the CSO needs you on a post');
  assert.strictEqual((await sent('cso:safety:%')).length, 2);
  assert.ok((await sent('cso:%')).every((x) => !/Sent once while this lasts/.test(x.body)));
  const [r] = await q(`select treatment from app.notice_rules where prefix = 'cso:safety:'`);
  assert.strictEqual(r.treatment, 'always');
  // The review's blocker: a new incident of these kinds is never hidden behind an open one.
  for (const k of ['egress:key:', 'alert:broker:busy:', 'reach-sybil:', 'alert:signups:', 'siem-push:', 'invariant:b3:']) {
    for (const d of ['2026121913', '2026121914']) await notify(k + d, 'Same words ' + k);
    assert.strictEqual((await sent(k + '%')).length, 2, k);
  }
});

test('NS4 daily reports and open conditions go into the one daily summary', async () => {
  assert.strictEqual(await notify('review:digest:2026-12-19', 'Daily review digest: 3 in lane A, 2 in lane B'), true);
  assert.strictEqual(await notify('review:digest:2026-12-19'), false, 'once a day, as before');
  await notify('cso:contained:2026-12-19', 'The CSO contained items today');
  assert.strictEqual((await sent('review:digest:%')).length + (await sent('cso:contained:%')).length, 0, 'not sent on their own');
  await q(`insert into app.source_status (source, kind, state, detail) values ('feodo', 'feed', 'quiet', 'newest entry 2026-03-12')
           on conflict (source) do update set state = 'quiet', detail = excluded.detail, alerted = false, checked_at = now()`);
  await notify('route:log_size:20261217', 'The route log is large');
  await notify('route:log_size:20261218', 'The route log is large');
  await q(`update app.notice_conditions set last_seen = now() - interval '2 days' where cond_key = 'route:log_size'`);
  await q(`update app.summary_state set last_day = null`);
  await anon((t) => t`select app.daily_summary()`);
  const [d] = await sent('daily:%');
  assert.match(d.body, /Still open \(sent once, when each started\): .*A rule that must never break: a level nobody gave \(7 days since /);
  assert.match(d.body, /Reports: .*Daily review digest: 3 in lane A, 2 in lane B/);
  assert.match(d.body, /Cleared since the last summary: .*The route log is large/);
  assert.match(d.body, /Upstream status, not alerts: .*feodo quiet \(newest entry 2026-03-12\)/);
  assert.ok(d.body.length <= 2000);
  // The next summary lists a report only if a new one came.
  await q(`update app.summary_state set last_day = null; delete from app.notices where dedupe_key like 'daily:%'`);
  await anon((t) => t`select app.daily_summary()`);
  const [d2] = await sent('daily:%');
  assert.doesNotMatch(d2.body, /Reports:/);
  assert.doesNotMatch(d2.body, /Cleared since the last summary/);
});

test('NS5 members\' own notices are untouched', async () => {
  const [m] = await q(`insert into app.members (display_name, trust_level) values ('NS5 member', 1) returning id`);
  for (const d of ['20261219', '20261220']) await q(`select app.notify($1, 'challenge', 't', 'b', null, null, null, $2)`, [m.id, 'mine:x:' + d]);
  const [{ n }] = await q(`select count(*)::int n from app.notices where member_id = $1 and dedupe_key like 'mine:x:%'`, [m.id]);
  assert.strictEqual(n, 2);
});

test('NS6 the gateway check: a refused model no reviewer uses is a status; one a reviewer uses is an alert', async () => {
  await q(`delete from app.notices where dedupe_key like 'gateway-check:%'`);
  await anon((t) => t`select app.gateway_check_record(${JSON.stringify([{ model: 'openai/gpt-5.5', status: '403', message: 'Model not allowed' }, { model: 'mistral/ministral-14b', status: '200' }])}::text::jsonb)`);
  assert.strictEqual((await sent('gateway-check:%')).length, 0, 'nothing to send: no reviewer uses it');
  const [s] = await q(`select state, detail, alerted from app.source_status where source = 'model:openai/gpt-5.5'`);
  assert.deepStrictEqual([s.state, s.alerted], ['refused', false]);
  assert.match(s.detail, /403: Model not allowed; no reviewer uses it/);
  const [r] = await q(`select model from app.oversight_roles where mode = 'on' limit 1`);
  if (!r) await q(`update app.oversight_roles set mode = 'on' where role = (select role from app.oversight_roles limit 1)`);
  const [used] = await q(`select model from app.oversight_roles where mode = 'on' limit 1`);
  await anon((t) => t`select app.gateway_check_record(${JSON.stringify([{ model: used.model, status: '403', message: 'no' }])}::text::jsonb)`);
  const g = await sent('gateway-check:%');
  assert.strictEqual(g.length, 1);
  assert.match(g[0].title, /^AI Gateway check: 1 model\(s\) a reviewer uses refused$/);
});

const version = async (sources, feeds) => {
  await q(`update app.wiki_versions set status = 'kept' where status = 'active'`);
  const [v] = await q(`insert into app.wiki_versions (status, entries, packages, indicators, sources) values ('active', 1, 0, 1, $1::text::jsonb) returning id`, [JSON.stringify(sources)]);
  let i = 0;
  for (const [src, n] of Object.entries(feeds)) {
    for (let j = 0; j < n; j++) await q(`insert into app.wiki_indicators (version_id, kind, value, source) values ($1, 'ip', $2, $3)`, [v.id, `198.51.${i}.${j + 1}`, src]);
    i++;
  }
  return v.id;
};

test('NS7 the wiki\'s health: Feodo old or empty is upstream status; another feed empty or old is still an alert', async () => {
  await q(`delete from app.notices where dedupe_key like 'wiki-health:%'`);
  await version({ feodo: 0, certpl: 0, spamhaus: 5, newest: { feodo: '2026-03-12', spamhaus: '2026-01-01' } }, { spamhaus: 1 });
  const [{ h }] = await anon((t) => t`select app.wiki_health_check() as h`);
  assert.ok(!h.problems.some((p) => p.includes('feodo')), JSON.stringify(h.problems));
  assert.ok(h.upstream.includes('empty: feodo') && h.upstream.includes('quiet: feodo newest entry 2026-03-12'), JSON.stringify(h.upstream));
  assert.ok(h.problems.includes('empty: certpl') && h.problems.includes('old: spamhaus newest entry 2026-01-01'), JSON.stringify(h.problems));
  const notes = await sent('wiki-health:%');
  assert.deepStrictEqual(notes.map((x) => x.dedupe_key.replace(/:\d{4}-\d{2}-\d{2}$/, '')).sort(), ['wiki-health:empty:certpl', 'wiki-health:old:spamhaus']);
  const [f] = await q(`select state, alerted from app.source_status where source = 'feodo'`);
  assert.deepStrictEqual([f.state, f.alerted], ['empty', false]);
  const [rh] = await q(`select newest_max_age, can_be_empty from app.source_rhythm where source = 'feodo'`);
  assert.deepStrictEqual([rh.newest_max_age, rh.can_be_empty], [null, true]);
});

test('NS8 the feed floor: Feodo falling to nothing is upstream status; another feed falling is an alert', async () => {
  await q(`delete from app.wiki_feed_counts; delete from app.notices where dedupe_key like 'wiki-floor:%'`);
  await version({}, { feodo: 5, urlhaus: 10 });
  await anon((t) => t`select app.wiki_feed_floor_check()`);
  await version({}, { urlhaus: 1 });
  const [{ d }] = await anon((t) => t`select app.wiki_feed_floor_check() as d`);
  assert.ok(!d.problems.some((p) => p.startsWith('feodo')), JSON.stringify(d.problems));
  assert.ok(d.problems.some((p) => p.startsWith('urlhaus')), JSON.stringify(d.problems));
  const [f] = await q(`select state from app.source_status where source = 'feodo'`);
  assert.strictEqual(f.state, 'fell');
});

// ---- After the independent review of #218 (at 44301ee) ----
// The reviewed list of conditions: dated administrators' alerts that may be collapsed to one notice while they last.
// A dated key that is neither here nor in app.notice_rules fails NS9, so a new security alert gets a decision first.
const CONDITIONS = ['jevsflag-outage:', 'agentholds:', 'agentkey:posted:alert:', 'agentlimit:', 'alert:broker:failed:', 'alert:contained:', 'alert:repeat:',
  'alert:timers:failed:', 'alert:timers:other:', 'alert:volume:', 'audit:capacity:', 'audit:copy:', 'audit:sizefail:',
  'audit:weekly:', // its ISO-week stamp isn't read as a period: every week's report is sent
  'banlink:off:', 'banlink:on:', 'cso:off:', 'egress:fail:', 'engine:trouble:', 'gateway-check:', 'h1:', 'heal:stale:', 'invariant:',
  'log.proposals.cap.', 'log.stale.', 'model-failover:', 'reach-overran:', 'reach-self-attack:', 'review:alert:', 'route-fn:', 'route:fail:',
  'route:failed:', 'route:lock_wait:', 'route:log_size:', 'route:person:', 'route:stalled:', 'sec:cap:', 'sec:fail:', 'secondlook:week:',
  'thirdlook:released:', 'threat:fail:wall:', 'watchtower:', 'heal:held:', 'wall:words:', 'wiki-floor:', 'wiki-health:', 'work:github-limit:', 'work:ledger:', 'work:waiting:'];

// Every app.notify(null, 'alert', ..., key) in db/migrations: the key's expression (its last argument).
function alertKeys() {
  const dir = path.join(__dirname, '..', 'db', 'migrations');
  const out = [];
  for (const f of fs.readdirSync(dir).filter((x) => x.endsWith('.sql'))) {
    const s = fs.readFileSync(path.join(dir, f), 'utf8');
    const re = /app\.notify\(\s*null\s*,\s*'alert'/gi;
    let m;
    while ((m = re.exec(s))) {
      let i = m.index + m[0].length, depth = 1, q = false, last = i;
      for (; i < s.length && depth > 0; i++) {
        const ch = s[i];
        if (ch === "'") { if (q && s[i + 1] === "'") { i++; continue; } q = !q; continue; }
        if (q) continue;
        if (ch === '-' && s[i + 1] === '-') { while (i < s.length && s[i] !== '\n') i++; continue; } // a SQL comment
        if (ch === '(') depth++;
        else if (ch === ')') depth--;
        else if (ch === ',' && depth === 1) last = i + 1;
      }
      const expr = s.slice(last, i - 1).replace(/\s+/g, ' ').trim();
      const lit = (expr.match(/'([^']*)'/g) || []).map((x) => x.slice(1, -1)).find((x) => /^[a-z][a-z0-9_.:-]*$/.test(x));
      out.push({ file: f, expr, prefix: lit || null, dated: /to_char|\btoday\b|\bday\b|current_date|\bwk\b|hour_key/.test(expr) });
    }
  }
  return out;
}

test('NS9 every dated administrators\' alert key in db/migrations is always sent, a daily report, or a reviewed condition', async () => {
  const keys = alertKeys();
  assert.ok(keys.length > 150, 'the parser found the call sites: ' + keys.length);
  const rules = (await q(`select prefix, treatment from app.notice_rules`));
  const ruleOf = (p) => rules.filter((r) => p.startsWith(r.prefix)).sort((a, b) => b.prefix.length - a.prefix.length)[0];
  const unclassified = [];
  for (const k of keys.filter((x) => x.dated)) {
    if (!k.prefix) { unclassified.push(k.file + ': ' + k.expr); continue; }
    if (ruleOf(k.prefix)) continue;
    if (!CONDITIONS.some((c) => k.prefix.startsWith(c))) unclassified.push(k.file + ': ' + k.prefix);
  }
  assert.deepStrictEqual(unclassified, [], 'classify each in app.notice_rules or the reviewed CONDITIONS list');
  // Life and safety and the attacks on the controls are always sent, whatever their key carries.
  for (const p of ['cso:safety:', 'cso:alert:', 'cso:breaker:', 'route:lateral:', 'route:off:', 'audit:chain', 'audit:fail:', 'heal:decoy',
    'review:canary', 'wall-failopen', 'wall:words:fail:', 'watch:', 'egress:key:', 'alert:broker:busy:', 'reach-sybil:', 'alert:signups:', 'siem-push:', 'invariant:b3:']) {
    assert.strictEqual(ruleOf(p) && ruleOf(p).treatment, 'always', p);
  }
});

test('NS10 a later alert of an open condition that says something different is sent, not only counted', async () => {
  await notify('route:stalled:wall:20261218', 'A route stalled: wall to third_look');
  await notify('route:stalled:wall:20261219', 'A route stalled: wall to third_look');
  assert.strictEqual((await sent('route:stalled:wall:%')).length, 1, 'the same words: counted');
  await notify('route:stalled:wall:20261220', 'A route stalled: wall to second_look');
  const s2 = await sent('route:stalled:wall:%');
  assert.deepStrictEqual(s2.map((x) => x.dedupe_key), ['route:stalled:wall:20261218', 'route:stalled:wall:20261220'], 'new words: sent');
  const [c] = await q(`select periods, last_sent from app.notice_conditions where cond_key = 'route:stalled:wall'`);
  assert.deepStrictEqual([c.periods, c.last_sent], [3, '20261220']);
});

test('NS11 the broker\'s watch (last hour and this hour, every minute) counts two periods and records each once', async () => {
  await trustSystem(su);
  await q(`delete from app.broker_uses; insert into app.broker_uses (hour, failed) values
           (date_trunc('hour', now()) - interval '1 hour', 2), (date_trunc('hour', now()), 3)`);
  for (let i = 0; i < 3; i++) await db.tx(web, { actor: 'system' }, (t) => t`select app.broker_watch_job()`);
  const [c] = await q(`select periods from app.notice_conditions where cond_key = 'alert:broker:failed'`);
  assert.strictEqual(c.periods, 2);
  const [{ n }] = await q(`select count(*)::int n from app.siem_events where detail ->> 'dedupe' like 'alert:broker:failed:%'`);
  assert.strictEqual(n, 2, 'no duplicate security events');
});

test('NS12 a daily report folded into the summary still reaches the security event log', async () => {
  await notify('wall:held:2026-12-18', 'Posts held over 24 hours');
  await notify('wall:held:2026-12-17', 'Posts held over 24 hours');
  const ev = await q(`select detail ->> 'dedupe' d from app.siem_events where detail ->> 'dedupe' like 'wall:held:%'`);
  assert.deepStrictEqual(ev.map((x) => x.d), ['wall:held:2026-12-18'], 'kept once; an older day is not kept again');
  assert.strictEqual((await sent('wall:held:%')).length, 0);
});

test('NS13 a one-off dated event closes without a "Cleared" notice; a repeating one gets one', async () => {
  await notify('secondlook:week:20261214', 'The week in Second Look');
  await notify('reach-self-attack:2026-12-18', 'Earned Reach self-attack: 1 check(s) failed');
  await notify('audit:sizefail:20261217', 'The audit log is near its size');
  await notify('audit:sizefail:20261218', 'The audit log is near its size');
  await q(`update app.notice_conditions set last_seen = now() - interval '9 days'
           where cond_key in ('secondlook:week', 'reach-self-attack', 'audit:sizefail')`);
  await anon((t) => t`select app.notice_sweep()`);
  const cl = (await sent('notice-cleared:%')).map((x) => x.title);
  assert.ok(cl.includes('Cleared: The audit log is near its size'), JSON.stringify(cl));
  assert.ok(!cl.some((t) => /Second Look|self-attack/.test(t)), JSON.stringify(cl));
  const closed = await q(`select count(*)::int n from app.notice_conditions where cond_key in ('secondlook:week', 'reach-self-attack') and not open`);
  assert.strictEqual(closed[0].n, 2);
});
