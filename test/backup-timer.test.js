// 100 (Resilience): the backup scheduler takes over only while the site is open and Vercel's timer is stale, through
// /api/cron, and alerts each time on the "backup-timer" issue (scripts/backup-timer.js, .github/workflows/backup-timer.yml).
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const bt = require('../scripts/backup-timer');

const ready = (over) => ({ stage: 'public', timers: { last_run_s_ago: 30 }, healer: { last_run_s_ago: 40 }, ...over });

test('BT1: take over only when open and freshly read as stale (timers or healer past 5 minutes, or never); a read error is its own case', () => {
  assert.strictEqual(bt.decide(ready()).action, 'fresh');
  assert.strictEqual(bt.decide(ready({ timers: { last_run_s_ago: 301 } })).action, 'take_over');
  assert.strictEqual(bt.decide(ready({ healer: { last_run_s_ago: 900 } })).action, 'take_over');
  assert.strictEqual(bt.decide(ready({ timers: 'never' })).action, 'take_over');
  assert.deepStrictEqual(bt.decide(ready({ timers: 'unreadable' })), { action: 'unreadable', why: 'timers unreadable' });
  assert.strictEqual(bt.decide(ready({ healer: 'unreadable' })).action, 'unreadable');
  assert.strictEqual(bt.decide(ready({ timers: 'unreadable', healer: { last_run_s_ago: 900 } })).action, 'take_over', 'a fresh stale reading still counts');
  assert.strictEqual(bt.decide(ready({ stage: 'closed', timers: 'closed' })).action, 'none');
  assert.strictEqual(bt.decide(null).action, 'none');
  assert.strictEqual(bt.decide({ error: 'check_failed' }).action, 'none');
});

// open: the open issue for every label, or { label: issue }.
function fakeGh(open) {
  const calls = [];
  const of = (q) => { const l = /labels=([^&]+)/.exec(q)[1]; const x = open && !('number' in open) ? open[l] : (l === bt.LABEL ? open : null); return x ? [x] : []; };
  return { calls, listIssues: async (q) => of(q), ensureLabel: async (n) => calls.push(['label', n]),
    gh: async (path, o) => calls.push([o.method, path, o.body]) };
}
// readyBody: one answer, or a list answered in turn (the last one repeats).
function fakeFetch(readyBody) {
  const urls = [];
  const answers = Array.isArray(readyBody) ? [...readyBody] : [readyBody];
  const next = () => (answers.length > 1 ? answers.shift() : answers[0]);
  const f = async (url, init) => { urls.push([url, init.headers['user-agent']]); return { status: 200, text: async () => JSON.stringify(url.endsWith('/api/ready') ? next() : { ok: true }) }; };
  f.urls = urls;
  return f;
}

test('BT2: a takeover calls /api/cron once and opens the alert issue; another comments on it; fresh closes it', async () => {
  let f = fakeFetch(ready({ timers: { last_run_s_ago: 1200 } }));
  let g = fakeGh(null);
  const out = await bt.main({ fetchImpl: f, gh: g });
  assert.strictEqual(out.cron, 200);
  assert.deepStrictEqual(f.urls.map((u) => u[0].replace(/^https:\/\/[^/]+/, '')), ['/api/ready', '/api/cron']);
  assert.ok(f.urls.every((u) => u[1] === bt.UA));
  assert.ok(g.calls.some((c) => c[0] === 'POST' && c[1] === '/issues' && c[2].labels[0] === 'backup-timer'));
  g = fakeGh({ number: 7 });
  await bt.main({ fetchImpl: fakeFetch(ready({ timers: { last_run_s_ago: 1200 } })), gh: g });
  assert.ok(g.calls.some((c) => c[1] === '/issues/7/comments'));
  g = fakeGh({ number: 7 });
  f = fakeFetch(ready());
  await bt.main({ fetchImpl: f, gh: g });
  assert.deepStrictEqual(f.urls.map((u) => u[0].replace(/^https:\/\/[^/]+/, '')), ['/api/ready'], 'fresh: /api/cron is never called');
  assert.ok(g.calls.some((c) => c[0] === 'PATCH' && c[2].state === 'closed'));
});

test('BT3: the workflow runs on main, on a schedule, with only an issue write and no secret but its own token', () => {
  const y = fs.readFileSync(require('path').join(__dirname, '../.github/workflows/backup-timer.yml'), 'utf8');
  assert.match(y, /schedule:/);
  assert.match(y, /github\.ref == 'refs\/heads\/main'/);
  assert.match(y, /issues: write/);
  assert.doesNotMatch(y, /id-token|contents: write|pull_request/);
  assert.deepStrictEqual([...y.matchAll(/secrets\.([A-Z_]+)/g)].map((m) => m[1]), ['GITHUB_TOKEN']);
});

const paths = (f) => f.urls.map((u) => u[0].replace(/^https:\/\/[^/]+/, ''));
const noWait = { retryMs: 20000, wait: async (ms) => { noWait.waited.push(ms); } };
noWait.waited = [];

test('BT4: unreadable twice: read again once after a short wait, then alert on its own issue, never call /api/cron', async () => {
  noWait.waited = [];
  const f = fakeFetch(ready({ timers: 'unreadable' }));
  const g = fakeGh(null);
  const out = await bt.main({ fetchImpl: f, gh: g, ...noWait });
  assert.strictEqual(out.action, 'unreadable');
  assert.deepStrictEqual(noWait.waited, [20000], 'one wait, then one more read');
  assert.deepStrictEqual(paths(f), ['/api/ready', '/api/ready'], '/api/cron is never called');
  const opened = g.calls.find((c) => c[0] === 'POST' && c[1] === '/issues');
  assert.strictEqual(opened[2].title, 'Readiness check couldn\u2019t read the timers');
  assert.deepStrictEqual(opened[2].labels, [bt.READ_LABEL]);
  assert.doesNotMatch(JSON.stringify(g.calls), /Vercel\u2019s timer is stale/, 'not the stale alert');
  // Again, with the read issue open: a comment on it, no new issue.
  const g2 = fakeGh({ [bt.READ_LABEL]: { number: 9 } });
  await bt.main({ fetchImpl: fakeFetch(ready({ healer: 'unreadable' })), gh: g2, ...noWait });
  assert.ok(g2.calls.some((c) => c[1] === '/issues/9/comments'));
  assert.ok(!g2.calls.some((c) => c[1] === '/issues'));
});

test('BT5: unreadable once, then readable: no read alert; fresh closes an open read alert, and stale still takes over', async () => {
  let f = fakeFetch([ready({ timers: 'unreadable' }), ready()]);
  let g = fakeGh({ [bt.READ_LABEL]: { number: 9 } });
  assert.strictEqual((await bt.main({ fetchImpl: f, gh: g, ...noWait })).action, 'fresh');
  assert.deepStrictEqual(paths(f), ['/api/ready', '/api/ready']);
  assert.ok(g.calls.some((c) => c[0] === 'PATCH' && c[1] === '/issues/9' && c[2].state === 'closed'), 'the read alert closes');
  f = fakeFetch([ready({ timers: 'unreadable' }), ready({ timers: { last_run_s_ago: 1200 } })]);
  g = fakeGh(null);
  assert.strictEqual((await bt.main({ fetchImpl: f, gh: g, ...noWait })).action, 'take_over');
  assert.deepStrictEqual(paths(f), ['/api/ready', '/api/ready', '/api/cron']);
  assert.ok(g.calls.some((c) => c[1] === '/issues' && c[2].labels[0] === bt.LABEL));
});

test('BT6: site closed, or /api/ready not answering: nothing is called, no issue is touched', async () => {
  for (const body of [{ stage: 'closed', timers: 'closed', healer: 'closed' }, null, { error: 'check_failed' }]) {
    const f = fakeFetch(body);
    const g = fakeGh({ number: 7 });
    assert.strictEqual((await bt.main({ fetchImpl: f, gh: g, ...noWait })).action, 'none');
    assert.deepStrictEqual(paths(f), ['/api/ready']);
    assert.deepStrictEqual(g.calls, []);
  }
});

test('BT7: the uptime monitor runs the same check as a second trigger, in the same concurrency group, with no new secret', () => {
  const read = (n) => fs.readFileSync(require('path').join(__dirname, '../.github/workflows/' + n), 'utf8');
  const yaml = read('uptime.yml');
  const job = yaml.slice(yaml.indexOf('\n  backup-timer:'));
  assert.match(job, /run: node scripts\/backup-timer\.js/);
  assert.match(job, /concurrency:\s+group: backup-timer\s+cancel-in-progress: false/);
  assert.match(job, /github\.ref == 'refs\/heads\/main'/);
  assert.match(read('backup-timer.yml'), /concurrency:\s+group: backup-timer/);
  assert.deepStrictEqual([...yaml.matchAll(/secrets\.([A-Z_]+)/g)].map((m) => m[1]), ['GITHUB_TOKEN', 'GITHUB_TOKEN']);
  assert.doesNotMatch(yaml, /id-token|contents: write/);
});
