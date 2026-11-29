// 100 (Resilience): the backup scheduler takes over only while the site is open and Vercel's timer is stale, through
// /api/cron, and alerts each time on the "backup-timer" issue (scripts/backup-timer.js, .github/workflows/backup-timer.yml).
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const bt = require('../scripts/backup-timer');

const ready = (over) => ({ stage: 'public', timers: { last_run_s_ago: 30 }, healer: { last_run_s_ago: 40 }, ...over });

test('BT1: take over only when open and stale (timers or healer past 5 minutes, or never/unreadable)', () => {
  assert.strictEqual(bt.decide(ready()).action, 'fresh');
  assert.strictEqual(bt.decide(ready({ timers: { last_run_s_ago: 301 } })).action, 'take_over');
  assert.strictEqual(bt.decide(ready({ healer: { last_run_s_ago: 900 } })).action, 'take_over');
  assert.strictEqual(bt.decide(ready({ timers: 'never' })).action, 'take_over');
  assert.strictEqual(bt.decide(ready({ timers: 'unreadable' })).action, 'take_over');
  assert.strictEqual(bt.decide(ready({ stage: 'closed', timers: 'closed' })).action, 'none');
  assert.strictEqual(bt.decide(null).action, 'none');
  assert.strictEqual(bt.decide({ error: 'check_failed' }).action, 'none');
});

function fakeGh(openIssue) {
  const calls = [];
  return { calls, listIssues: async () => (openIssue ? [openIssue] : []), ensureLabel: async (n) => calls.push(['label', n]),
    gh: async (path, o) => calls.push([o.method, path, o.body]) };
}
function fakeFetch(readyBody) {
  const urls = [];
  const f = async (url, init) => { urls.push([url, init.headers['user-agent']]); return { status: 200, text: async () => JSON.stringify(url.endsWith('/api/ready') ? readyBody : { ok: true }) }; };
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
