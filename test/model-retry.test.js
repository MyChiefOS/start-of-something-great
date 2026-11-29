// 099 (PR F): every model call through the AI Gateway is retried once for a passing failure (a dropped connection, a
// 429, a 5xx), never for a timeout or another answer (oversight/retry.js).
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { gatewayCall } = require('../oversight/retry');
const roles = require('../oversight/roles');
const sl = require('../secondlook/v1');

const res = (status, body) => ({ status, json: async () => body });
const ok = (content) => res(200, { choices: [{ message: { content } }] });
function fake(seq) {
  const calls = [];
  const fn = async (url, init) => {
    calls.push(init);
    const next = seq[Math.min(calls.length - 1, seq.length - 1)];
    if (next instanceof Error) throw next;
    return next;
  };
  fn.calls = calls;
  return fn;
}
const timeout = () => Object.assign(new Error('t'), { name: 'TimeoutError' });

test('MR1: a 503, a 429 or a dropped connection is tried once more; the second answer stands', async () => {
  for (const first of [res(503), res(429), new Error('socket hang up')]) {
    const f = fake([first, res(200)]);
    const got = await gatewayCall(f, 'https://x', { method: 'POST' }, 1000, { waitMs: 0 });
    assert.strictEqual(got.r.status, 200);
    assert.strictEqual(f.calls.length, 2);
    assert.ok(f.calls[0].signal !== f.calls[1].signal, 'each try has its own timeout');
  }
});

test('MR2: never more than one retry, and none for a timeout or a final answer (403, 400, 200)', async () => {
  let f = fake([res(429), res(429), res(429)]);
  assert.strictEqual((await gatewayCall(f, 'u', {}, 1000, { waitMs: 0 })).r.status, 429);
  assert.strictEqual(f.calls.length, 2);
  f = fake([new Error('a'), new Error('b'), res(200)]);
  assert.strictEqual((await gatewayCall(f, 'u', {}, 1000, { waitMs: 0 })).error, 'network');
  assert.strictEqual(f.calls.length, 2);
  for (const once of [res(403), res(400), res(200), timeout()]) {
    f = fake([once, res(200)]);
    await gatewayCall(f, 'u', {}, 1000, { waitMs: 0 });
    assert.strictEqual(f.calls.length, 1);
  }
  f = fake([timeout(), res(200)]);
  assert.strictEqual((await gatewayCall(f, 'u', {}, 1000, { waitMs: 0 })).error, 'timeout');
});

test('MR3: the reviewers and Second Look use it: a 502 and then an answer gives the answer', async () => {
  const token = 'x'.repeat(40);
  let f = fake([res(502), ok('{"verdict":"ok","reason":"fine"}')]);
  assert.deepStrictEqual(await roles.review({ role: 'exploit_researcher', text: 'work', token, model: 'mistral/ministral-14b', fetchImpl: f }), { verdict: 'ok', reason: 'fine' });
  assert.strictEqual(f.calls.length, 2);
  f = fake([res(500), res(500)]);
  assert.deepStrictEqual(await roles.review({ role: 'classifier', text: 'a post', token, model: 'mistral/ministral-14b', fetchImpl: f }), { error: 'gateway 500' });
  assert.strictEqual(f.calls.length, 2);
  f = fake([new Error('reset'), ok('{}')]);
  const r = await sl.review({ text: 'hello there', token, model: sl.MODELS ? sl.MODELS[0] : undefined, fetchImpl: f });
  assert.strictEqual(f.calls.length, 2, JSON.stringify(r));
});

test('MR4 (review of dee894c): a retry is reported so it counts against the cap; no retry after half the timeout; no call after the run deadline', async () => {
  const { startRun, clearRun, RUN_MS } = require('../oversight/retry');
  let noted = 0;
  let f = fake([res(503), res(200)]);
  await gatewayCall(f, 'u', {}, 1000, { waitMs: 0, onRetry: () => { noted++; } });
  assert.strictEqual(noted, 1);
  // The first try took 600 ms of a 1000 ms timeout: no retry.
  let t = 0;
  const clock = () => t;
  f = fake([res(503), res(200)]);
  const slow = async (u, i) => { t += 600; return f(u, i); };
  assert.strictEqual((await gatewayCall(slow, 'u', {}, 1000, { waitMs: 0, now: clock })).r.status, 503);
  assert.strictEqual(f.calls.length, 1);
  // Past the run's deadline nothing starts; a deadline from a stale run (over 300 s ago) no longer applies.
  startRun();
  f = fake([res(200)]);
  const late = () => Date.now() + RUN_MS + 1000;
  assert.strictEqual((await gatewayCall(f, 'u', {}, 1000, { waitMs: 0, now: late })).error, 'run deadline');
  assert.strictEqual(f.calls.length, 0);
  const stale = () => Date.now() + 400000;
  assert.strictEqual((await gatewayCall(f, 'u', {}, 1000, { waitMs: 0, now: stale })).r.status, 200);
  clearRun();
});
