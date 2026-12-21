// A broken JSON body is a 400, never a 500 (Dec 20, 2026: the outside-in security check, PR #217, found 500s on POST
// /api/work/claim, /api/agents, /api/notify/read, /api/engine/forecast and /oauth/token). On Vercel, req.body is a
// getter that throws when the Content-Type says JSON and the body isn't; the requests here have exactly that getter,
// throwing an error with a stack-like message, so a leak would show. Also: 405 answers carry Allow (RFC 9110), and
// /oauth's 8 KB limit holds when Vercel has already parsed the body.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const work = require('../api/work');
const agents = require('../api/agents');
const engine = require('../api/engine');
const notify = require('../api/notify');
const feed = require('../api/feed');
const oauth = require('../api/oauth');
const patch = require('../api/patch');
const body = require('../api/_body');

const ORIGIN = 'https://dayonegreat.com';
const SITE = { host: 'dayonegreat.com', origin: ORIGIN, 'sec-fetch-site': 'same-origin', 'content-type': 'application/json', 'x-vercel-forwarded-for': '203.0.113.9' };

function res() {
  const r = { statusCode: 200, headers: {}, body: '', headersSent: false };
  r.setHeader = (k, v) => { r.headers[k.toLowerCase()] = v; };
  r.getHeader = (k) => r.headers[k.toLowerCase()];
  r.end = (b) => { r.body = b || ''; r.headersSent = true; };
  return r;
}
// A request whose body getter throws, as Vercel's does for malformed JSON.
function badJsonReq(method, query, headers = SITE) {
  const req = { method, url: '/', headers: { ...headers }, query };
  Object.defineProperty(req, 'body', { get() { throw new SyntaxError('Unexpected end of JSON input at JSON.parse (/var/task/node_modules/x.js:1:2)'); } });
  return req;
}
// A database stand-in: nobody is signed in, and every call is recorded.
function recorder() {
  const calls = [];
  return { calls, run: async (ctx) => { calls.push(ctx); return null; } };
}
const SIGNIN_CFG = { ipKey: 'k'.repeat(32), sessionSecret: 's'.repeat(32) };

const CASES = [
  ['POST /api/work/claim', (r, run) => work.handle(badJsonReq('POST', { route: 'claim' }), r, run)],
  ['POST /api/work/tasks', (r, run) => work.handle(badJsonReq('POST', { route: 'tasks' }), r, run)],
  ['POST /api/agents', (r, run) => agents.handle(badJsonReq('POST', { route: '' }), r, run, SIGNIN_CFG)],
  ['POST /api/agents/retire', (r, run) => agents.handle(badJsonReq('POST', { route: 'retire' }), r, run, SIGNIN_CFG)],
  ['POST /api/engine/forecast', (r, run) => engine.handle(badJsonReq('POST', { route: 'forecast' }), r, run)],
  ['POST /api/notify/read', (r, run) => notify.handle(badJsonReq('POST', { route: 'read' }), r, run)],
  ['POST /oauth/token', (r, run) => oauth.handle(badJsonReq('POST', { route: 'token' }), r, run, SIGNIN_CFG)],
  ['POST /oauth/register', (r, run) => oauth.handle(badJsonReq('POST', { route: 'register' }), r, run, SIGNIN_CFG)]
];

for (const [name, call] of CASES) {
  test(name + ': malformed JSON is a 400 "bad JSON", not cached, with nothing of the parser\'s error', async () => {
    const r = res();
    const { run } = recorder();
    await call(r, run);
    assert.strictEqual(r.statusCode, 400, name + ' answered ' + r.statusCode + ': ' + r.body);
    assert.strictEqual(r.headers['cache-control'], 'no-store');
    const b = JSON.parse(r.body);
    if (name.startsWith('POST /oauth')) assert.deepStrictEqual(b, { error: 'invalid_request', error_description: 'bad JSON' });
    else assert.deepStrictEqual(b, { error: 'bad JSON' });
    assert.doesNotMatch(r.body, /Unexpected|var\/task|node_modules|SyntaxError/);
  });
}

test('/api/feed\'s reader: malformed JSON is BAD_JSON, which both POST paths answer with 400 "bad JSON"', async () => {
  // Both POST paths check the sign-in first (an agent key, or a member's session), so the reader is tested directly.
  assert.strictEqual(await feed.readJson(badJsonReq('POST', {})), body.BAD_JSON);
  assert.strictEqual((require('fs').readFileSync(require.resolve('../api/feed'), 'utf8').match(/if \(body === reqBody\.BAD_JSON\) return reply\(res, 400, reqBody\.BAD_JSON_ANSWER\);/g) || []).length, 2);
});

test('POST /api/patch: malformed JSON from the workflow is a 400 "bad JSON"', async () => {
  const r = res();
  const req = badJsonReq('POST', {}, { host: 'dayonegreat.com', 'content-type': 'application/json', authorization: 'Bearer x' });
  await patch.handle(req, r, async () => null, { verify: async () => ({}), gatewayToken: () => 'gw' });
  assert.strictEqual(r.statusCode, 400, r.body);
  assert.deepStrictEqual(JSON.parse(r.body), { error: 'bad JSON' });
});

test('the helper reads the getter once and turns a throw into BAD_JSON; an absent or parsed body passes through', () => {
  let reads = 0;
  const req = {};
  Object.defineProperty(req, 'body', { get() { reads++; throw new SyntaxError('x'); } });
  assert.strictEqual(body.vercelBody(req), body.BAD_JSON);
  assert.strictEqual(reads, 1);
  assert.strictEqual(body.vercelBody({}), undefined);
  const o = { a: 1 };
  assert.strictEqual(body.vercelBody({ body: o }), o);
  assert.deepStrictEqual(body.methodsFor({ 'GET a': 1, 'POST a': 1, 'POST b': 1, 'GET a/b': 1 }, 'a'), ['GET', 'POST']);
});

test('405 answers carry Allow (RFC 9110 15.5.6)', async () => {
  const cases = [
    [(r) => work.handle({ method: 'PATCH', url: '/', headers: SITE, query: { route: 'claim' } }, r, async () => null), 'POST'],
    [(r) => work.handle({ method: 'GET', url: '/', headers: SITE, query: { route: 'claim' } }, r, async () => null), 'POST'],
    [(r) => engine.handle({ method: 'DELETE', url: '/', headers: SITE, query: { route: 'summary' } }, r, async () => null), 'GET'],
    [(r) => agents.handle({ method: 'DELETE', url: '/', headers: SITE, query: { route: '' } }, r, async () => null), 'GET, POST'],
    [(r) => notify.handle({ method: 'PUT', url: '/', headers: SITE, query: { route: '' } }, r, async () => null), 'GET'],
    [(r) => feed.handle({ method: 'DELETE', url: '/', headers: SITE, query: {} }, r, async () => null), 'GET, HEAD, POST'],
    [(r) => require('../api/status')({ method: 'PUT', url: '/', headers: SITE, query: {} }, r), 'GET, HEAD, OPTIONS']
  ];
  for (const [call, want] of cases) {
    const r = res();
    await call(r);
    assert.strictEqual(r.statusCode, 405, r.body);
    assert.strictEqual(r.headers.allow, want);
  }
});

test('/oauth keeps its 8 KB limit when Vercel has already parsed the body', async () => {
  const big = { client_name: 'x', redirect_uris: ['https://a.example/cb'], pad: 'a'.repeat(9000) };
  for (const route of ['register', 'token']) {
    const r = res();
    const req = { method: 'POST', url: '/', headers: { ...SITE }, query: { route }, body: big };
    const { run, calls } = recorder();
    await oauth.handle(req, r, run, SIGNIN_CFG);
    assert.strictEqual(r.statusCode, 400, route + ': ' + r.body);
    assert.strictEqual(JSON.parse(r.body).error, 'invalid_request');
    assert.strictEqual(calls.length, 0, route + ': nothing reached the database');
  }
  const r = res();
  await oauth.handle({ method: 'POST', url: '/', headers: { ...SITE }, query: { route: 'register' }, body: [1, 2] }, r, recorder().run, SIGNIN_CFG);
  assert.strictEqual(r.statusCode, 400, 'an array is not a body');
});
