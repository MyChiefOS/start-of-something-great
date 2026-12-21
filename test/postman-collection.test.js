// The outside-in security collection (security/postman/, .github/workflows/security-outside.yml; Aaron, Dec 20, 2026):
// it covers every protected route in openapi.json and every reviewer function, it never carries a credential, its
// variables come from the repository, and the workflow installs Newman pinned and without install scripts.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const vars = require('../scripts/postman-vars');

const ROOT = path.join(__dirname, '..');
const COLLECTION = JSON.parse(fs.readFileSync(path.join(ROOT, 'security/postman/dayonegreat-security.postman_collection.json'), 'utf8'));
const requests = [];
(function walk(items) { for (const i of items) (i.item ? walk(i.item) : requests.push(i)); })(COLLECTION.item);
const target = (r) => r.request.url.raw.replace(/^\{\{\w+\}\}/, '').split('?')[0];

test('the collection is Postman v2.1 and every request has tests', () => {
  assert.strictEqual(COLLECTION.info.schema, 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json');
  assert.ok(requests.length > 100);
  for (const r of requests) assert.ok(r.event.some((e) => e.listen === 'test' && e.script.exec.join('\n').includes('pm.test(')), r.name);
});

test('every protected route in openapi.json is tried without a key and must be refused', () => {
  const openapi = JSON.parse(fs.readFileSync(path.join(ROOT, 'openapi.json'), 'utf8'));
  for (const [p, ops] of Object.entries(openapi.paths)) for (const [m, op] of Object.entries(ops)) {
    if (!op || typeof op !== 'object' || !op.responses || op.security) continue;
    const r = requests.find((x) => x.request.method === m.toUpperCase() && target(x) === p);
    assert.ok(r, 'no request for ' + m.toUpperCase() + ' ' + p);
    assert.match(r.event.find((e) => e.listen === 'test').script.exec.join('\n'), /\[401,403\]/, p);
  }
});

test('every reviewer function is checked for 405 and main\'s digest, and the digest comes from the repository', () => {
  const env = vars.environment();
  const fns = fs.readdirSync(path.join(ROOT, 'supabase/functions')).filter((n) => n.startsWith('dog-rt-'));
  assert.strictEqual(fns.length, 9);
  for (const fn of fns) {
    const r = requests.find((x) => x.request.method === 'GET' && target(x) === '/' + fn);
    assert.ok(r, fn);
    const t = r.event.find((e) => e.listen === 'test').script.exec.join('\n');
    assert.match(t, /\[405\]/);
    assert.ok(t.includes("pm.variables.get('digest_" + fn + "')"), fn);
    const want = /SOURCE_DIGEST = "([0-9a-f]{64})"/.exec(fs.readFileSync(path.join(ROOT, 'supabase/functions', fn, 'source-digest.mjs'), 'utf8'))[1];
    assert.strictEqual(env.values.find((v) => v.key === 'digest_' + fn).value, want);
  }
  const cv = COLLECTION.variable.filter((v) => v.key.startsWith('digest_'));
  assert.ok(cv.every((v) => v.value === ''), 'the collection hardcodes no digest');
});

test('no request carries a credential', () => {
  for (const r of requests) {
    for (const h of r.request.header || []) assert.doesNotMatch(h.key, /^(authorization|cookie|x-api-key|apikey)$/i, r.name);
    assert.ok(!r.request.auth, r.name);
    assert.doesNotMatch(JSON.stringify(r), /dogk_|Bearer [A-Za-z0-9]|eyJ[A-Za-z0-9_-]{10,}/, r.name);
  }
  assert.ok(!COLLECTION.auth);
});

test('the workflow pins Newman, installs it without scripts, reads only, and fails only on the schedule', () => {
  const y = fs.readFileSync(path.join(ROOT, '.github/workflows/security-outside.yml'), 'utf8');
  assert.match(y, /npm install [^\n]*--ignore-scripts[^\n]*newman@\d+\.\d+\.\d+\n/);
  assert.match(y, /^permissions:\n {2}contents: read\n\n/m);
  assert.match(y, /node scripts\/postman-vars\.js/);
  assert.match(y, /if \[ "\$EVENT" = schedule \]; then exit 1; fi/);
  assert.match(y, /github\.repository_id == 1418125608/);
  for (const m of y.matchAll(/^\s+run: (.*)$/gm)) assert.doesNotMatch(m[1], /\$\{\{/);
});

test('postman-vars refuses a non-https site and a function without a digest', () => {
  assert.throws(() => vars.environment({ site: 'http://dayonegreat.com' }), /https/);
  const tmp = fs.mkdtempSync(path.join(require('os').tmpdir(), 'pv-'));
  fs.mkdirSync(path.join(tmp, 'f'));
  fs.writeFileSync(path.join(tmp, 'f', 'index.ts'), '');
  assert.throws(() => vars.digests(tmp), /no SOURCE_DIGEST/);
});
