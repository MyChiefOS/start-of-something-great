// Guardrails round 2 (Aaron, Oct 30: "lets build out your approach and run the loop on it"): the outbound allowlist for
// the site (api/_outbound.js) and the Edge Functions (supabase/functions/_shared/outbound.mjs). A host on the list
// passes; a host off it is still sent, counted and logged (checks alert, never lock out), and reported where a person
// sees it: /api/ready and the uptime monitor for the site, each function's x-outbound-off-list and the daily watch.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const read = (p) => fs.readFileSync(path.join(ROOT, p), 'utf8');
const out = require('../api/_outbound');

test('OB1: the site counts each request on or off its list, sends both, and warns once an hour for a host off it', async () => {
  out._reset();
  const sent = [];
  const g = { fetch: async (u) => { sent.push(String(u)); return { ok: true }; } };
  out.install(g);
  out.install(g); // once only
  const logs = [];
  const realWarn = console.warn;
  console.warn = (x) => logs.push(x);
  try {
    await g.fetch('https://api.github.com/repos/x');
    await g.fetch(new URL('https://ai-gateway.vercel.sh/v1/chat/completions'));
    await g.fetch({ url: 'https://nksagchwpyljvjiwolmp.supabase.co/functions/v1/dog-keys' });
    await g.fetch('https://email.us-east-1.amazonaws.com/v2/email/outbound-emails?secret=1');
    await g.fetch('https://email.us-east-1.amazonaws.com/again');
  } finally {
    console.warn = realWarn;
  }
  assert.strictEqual(sent.length, 5, 'nothing is blocked');
  assert.deepStrictEqual(out.report(), { on_list: 3, off_list: 2, off_list_hosts: ['email.us-east-1.amazonaws.com'] });
  assert.strictEqual(logs.length, 1, 'one warning an hour for each host');
  assert.ok(!logs[0].includes('secret') && !logs[0].includes('/v2/'), 'the host only, never a path or query');
  assert.strictEqual(JSON.parse(logs[0]).alert, 'outbound_off_list');
  out._reset();
});

test('OB2: the hosts Aaron sets (SIEM_URL, MODEL_BACKUP_URL) are allowed, https only; email and X stay off the list', () => {
  const a = out.allowed({ SIEM_URL: 'https://siem.example.org/ingest', MODEL_BACKUP_URL: 'http://plain.example.org/v1' });
  assert.ok(a.has('siem.example.org'));
  assert.ok(!a.has('plain.example.org'), 'not https: not added');
  for (const h of ['api.x.com', 'email.us-east-1.amazonaws.com', 'sns.us-east-1.amazonaws.com']) assert.ok(!out.allowed({}).has(h), h);
  assert.strictEqual(out.hostOf('data:text/plain,hi'), null, 'not a network request');
});

test('OB3: every function of the site loads the allowlist, so every fetch it makes is checked', () => {
  for (const f of fs.readdirSync(path.join(ROOT, 'api')).filter((x) => x.endsWith('.js') && !x.startsWith('_'))) {
    const src = read('api/' + f);
    assert.ok(/require\('\.\.\/db'\)|require\('\.\/_lib'\)|require\('\.\/_outbound'\)/.test(src) || /require\('\.\.\/db\//.test(src), f + ' loads db or _lib');
  }
  assert.match(read('db/index.js'), /require\('\.\.\/api\/_outbound'\);/);
  assert.match(read('api/_lib.js'), /require\('\.\/_outbound'\);/);
  assert.match(read('scripts/uptime.js'), /name: 'Outbound allowlist', path: '\/api\/ready'/);
});

test('OB4: each Edge Function names only the hosts it needs, reports its off-list count, and the daily watch reads it', async () => {
  const want = {
    jevs: ['token.actions.githubusercontent.com'], 'dog-github': ['token.actions.githubusercontent.com'],
    'dog-copy': ['token.actions.githubusercontent.com', 'raw.githubusercontent.com'],
    'dog-keys': ['oidc.vercel.com'], 'dog-pay': ['api.stripe.com'],
    'dog-rt-audit-copy': ['oidc.vercel.com', 'vercel.com']
  };
  // dog-migrate, production's runner, stays byte for byte main's own file (Aaron, Nov 10; test/preview-migrate.test.js),
  // so it carries no allowlist: its one outbound host is raw.githubusercontent.com, fixed in its code (RISKS.md RK181).
  const dirs = fs.readdirSync(path.join(ROOT, 'supabase/functions')).filter((d) => d !== 'dog-migrate' && fs.existsSync(path.join(ROOT, 'supabase/functions', d, 'index.ts')));
  assert.ok(dirs.length >= 14);
  assert.doesNotMatch(read('supabase/functions/dog-migrate/index.ts'), /outbound/);
  for (const d of dirs) {
    const src = read('supabase/functions/' + d + '/index.ts');
    const m = src.match(/install\("([a-z-]+)", \[([^\]]*)\]\);/);
    assert.ok(m, d + ' installs the allowlist');
    assert.strictEqual(m[1], d);
    const hosts = [...m[2].matchAll(/"([a-z0-9.-]+)"/g)].map((x) => x[1]);
    if (want[d]) assert.deepStrictEqual(hosts, want[d], d);
    else assert.deepStrictEqual(hosts, ['oidc.vercel.com', 'ai-gateway.vercel.sh'], d + ' (a component: identity keys and models, and MODEL_BACKUP_URL if set)');
    assert.match(src, /"x-outbound-off-list": String\(offList\(\)\)/, d);
  }
  const E = await import('../supabase/functions/_shared/outbound.mjs');
  E._reset();
  const sent = [];
  const g = { fetch: async (u) => { sent.push(u); return {}; } };
  E.install('t', ['oidc.vercel.com', E.settingHost('https://backup.example.org/v1'), E.settingHost('nope')], g);
  const logs = [];
  const realWarn = console.warn;
  console.warn = (x) => logs.push(x);
  try {
    await g.fetch('https://oidc.vercel.com/x'); await g.fetch('https://backup.example.org/v1'); await g.fetch('https://evil.example.com/?k=v');
  } finally { console.warn = realWarn; }
  assert.strictEqual(sent.length, 3, 'never blocked');
  assert.strictEqual(E.offList(), 1);
  assert.strictEqual(JSON.parse(logs[0]).host, 'evil.example.com');
  E._reset();
  assert.match(read('.github/workflows/watch.yml'), /tolower\(\$1\) == "x-outbound-off-list"/);
});
