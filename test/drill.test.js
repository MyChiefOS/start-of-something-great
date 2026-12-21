// The assurance drill runs in CI on every pull request, so a change that breaks one of the defenses in
// harness/ACTIVE-DEFENSE.md is caught before it merges (Aaron, Dec 21, 2026). The drill builds its own throwaway
// database, as redteam/copy.js does; it never touches production.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

const SERVER = process.env.TEST_DATABASE_URL;
const root = path.join(__dirname, '..');

test('the drill\'s cases each name the line of ACTIVE-DEFENSE.md they prove', () => {
  const { cases } = require('../drill/cases');
  assert.ok(cases.length >= 18, 'the drill covers the design, case by case');
  const ids = new Set();
  for (const k of cases) {
    assert.ok(/^D\d\d$/.test(k.id), 'a case id is D<nn>: ' + k.id);
    assert.ok(!ids.has(k.id), 'no two cases share an id: ' + k.id);
    ids.add(k.id);
    assert.ok(k.line && k.line.length > 10, k.id + ' names the line it proves');
    assert.ok(k.proves && k.proves.length > 10, k.id + ' says what it proves');
    assert.strictEqual(typeof k.run, 'function');
  }
});

test('the drill never names production: no live address, no secret, no deployment', () => {
  for (const f of ['run.js', 'cases.js']) {
    const text = fs.readFileSync(path.join(root, 'drill', f), 'utf8');
    for (const bad of ['dayonegreat.com', 'supabase.co', 'vercel.app', 'SUPABASE_', 'VERCEL_', 'CRON_SECRET']) {
      assert.ok(!text.includes(bad), 'drill/' + f + ' must not name ' + bad);
    }
  }
});

test('the drill\'s workflow follows the repository\'s rules', () => {
  const yml = fs.readFileSync(path.join(root, '.github/workflows/drill.yml'), 'utf8');
  assert.match(yml, /permissions: \{\}/, 'no permissions by default');
  assert.match(yml, /github\.repository_id == 1418125608/, 'the repository guard');
  assert.match(yml, /npm ci --ignore-scripts/, 'no install scripts');
  for (const use of yml.split('\n').filter((l) => /uses:/.test(l))) {
    assert.match(use, /@[0-9a-f]{40} #/, 'every action is pinned by commit SHA: ' + use.trim());
  }
  // No ${{ }} inside a run: block (it would put GitHub's text into a shell).
  const runs = yml.split(/\n\s+run: /).slice(1);
  for (const block of runs) {
    const body = block.split(/\n\s{0,6}- name:/)[0];
    assert.ok(!/\$\{\{/.test(body), 'no ${{ }} inside a run block');
  }
});

if (!SERVER) {
  if (process.env.CI) test('the drill needs TEST_DATABASE_URL in CI', () => assert.fail('TEST_DATABASE_URL is not set'));
  else test('the drill against a database', { skip: 'set TEST_DATABASE_URL to a Postgres server to run it' }, () => {});
} else {
  test('every defense in ACTIVE-DEFENSE.md behaves as it says', { timeout: 600000 }, async () => {
    const { drill, report } = require('../drill/run');
    const results = await drill(SERVER);
    const failed = results.filter((r) => !r.proved);
    assert.deepStrictEqual(failed.map((f) => f.id), [], '\n' + report(results));
  });
}
