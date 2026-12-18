// Every path the security scan is told to check must exist; a deleted file left in the list stops the scan in CI (found Oct 16, 2026: act.js).
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

test('every path in the Semgrep step of checks.yml exists', () => {
  const root = path.join(__dirname, '..');
  const yml = fs.readFileSync(path.join(root, '.github/workflows/checks.yml'), 'utf8');
  const lines = yml.split('\n').filter((l) => /semgrep scan/.test(l));
  assert.ok(lines.length > 0, 'no Semgrep step found');
  for (const l of lines) {
    const paths = l.split('--error')[1].trim().split(/\s+/);
    for (const p of paths) assert.ok(fs.existsSync(path.join(root, p)), 'checks.yml scans a path that does not exist: ' + p);
  }
});

// Dec 18 audit: the reviewers' failover (oversight/), the healer (heal/) and the red-team copy (redteam/) were not scanned.
test('the Semgrep step scans oversight/, heal/ and redteam/, and every server-side code folder', () => {
  const root = path.join(__dirname, '..');
  const l = fs.readFileSync(path.join(root, '.github/workflows/checks.yml'), 'utf8').split('\n').find((x) => /semgrep scan/.test(x));
  const scanned = new Set(l.split('--error')[1].trim().split(/\s+/));
  for (const p of ['api/', 'db/', 'scripts/', 'oversight/', 'heal/', 'redteam/', 'wall/', 'secondlook/', 'thirdlook/']) assert.ok(scanned.has(p), p + ' is not scanned');
});

// Dec 18: the merge runs of #177 and #185 were "cancelled" because the checks job hit timeout-minutes: 15 while the
// suite and Semgrep took 13 to 15 minutes (runs 46560534270 and 50282591911), not by the concurrency group.
test('the checks job has room for the full suite (timeout of at least 30 minutes) and main runs are never replaced', () => {
  const root = path.join(__dirname, '..');
  const yml = fs.readFileSync(path.join(root, '.github/workflows/checks.yml'), 'utf8');
  const job = yml.split('\n  checks:\n')[1];
  const m = /\n {4}timeout-minutes: (\d+)[ \n]/.exec(job);
  assert.ok(m, 'the checks job has no timeout-minutes');
  assert.ok(Number(m[1]) >= 30, 'the checks job times out at ' + m[1] + ' minutes, below the suite\'s running time plus margin');
  assert.match(yml, /group: checks-\$\{\{ github\.event_name == 'pull_request' && github\.ref \|\| github\.run_id \}\}/);
});
