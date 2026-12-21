// What a failed Heal gate run means, and what the gate does about it (Dec 21, 2026: fix PRs piled up, #203 to #215,
// because the gate closed a fix only when the CodeQL proof refused it, and left every other failure open).
//   node scripts/heal-verdict.js gate              the gate's last step: env STEPS (toJSON(steps)), RUNNER_TEMP's logs
//   node scripts/heal-verdict.js log <step> <file> one log: is its failure the fix's, or the infrastructure's?
// Prints JSON. A real failure closes the pull request with a comment that starts "Closed by the Heal gate:" and names
// the failing test or check and the first lines of its error, under 500 characters (scripts/heal-patch.js
// previousRefusal sends it to the writer on the next try). A flake (a runner shutdown, a cancelled step, a network
// error, a package mirror that refused) is run once more, not closed. GitHub refusing the merge of a fix that passed
// everything is neither: it is held, said once, and the 24-hour rule (scripts/heal-queue.js) closes it if nothing moves.
'use strict';
const fs = require('fs');
const path = require('path');

const MAX = 500;
const PREFIX = 'Closed by the Heal gate: ';
const SUFFIX = ' The finding goes back into Heal code\'s rotation.';
// Infrastructure, not the fix. Matched only in a failing test's own error, or in a log with no failing test at all
// (a passing test may print these words). A wrong match costs one rerun: a second failure always closes.
const FLAKE = [
  /The runner has received a shutdown signal/i, /lost communication with the server/i, /The operation was canceled/i,
  /\bE: Failed to fetch\b/, /\bE: Unable to fetch\b/, /\b(ECONNRESET|ETIMEDOUT|EAI_AGAIN|ECONNREFUSED)\b/, /socket hang up/i,
  /npm (ERR!|error) (code E(CONN|AI|TIMEDOUT)|network)/i, /\b(502 Bad Gateway|503 Service Unavailable|504 Gateway Time-?out)\b/,
  /pg_dump \d+ is older than the database/, /API rate limit exceeded/i, /Could not resolve host/i,
];
// GitHub's branch rules refused a merge the gate attempted (#213, Dec 20: every check and the proof passed).
// Plain substrings, not a pattern (Semgrep's regex_dos rule, as in scripts/heal-patch.js).
const POLICY = ['base branch policy prohibits the merge', 'is not mergeable'];
const refused = (log) => { const l = String(log).toLowerCase(); return POLICY.some((p) => l.includes(p)); };
// The gate's steps, in order (heal-gate.yml's ids).
const STEPS = ['install', 'pgtools', 'full', 'assurance', 'corpus', 'regression', 'merge'];
const NAMES = { install: 'Install', pgtools: 'Postgres 17 tools', full: 'Full suite', assurance: 'Assurance suite', corpus: 'Honest corpus',
  regression: 'Regression tests', merge: 'Merge', checks: 'Checks', 'checks-retried': 'Checks (run twice)', codeql: 'CodeQL', proof: 'CodeQL proof', timeout: 'Merge' };

const one = (s, n) => String(s).replace(/\s+/g, ' ').trim().slice(0, n);
const strip = (log) => String(log || '').split('\n').map((l) => l.replace(/^\d{4}-\d\d-\d\dT[\d:.]+Z ?/, '').replace(/\r$/, ''));

// The failing tests in node:test's TAP output: each "not ok" with its error's first lines.
function failures(log) {
  const lines = strip(log); const out = [];
  for (let i = 0; i < lines.length; i++) {
    const m = /^\s*not ok \d+ - (.*)$/.exec(lines[i]);
    if (!m) continue;
    const block = [];
    for (let j = i + 1; j < lines.length && j < i + 40; j++) {
      if (/^\s*\.\.\.\s*$/.test(lines[j]) || /^\s*(not )?ok \d+ /.test(lines[j]) || /^\s*# Subtest:/.test(lines[j])) break;
      block.push(lines[j]);
    }
    const at = block.findIndex((l) => /^\s*error:/.test(l));
    let error = '';
    if (at >= 0) {
      const first = block[at].replace(/^\s*error:\s*/, '');
      const more = [];
      if (/^[|>]-?\s*$/.test(first) || first === '') {
        for (let k = at + 1; k < block.length && !/^\s*(code|name|expected|actual|operator|stack|failureType|location|type|duration_ms):/.test(block[k]); k++) more.push(block[k]);
      }
      error = (/^[|>]-?\s*$/.test(first) ? '' : first) + ' ' + more.join(' ');
      error = error.replace(/^\s*["']|["']\s*$/g, '');
    }
    out.push({ name: one(m[1].replace(/\\#/g, '#'), 160), error: one(error, 200) });
  }
  // A file whose tests failed shows "not ok" for the file too; keep the innermost ones first.
  return out;
}
const flaky = (text) => FLAKE.some((r) => r.test(String(text)));

// The last lines that say what went wrong, for a log with no failing test (an install step, a merge refusal).
function tail(log) {
  const lines = strip(log).filter((l) => l.trim() && !/^##\[(group|endgroup)\]/.test(l) && !/^\s*(shell|env):/.test(l) && !/^\s*\S+: \*\*\*$/.test(l));
  // A whole job's log: the first error GitHub marked, or the lines just before "Process completed with exit code".
  const at = lines.findIndex((l) => /^##\[error\]/.test(l));
  let pick;
  if (at >= 0 && !/Process completed with exit code/.test(lines[at])) pick = [lines[at]];
  else if (at > 0) pick = lines.slice(Math.max(0, at - 3), at);
  else pick = lines.slice(-3);
  return one(pick.map((l) => l.replace(/^##\[error\]/, '')).join(' | '), 300);
}

// One log: { flake, policy, reason }.
function analyze(log, step) {
  const name = NAMES[step] || String(step || 'a step');
  const f = failures(log);
  if (f.length) {
    const real = f.filter((x) => !flaky(x.error));
    const first = real[0] || f[0];
    const n = (real.length || f.length) - 1;
    return { flake: real.length === 0, policy: false,
      reason: name + ' failed: not ok - ' + first.name + (first.error ? ' (' + first.error + ')' : '') + (n > 0 ? ' and ' + n + ' more' : '') };
  }
  const t = tail(log);
  if (step === 'merge' && refused(log)) return { flake: false, policy: true, reason: 'GitHub refused the merge: ' + t };
  return { flake: flaky(log), policy: false, reason: t.startsWith(name + ' failed') ? t : name + ' failed' + (t ? ': ' + t : '') };
}

// The closing comment: the prefix heal-patch.js looks for, the reason, the suffix it strips; under 500 characters.
function comment(reason) {
  return PREFIX + one(reason, MAX - PREFIX.length - SUFFIX.length) + SUFFIX;
}

// The gate's verdict from its steps' outcomes (toJSON(steps)) and the logs each step left in dir (<id>.log; the merge
// step also leaves merge-kind: checks, checks-retried, codeql, proof, merge or timeout). Cancelled runs never reach here (if: failure()).
// runs: the gate's runs on this commit so far, this one included; a flake on the second closes.
function gateVerdict(steps, dir, runs = 1) {
  const read = (f) => { try { return fs.readFileSync(path.join(dir, f), 'utf8'); } catch { return ''; } };
  const failed = STEPS.find((id) => steps && steps[id] && steps[id].outcome === 'failure');
  const twice = (r) => ({ action: 'close', flake: true, reason: 'failed twice; the second time: ' + r, comment: comment('failed twice; the second time: ' + r) });
  if (!failed) {
    const r = 'the gate failed outside its checked steps (a runner problem)';
    return runs >= 2 ? twice(r) : { action: 'rerun', flake: true, reason: r, comment: null };
  }
  let kind = failed;
  if (failed === 'merge') kind = read('merge-kind').trim() || 'merge';
  const a = analyze(read(failed + '.log'), kind);
  if (kind === 'timeout') a.flake = true;
  // The checks or CodeQL already had their one more run inside this gate run: a flake now closes.
  if (kind === 'checks-retried' || kind === 'codeql') runs = Math.max(runs, 2);
  if (a.flake && !a.policy && runs >= 2) return twice(a.reason);
  const action = a.policy ? 'hold' : a.flake ? 'rerun' : 'close';
  return { action, flake: a.flake, reason: a.reason, comment: action === 'close' ? comment(a.reason) : null };
}

if (require.main === module) {
  const [mode, step, file] = process.argv.slice(2);
  let out;
  if (mode === 'gate') {
    let steps = {}; try { steps = JSON.parse(process.env.STEPS || '{}'); } catch { /* none */ }
    const runs = Number(process.env.RUNS);
    out = gateVerdict(steps, process.env.RUNNER_TEMP || '.', Number.isInteger(runs) && runs > 0 ? runs : 1);
  } else if (mode === 'log') {
    let log = ''; try { log = fs.readFileSync(file, 'utf8'); } catch { /* empty */ }
    out = analyze(log, step);
  } else { console.error('usage: heal-verdict.js gate | log <step> <file>'); process.exit(3); }
  console.log(JSON.stringify(out));
}
module.exports = { failures, analyze, comment, gateVerdict, flaky, tail, PREFIX, SUFFIX, MAX, STEPS };
