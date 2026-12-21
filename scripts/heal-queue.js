// The queue of the system's own fix pull requests, kept short (Dec 21, 2026: #203 to #215 piled up open).
// Run by Heal code every hour, before it fixes anything:
//   node scripts/heal-queue.js sweep > open.json            each open heal PR: close, run its gate once more, or leave
//   node scripts/heal-queue.js filter findings.json open.json  the finding ids Heal code may try (one per line)
// The rules:
//   - a fix whose latest Heal gate run failed is closed with the reason ("Closed by the Heal gate: ...", the failing
//     test or check and its error, under 500 characters; scripts/heal-verdict.js), as the gate itself now does;
//   - a run that was cancelled, timed out or failed on infrastructure (scripts/heal-verdict.js's flakes) gets one rerun:
//     a second one closes;
//   - a fix GitHub refused to merge after every check passed is held, not closed: the 24-hour rule decides it;
//   - any heal PR with no progress (no new commit, no gate or checks run) for 24 hours is closed with its reason;
//   - no second pull request for a finding with one open (heal/code-<id>), nor for another alert with the same rule in
//     the same file (#214 and #215: codeql-21 and codeql-22 in verifier/lib.js).
// Only pull requests this repository's workflows opened, on heal/ branches of this repository, are ever touched.
'use strict';
const fs = require('fs');
const { execFileSync } = require('child_process');
const v = require('./heal-verdict');

const DAY = 24 * 3600_000;
const SETTLE = 10 * 60_000; // a failed gate run younger than this may still be closing its own PR
const BOT = 'github-actions[bot]';

const isHeal = (pr, repo) => !!pr && pr.user && pr.user.login === BOT && typeof pr.head?.ref === 'string' && pr.head.ref.startsWith('heal/')
  && !pr.head.ref.includes('..') && pr.head.repo?.full_name === repo && pr.base?.ref === 'main';
// heal-code.yml's title: "Fix <rule> in <path>".
function parseTitle(t) {
  const m = /^Fix (\S+) in (\S+)$/.exec(String(t || '').trim());
  return m ? { rule: m[1], path: m[2] } : null;
}
const codeId = (ref) => (/^heal\/code-(.+)$/.exec(String(ref || '')) || [])[1] || null;

// The finding ids to try: none with an open PR of its own, none with the same rule in the same file as an open one.
function filterFindings(fixable, open) {
  const ids = new Set(); const keys = new Set();
  for (const pr of open || []) {
    const id = codeId(pr.head && pr.head.ref); if (id) ids.add(id);
    const t = parseTitle(pr.title); if (t) keys.add(t.rule + ' in ' + t.path);
  }
  return (fixable || []).filter((f) => f && !ids.has(String(f.id)) && !keys.has(f.rule + ' in ' + f.path)).map((f) => String(f.id));
}

// One open heal PR. gate/checks: the latest workflow_dispatch run of each on the PR's head commit (or null); gateRuns:
// how many gate runs that commit has had; verdict: what the latest failure says (heal-verdict.js analyze), or null.
// Returns { action: 'close' | 'rerun' | 'hold' | 'wait', reason }.
// The 24-hour rule read from the pull request alone, before any other API call (Dec 21 review: a call that threw
// left a fix open for ever, and filterFindings then skipped its finding and every finding like it).
function staleBy({ pr, now = Date.now() }) {
  const t = (x) => { const v = Date.parse(x); return Number.isFinite(v) ? v : 0; };
  const last = Math.max(t(pr && pr.created_at), t(pr && pr.updated_at));
  if (!last || now - last <= DAY) return null;
  return { action: 'close', reason: 'open more than 24 hours with no progress (last activity ' + new Date(last).toISOString().slice(0, 16) + 'Z)' };
}

function decide({ pr, headDate, gate, gateRuns = 0, checks, verdict, now = Date.now() }) {
  const t = (s) => { const x = Date.parse(s); return Number.isFinite(x) ? x : 0; };
  const running = [gate, checks].some((r) => r && r.status && r.status !== 'completed');
  if (running) return { action: 'wait', reason: 'a run is in progress' };
  const last = Math.max(t(pr.created_at), t(headDate), t(gate && gate.updated_at), t(checks && checks.updated_at));
  const why = verdict && verdict.reason ? '; last result: ' + verdict.reason : '';
  if (now - last > DAY) return { action: 'close', reason: 'open more than 24 hours with no progress (last activity ' + new Date(last).toISOString().slice(0, 16) + 'Z)' + why };
  if (!gate) return now - t(pr.created_at) > 30 * 60_000 ? { action: 'rerun', reason: 'no Heal gate run on this commit' } : { action: 'wait', reason: 'new' };
  if (gate.conclusion === 'success') return { action: 'wait', reason: 'the gate passed' };
  const flake = ['cancelled', 'timed_out', 'startup_failure'].includes(gate.conclusion) || !!(verdict && verdict.flake);
  if (flake) {
    if (gateRuns < 2) return { action: 'rerun', reason: 'infrastructure: ' + (verdict && verdict.flake ? verdict.reason : 'the gate run was ' + gate.conclusion) };
    return { action: 'close', reason: 'failed twice; the second time: ' + (verdict ? verdict.reason : 'the gate run was ' + gate.conclusion) };
  }
  if (verdict && verdict.policy) return { action: 'hold', reason: verdict.reason };
  if (now - t(gate.updated_at) < SETTLE) return { action: 'wait', reason: 'the gate run just ended' };
  return { action: 'close', reason: verdict ? verdict.reason : 'the Heal gate failed' };
}

// GitHub's REST API through the gh command line (it follows the log downloads' redirects). No shell.
function gh(args, input) {
  return execFileSync('gh', ['api', ...args], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, input, stdio: [input ? 'pipe' : 'ignore', 'pipe', 'pipe'] });
}
const ghJson = (p) => JSON.parse(gh([p]));

// What the latest failed runs on a commit say: the checks' failure if the checks failed (the gate only waited on
// them), else the gate's own.
function verdictFor(repo, gate, checks, api = ghJson, raw = (p) => gh([p])) {
  const jobLog = (run, step) => {
    const jobs = api('repos/' + repo + '/actions/runs/' + run.id + '/jobs?per_page=50').jobs || [];
    const bad = jobs.filter((j) => j.conclusion === 'failure');
    for (const j of bad) {
      const a = v.analyze(raw('repos/' + repo + '/actions/jobs/' + j.id + '/logs'), step(j));
      if (a) return a;
    }
    return null;
  };
  if (checks && checks.conclusion === 'failure') { const a = jobLog(checks, () => 'checks'); if (a) return a; }
  if (gate && gate.conclusion === 'failure') {
    return jobLog(gate, (j) => {
      const s = (j.steps || []).find((x) => x.conclusion === 'failure');
      return s && /^Merge/.test(s.name) ? 'merge' : s && /Assurance/.test(s.name) ? 'assurance' : 'full';
    });
  }
  return null;
}

function sweep({ repo, now = Date.now(), api = ghJson, raw = (p) => gh([p]), act = {}, log = console.error }) {
  const pulls = api('repos/' + repo + '/pulls?state=open&base=main&per_page=100');
  const open = [];
  for (const pr of Array.isArray(pulls) ? pulls : []) {
    if (!isHeal(pr, repo)) continue;
    const stale = staleBy({ pr, now }); // judged first: it needs no further call
    let d;
    try {
      const sha = pr.head.sha;
      const runs = (wf) => (api('repos/' + repo + '/actions/workflows/' + wf + '/runs?event=workflow_dispatch&head_sha=' + sha + '&per_page=10').workflow_runs || [])
        .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
      const g = runs('heal-gate.yml'); const c = runs('checks.yml');
      const commit = api('repos/' + repo + '/commits/' + sha);
      const headDate = commit && commit.commit && commit.commit.committer && commit.commit.committer.date;
      const gate = g[0] || null; const checks = c[0] || null;
      const done = [gate, checks].every((r) => !r || r.status === 'completed');
      const verdict = done ? verdictFor(repo, gate, checks, api, raw) : null;
      d = decide({ pr, headDate, gate, gateRuns: g.length, checks, verdict, now });
    } catch (e) {
      log('#' + pr.number + ': could not decide (' + String(e.message || e).slice(0, 120) + ')' + (stale ? '; the 24-hour rule closes it' : '; left open'));
      d = stale || { action: 'wait' };
    }
    log('#' + pr.number + ' ' + pr.head.ref + ': ' + d.action + (d.reason ? ' (' + d.reason + ')' : ''));
    if (d.action === 'close') { (act.close || close)(repo, pr.number, v.comment(d.reason)); continue; }
    if (d.action === 'rerun') (act.rerun || rerun)(repo, pr.head.ref);
    open.push({ number: pr.number, title: pr.title, head: { ref: pr.head.ref } });
  }
  return open;
}
function close(repo, n, body) {
  gh(['-X', 'POST', 'repos/' + repo + '/issues/' + n + '/comments', '--input', '-'], JSON.stringify({ body }));
  gh(['-X', 'PATCH', 'repos/' + repo + '/pulls/' + n, '-f', 'state=closed']);
}
function rerun(repo, ref) {
  gh(['-X', 'POST', 'repos/' + repo + '/actions/workflows/heal-gate.yml/dispatches', '-f', 'ref=' + ref]);
}

if (require.main === module) {
  const [mode, a, b] = process.argv.slice(2);
  if (mode === 'sweep') {
    const repo = process.env.GITHUB_REPOSITORY;
    if (!/^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+$/.test(String(repo))) { console.error('no repository'); process.exit(3); }
    console.log(JSON.stringify(sweep({ repo })));
  } else if (mode === 'filter') {
    const findings = JSON.parse(fs.readFileSync(a, 'utf8')); const open = JSON.parse(fs.readFileSync(b, 'utf8'));
    for (const id of filterFindings(findings.fixable, open)) console.log(id);
  } else { console.error('usage: heal-queue.js sweep | filter <findings.json> <open.json>'); process.exit(3); }
}
module.exports = { staleBy, decide, filterFindings, parseTitle, isHeal, sweep, verdictFor, DAY, SETTLE };
