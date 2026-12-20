// One finding through the patch writer and its reviewer (api/patch.js), run by the Heal code workflow on main.
//   node scripts/heal-patch.js <finding.json>
// Asks GitHub for a fresh identity token per call (each is used once), sends the finding and the file it names to the
// writer (Qwen3 Coder Next), writes back only what oversight/patcher.js's checks allow, then sends the finding and the
// resulting diff to the reviewer (Mistral Large 3, or Ministral 14B). Fix quality (Dec 20: #201 and #206 were refused by
// the CodeQL proof because the patch left the weakness in):
//   - a rejected diff goes back to the writer with the reviewer's reason, up to 2 more times (3 rounds), within a time
//     budget per finding so a run's 5 findings fit the job;
//   - a finding whose earlier fix the Heal gate closed (branch heal/code-<id>) carries that refusal, up to 500
//     characters, in its text: "A previous fix was refused: ...";
//   - a finding with an earlier refusal, from either, goes to the stronger writer (escalate: true).
// Exit 0 with the files changed only when the reviewer approves; exit 2 (nothing changed on disk) for any refusal, so
// the workflow opens no pull request.
'use strict';
const fs = require('fs');
const { execFileSync } = require('child_process');
const { checkPatch, pathAllowed, MAX_FEEDBACK } = require('../oversight/patcher');

const AUDIENCE = 'https://dayonegreat.com/api/patch';
const ROUNDS = 3;              // the first fix and up to 2 more after the reviewer rejects one
const BUDGET_MS = 8 * 60_000;  // per finding: no new round starts after this
// The whole job's deadline (epoch ms, set by heal-code.yml 40 minutes after it starts, under its 45-minute limit):
// no round starts after it, and every call's timer is cut to the time left, so a slow round can't overrun the job.
const jobDeadline = () => { const d = Number(process.env.HEAL_DEADLINE); return Number.isFinite(d) && d > 0 ? d : Infinity; };
const MAX_REFUSAL = 500;
const GITHUB = 'https://api.github.com';

async function idToken(fetchImpl) {
  const url = process.env.ACTIONS_ID_TOKEN_REQUEST_URL; const bearer = process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (!url || !bearer) throw new Error('no GitHub identity token (id-token: write)');
  const r = await fetchImpl(url + '&audience=' + encodeURIComponent(AUDIENCE), { headers: { authorization: 'bearer ' + bearer } });
  const j = await r.json();
  if (!j.value) throw new Error('no token');
  return j.value;
}
async function ask(body, fetchImpl = globalThis.fetch, deadline = Infinity) {
  const left = Math.max(1_000, Math.min(280_000, deadline - Date.now()));
  const r = await fetchImpl(AUDIENCE, { method: 'POST', headers: { authorization: 'Bearer ' + await idToken(fetchImpl), 'content-type': 'application/json' },
    body: JSON.stringify(body), signal: AbortSignal.timeout(left) });
  let j = null; try { j = await r.json(); } catch { /* reported */ }
  return { status: r.status, body: j };
}
// Character checks, not patterns (Semgrep's regex_dos rule): letters, digits and the given punctuation.
const ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const safeName = (s, max, extra) => s.length >= 1 && s.length <= max && [...s].every((c) => ALNUM.includes(c) || extra.includes(c));
const safeRepo = (r) => { const p = String(r).split('/'); return p.length === 2 && safeName(p[0], 100, '-') && safeName(p[1], 100, '._-'); };
const stop = (why) => { console.log('no patch: ' + why); process.exit(2); };

// The latest refusal of an earlier fix for this finding, from the comments on its closed heal/code-<id> pull requests
// (GitHub's REST API; GraphQL is blocked for this token). Only the Heal gate's own comment ("Closed by the Heal gate:",
// by github-actions[bot]) counts, and the repository owner's "Closed by Claude: ... CodeQL ..." (how #201 and #206 were
// closed before the gate closed its own). Anything else, or any error, is no refusal: the fix goes ahead as before.
async function previousRefusal(id, { fetchImpl = globalThis.fetch, repo = process.env.GITHUB_REPOSITORY, token = process.env.GH_TOKEN } = {}) {
  if (!repo || !token || !safeName(String(id), 80, '._-') || !safeRepo(repo)) return null;
  const owner = repo.split('/')[0];
  const get = async (path) => {
    const r = await fetchImpl(GITHUB + '/repos/' + repo + path, { redirect: 'error',
      headers: { authorization: 'Bearer ' + token, accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' }, signal: AbortSignal.timeout(20_000) });
    if (!r.ok) throw new Error('status ' + r.status);
    return r.json();
  };
  try {
    const head = encodeURIComponent(owner + ':heal/code-' + id);
    const pulls = await get('/pulls?state=closed&head=' + head + '&sort=updated&direction=desc&per_page=5');
    let best = null;
    for (const pr of (Array.isArray(pulls) ? pulls : []).slice(0, 5)) {
      if (!pr || pr.head?.ref !== 'heal/code-' + id || !Number.isInteger(pr.number)) continue;
      const comments = await get('/issues/' + pr.number + '/comments?per_page=100');
      for (const c of Array.isArray(comments) ? comments : []) {
        const body = String(c && c.body || ''); const who = c && c.user && c.user.login;
        const gate = who === 'github-actions[bot]' && body.startsWith('Closed by the Heal gate:');
        const claude = who === owner && body.startsWith('Closed by Claude:') && /CodeQL/.test(body);
        if ((gate || claude) && (!best || String(c.created_at) > String(best.created_at))) best = c;
      }
    }
    if (!best) return null;
    const text = String(best.body).split(/\n---\n/)[0].replace(/^Closed by (the Heal gate|Claude):\s*/, '')
      .replace(/\s*The finding goes back into Heal code's rotation\.\s*$/, '').replace(/\s+/g, ' ').trim();
    return text ? text.slice(0, MAX_REFUSAL) : null;
  } catch { return null; }
}

// The finding as the writer reads it; an earlier refusal is kept whole at the end (the rest is cut to fit 2,000).
function findingText(f, refusal) {
  const base = [`${f.source} ${f.rule} (${f.severity}) in ${f.path}` + (f.line ? ` at line ${f.line}` : ''), f.message].join('\n');
  if (!refusal) return base.slice(0, 2000);
  const line = 'A previous fix was refused: ' + String(refusal).slice(0, MAX_REFUSAL);
  return base.slice(0, 2000 - line.length - 1) + '\n' + line;
}

// Up to ROUNDS writer-then-reviewer rounds. apply(files) puts the patch on disk and returns its diff; restore() takes it
// off. A rejection goes back to the writer as feedback (the reviewer's reason and the rejected diff) and escalates.
// Returns { ok, w, p, rv, rounds } or { why } (nothing left on disk).
async function rounds({ finding, files, escalate = false, fetchImpl = globalThis.fetch, apply, restore, budgetMs = BUDGET_MS, deadline = jobDeadline(), log = () => {} }) {
  const until = Math.min(Date.now() + budgetMs, deadline);
  let feedback = null; let last = '';
  for (let n = 1; n <= ROUNDS; n++) {
    if (Date.now() >= deadline) return { why: 'the job is out of time' + (n > 1 ? ' after ' + (n - 1) + ' rounds; last rejection: ' + last : '') };
    if (n > 1 && Date.now() > until) return { why: 'out of time after ' + (n - 1) + ' rounds; last rejection: ' + last };
    const w = await ask({ mode: 'write', finding, files, ...(feedback ? { feedback } : {}), ...(escalate ? { escalate: true } : {}) }, fetchImpl, deadline);
    if (w.status !== 200 || !w.body) return { why: 'writer: ' + w.status + ' ' + JSON.stringify(w.body).slice(0, 200) };
    // The same checks again here (the site already ran them): what reaches the disk is never only the site's word.
    const p = checkPatch(files, w.body);
    if (p.error) return { why: 'writer\'s patch refused: ' + p.error };
    if (p.none) return { why: 'the writer made no change: ' + (p.summary || '') };
    const diff = await apply(p.files);
    const rv = await ask({ mode: 'review', finding, diff: diff.slice(0, 40_000) }, fetchImpl, deadline);
    if (rv.status === 200 && rv.body && rv.body.verdict === 'approve') return { ok: true, w, p, rv, rounds: n };
    await restore(p.files);
    // Only a real rejection is sent back; a reviewer that failed to answer stops the finding as before.
    if (rv.status !== 200 || !rv.body || rv.body.verdict !== 'reject') return { why: 'reviewer: ' + (rv.body ? (rv.body.verdict || rv.body.error) + ' ' + (rv.body.reason || '') : rv.status) };
    last = String(rv.body.reason || '').slice(0, 300);
    log('round ' + n + ' (' + (w.body.model || '?') + ') rejected by the reviewer: ' + last);
    const head = 'Rejected by the reviewer: ' + last + '\nThe rejected diff:\n';
    feedback = head + diff.slice(0, MAX_FEEDBACK - head.length);
    escalate = true;
  }
  return { why: 'the reviewer rejected all ' + ROUNDS + ' rounds; last: ' + last };
}

async function main() {
  const f = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
  if (!pathAllowed(f.path)) stop('path not allowed: ' + f.path);
  const before = fs.readFileSync(f.path, 'utf8');
  const refusal = await previousRefusal(f.id);
  const finding = findingText(f, refusal);
  const files = [{ path: f.path, content: before }];
  console.log('finding: ' + finding.split('\n')[0] + (refusal ? ' (an earlier fix was refused: the stronger writer)' : ''));
  const out = await rounds({ finding, files, escalate: !!refusal, log: console.log,
    apply: (changed) => { for (const x of changed) fs.writeFileSync(x.path, x.content); return execFileSync('git', ['diff', '--', ...changed.map((x) => x.path)], { encoding: 'utf8' }); },
    restore: (changed) => execFileSync('git', ['checkout', '--', ...changed.map((x) => x.path)]) });
  if (!out.ok) stop(out.why);
  const { w, p, rv } = out;
  fs.writeFileSync(process.env.RUNNER_TEMP ? process.env.RUNNER_TEMP + '/patch.json' : 'patch.json',
    JSON.stringify({ finding: f, summary: p.summary, review: rv.body.reason, writer: w.body.model, reviewer: rv.body.model, rounds: out.rounds,
      refused_before: refusal || null, files: p.files.map((x) => x.path) }));
  console.log('patched ' + p.files.map((x) => x.path).join(', ') + ': ' + p.summary);
}
if (require.main === module) main().catch((e) => stop(String(e && e.message || e).slice(0, 200)));
module.exports = { previousRefusal, findingText, rounds, ask, ROUNDS, MAX_REFUSAL };
