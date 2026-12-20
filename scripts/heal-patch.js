// One finding through the patch writer and its reviewer (api/patch.js), run by the Heal code workflow on main.
//   node scripts/heal-patch.js <finding.json>
// Asks GitHub for a fresh identity token per call (each is used once), sends the finding and the file it names to the
// writer (Qwen3 Coder Next), writes back only what oversight/patcher.js's checks allow, then sends the finding and the
// resulting diff to the reviewer (Mistral Large 3, or Ministral 14B). Exit 0 with the files changed only when the reviewer approves;
// exit 2 (nothing changed on disk) for any refusal, so the workflow opens no pull request.
'use strict';
const fs = require('fs');
const { execFileSync } = require('child_process');
const { checkPatch, pathAllowed } = require('../oversight/patcher');

const AUDIENCE = 'https://dayonegreat.com/api/patch';

async function idToken() {
  const url = process.env.ACTIONS_ID_TOKEN_REQUEST_URL; const bearer = process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (!url || !bearer) throw new Error('no GitHub identity token (id-token: write)');
  const r = await fetch(url + '&audience=' + encodeURIComponent(AUDIENCE), { headers: { authorization: 'bearer ' + bearer } });
  const j = await r.json();
  if (!j.value) throw new Error('no token');
  return j.value;
}
async function ask(body) {
  const r = await fetch(AUDIENCE, { method: 'POST', headers: { authorization: 'Bearer ' + await idToken(), 'content-type': 'application/json' },
    body: JSON.stringify(body), signal: AbortSignal.timeout(280_000) });
  let j = null; try { j = await r.json(); } catch { /* reported */ }
  return { status: r.status, body: j };
}
const stop = (why) => { console.log('no patch: ' + why); process.exit(2); };

async function main() {
  const f = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
  if (!pathAllowed(f.path)) stop('path not allowed: ' + f.path);
  const before = fs.readFileSync(f.path, 'utf8');
  const finding = [`${f.source} ${f.rule} (${f.severity}) in ${f.path}` + (f.line ? ` at line ${f.line}` : ''), f.message].join('\n').slice(0, 2000);
  const files = [{ path: f.path, content: before }];
  console.log('finding: ' + finding.split('\n')[0]);
  const w = await ask({ mode: 'write', finding, files });
  if (w.status !== 200 || !w.body) stop('writer: ' + w.status + ' ' + JSON.stringify(w.body).slice(0, 200));
  // The same checks again here (the site already ran them): what reaches the disk is never only the site's word.
  const p = checkPatch(files, w.body);
  if (p.error) stop('writer\'s patch refused: ' + p.error);
  if (p.none) stop('the writer made no change: ' + (p.summary || ''));
  for (const x of p.files) fs.writeFileSync(x.path, x.content);
  const diff = execFileSync('git', ['diff', '--', ...p.files.map((x) => x.path)], { encoding: 'utf8' });
  const rv = await ask({ mode: 'review', finding, diff: diff.slice(0, 40_000) });
  if (rv.status !== 200 || !rv.body || rv.body.verdict !== 'approve') {
    execFileSync('git', ['checkout', '--', ...p.files.map((x) => x.path)]);
    stop('reviewer: ' + (rv.body ? (rv.body.verdict || rv.body.error) + ' ' + (rv.body.reason || '') : rv.status));
  }
  fs.writeFileSync(process.env.RUNNER_TEMP ? process.env.RUNNER_TEMP + '/patch.json' : 'patch.json',
    JSON.stringify({ finding: f, summary: p.summary, review: rv.body.reason, writer: w.body.model, reviewer: rv.body.model, files: p.files.map((x) => x.path) }));
  console.log('patched ' + p.files.map((x) => x.path).join(', ') + ': ' + p.summary);
}
if (require.main === module) main().catch((e) => stop(String(e && e.message || e).slice(0, 200)));
