// Whether a pull request may merge itself (Aaron, Dec 20, 2026: "Patching and Fixes should be 100% automated and
// promoted to production"; CHARTER.md section 2). Only the system's own fixes: a branch under heal/ in this repository,
// opened by this repository's workflows (github-actions[bot]), whose every changed file is one a fix may change. Anyone
// can add a "heal" label to their own pull request; none of this trusts a label, a title or a branch name alone.
//   node scripts/autofix-guard.js <pr.json>   (gh pr view --json headRefName,headRepository,author,files,baseRefName,isCrossRepository)
// Prints "ok" and exits 0, or prints why not and exits 1.
'use strict';
const fs = require('fs');

// What a fix may change: the healer's regression tests and draft rules, and a dependency update's lock and manifest.
// A revert of an automatic fix changes only these same files, so it passes too. Workflows, the database, the site's
// code and this file are never changed by an automatic merge.
const ALLOWED = [/^test\/heal\/[A-Za-z0-9._-]+\.test\.js$/, /^heal\/drafts\/[A-Za-z0-9._-]+\.json$/, /^package-lock\.json$/, /^package\.json$/];
const BOT = 'app/github-actions';
// A code fix (heal/code-..., Heal code; Aaron, Dec 20: "I want a patch coded and deployed automated") and the revert of
// any automatic fix (heal/revert-..., Heal verify) may also change the site's own source, as oversight/patcher.js
// allows it: never workflows, migrations, secrets, the build's settings or this file. At most 3 files, 300 lines.
const CODE_BRANCH = /^heal\/(code|revert)-[A-Za-z0-9._-]+$/;
const MAX_CODE_FILES = 3;
const MAX_CODE_LINES = 300;

function check(pr) {
  const why = [];
  if (!pr || typeof pr !== 'object') return ['no pull request'];
  if (pr.baseRefName !== 'main') why.push('not into main');
  if (pr.isCrossRepository !== false) why.push('from another repository');
  if (typeof pr.headRefName !== 'string' || !/^heal\/[A-Za-z0-9._-]+$/.test(pr.headRefName)) why.push('not a heal/ branch');
  const login = pr.author && pr.author.login;
  if (login !== BOT && login !== 'github-actions[bot]' && login !== 'github-actions') why.push('not opened by this repository\'s workflows (' + login + ')');
  const files = Array.isArray(pr.files) ? pr.files.map((f) => f && f.path) : null;
  const code = typeof pr.headRefName === 'string' && CODE_BRANCH.test(pr.headRefName);
  const { pathAllowed } = require('../oversight/patcher');
  if (!files || files.length === 0) why.push('no files');
  else {
    const bad = files.filter((f) => typeof f !== 'string' || !(ALLOWED.some((r) => r.test(f)) || (code && pathAllowed(f) && f !== 'scripts/autofix-guard.js')));
    if (bad.length) why.push('changes files a fix may not: ' + bad.slice(0, 5).join(', '));
    if (code) {
      const src = pr.files.filter((f) => f && !ALLOWED.some((r) => r.test(f.path)));
      const lines = src.reduce((n, f) => n + (Number(f.additions) || 0) + (Number(f.deletions) || 0), 0);
      if (src.length > MAX_CODE_FILES) why.push('a code fix changes more than ' + MAX_CODE_FILES + ' files');
      if (lines > MAX_CODE_LINES || src.some((f) => !Number.isFinite(Number(f.additions)))) why.push('a code fix changes more than ' + MAX_CODE_LINES + ' lines (or the count is missing)');
    }
  }
  return why;
}

// package.json may change only in its dependency versions (a security update), never its scripts or anything else.
function manifestOk(before, after) {
  try {
    const a = JSON.parse(before); const b = JSON.parse(after);
    const strip = (o) => { const c = { ...o }; delete c.dependencies; delete c.devDependencies; return JSON.stringify(c); };
    return strip(a) === strip(b);
  } catch { return false; }
}

if (require.main === module) {
  let pr = null;
  try { pr = JSON.parse(fs.readFileSync(process.argv[2], 'utf8')); } catch { /* reported below */ }
  const why = check(pr);
  if (why.length) { console.log('not an automatic fix: ' + why.join('; ')); process.exit(1); }
  console.log('ok');
}
module.exports = { check, manifestOk, ALLOWED, BOT, CODE_BRANCH, MAX_CODE_FILES, MAX_CODE_LINES };
