// Commit through GitHub's API, so GitHub signs it (Dec 20: the first automatic fix, #201, was refused by the PR guard
// "every commit verified": a workflow's own git commit is unsigned; one made through the API with the workflow's
// token is signed by GitHub). Used by the heal workflows in place of git commit + git push.
//   node scripts/api-commit.js <branch> <base-sha> <message-file> <path>...
// Each path is committed as it is on disk (gone from disk = deleted), on top of base-sha, and the branch is set to the
// new commit (created, or moved even if it pointed elsewhere: heal/... branches are the system's own). Prints the sha.
'use strict';
const fs = require('fs');

const API = 'https://api.github.com/repos/' + process.env.GITHUB_REPOSITORY;
async function gh(method, path, body) {
  const r = await fetch(API + path, { method, body: body ? JSON.stringify(body) : undefined,
    headers: { authorization: 'Bearer ' + process.env.GH_TOKEN, accept: 'application/vnd.github+json', 'content-type': 'application/json', 'x-github-api-version': '2022-11-28' } });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) { const e = new Error(method + ' ' + path + ': ' + r.status + ' ' + (j.message || '')); e.status = r.status; throw e; }
  return j;
}

async function commit(branch, base, message, paths) {
  const SAFE = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-';
  const name = typeof branch === 'string' && branch.startsWith('heal/') ? branch.slice(5) : '';
  if (!name || name.length > 120 || ![...name].every((ch) => SAFE.includes(ch))) throw new Error('only heal/ branches');
  if (!/^[0-9a-f]{40}$/.test(base)) throw new Error('bad base sha');
  const baseCommit = await gh('GET', '/git/commits/' + base);
  const tree = [];
  for (const p of paths) {
    if (fs.existsSync(p)) {
      const blob = await gh('POST', '/git/blobs', { content: fs.readFileSync(p).toString('base64'), encoding: 'base64' });
      const mode = (fs.statSync(p).mode & 0o111) ? '100755' : '100644';
      tree.push({ path: p, mode, type: 'blob', sha: blob.sha });
    } else tree.push({ path: p, mode: '100644', type: 'blob', sha: null });
  }
  const t = await gh('POST', '/git/trees', { base_tree: baseCommit.tree.sha, tree });
  const c = await gh('POST', '/git/commits', { message, tree: t.sha, parents: [base] });
  try { await gh('POST', '/git/refs', { ref: 'refs/heads/' + branch, sha: c.sha }); }
  catch (e) { if (e.status !== 422) throw e; await gh('PATCH', '/git/refs/heads/' + branch, { sha: c.sha, force: true }); }
  return c.sha;
}

if (require.main === module) {
  const [branch, base, msgFile, ...paths] = process.argv.slice(2);
  commit(branch, base, fs.readFileSync(msgFile, 'utf8').trim(), paths)
    .then((sha) => console.log(sha))
    .catch((e) => { console.error(String(e.message || e).slice(0, 300)); process.exit(1); });
}
module.exports = { commit };
