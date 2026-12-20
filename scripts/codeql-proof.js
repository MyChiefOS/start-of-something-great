// The CodeQL proof for an automatic code fix (Dec 20: the first one, #201, passed every test, but CodeQL still found
// "1 new high alert in code changed by this pull request": the fix was incomplete, and nothing in the gate checked).
//   node scripts/codeql-proof.js <branch> <changed-path>...
// Compares GitHub's open CodeQL alerts on the fix's branch (its own analysis, which the gate starts) with main's, in
// the files the fix changed. Passes only if the branch has fewer alerts there than main and none main doesn't have
// (by rule and file). Exit 0 passes; 1 prints why not.
'use strict';

const API = 'https://api.github.com/repos/' + process.env.GITHUB_REPOSITORY;
async function alerts(ref) {
  const out = [];
  for (let page = 1; page <= 10; page++) {
    const r = await fetch(API + '/code-scanning/alerts?state=open&tool_name=CodeQL&per_page=100&page=' + page + '&ref=' + encodeURIComponent(ref),
      { headers: { authorization: 'Bearer ' + process.env.GH_TOKEN, accept: 'application/vnd.github+json' } });
    if (!r.ok) throw new Error('alerts for ' + ref + ': ' + r.status);
    const j = await r.json();
    out.push(...j);
    if (j.length < 100) break;
  }
  return out.map((a) => ({ rule: a.rule && a.rule.id, path: a.most_recent_instance && a.most_recent_instance.location && a.most_recent_instance.location.path }));
}

function judge(main, branch, paths) {
  const inPaths = (list) => list.filter((a) => paths.includes(a.path));
  const m = inPaths(main); const b = inPaths(branch);
  const key = (a) => a.rule + ' in ' + a.path;
  const known = new Set(m.map(key));
  const added = b.filter((a) => !known.has(key(a)));
  if (added.length) return 'adds what main does not have: ' + [...new Set(added.map(key))].join(', ');
  if (b.length >= m.length) return 'not fewer alerts in the changed files (main ' + m.length + ', the fix ' + b.length + ')';
  return null;
}

if (require.main === module) {
  const [branch, ...paths] = process.argv.slice(2);
  Promise.all([alerts('refs/heads/main'), alerts('refs/heads/' + branch)])
    .then(([m, b]) => { const why = judge(m, b, paths); if (why) { console.log('CodeQL proof failed: ' + why); process.exit(1); } console.log('CodeQL proof: fewer alerts, none new'); })
    .catch((e) => { console.log('CodeQL proof failed: ' + String(e.message || e).slice(0, 200)); process.exit(1); });
}
module.exports = { judge };
