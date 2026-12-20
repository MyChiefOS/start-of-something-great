// The open weaknesses the Heal code workflow fixes (Aaron, Dec 20, 2026: "once a weakness is found related to a risk
// that I did not [accept]. I want it fixed"). Reads what the scanners found and writes one list, most severe first:
//   codeql.json   GitHub's open code-scanning alerts (CodeQL). A dismissed alert is an accepted risk: never listed.
//   semgrep.json  Semgrep's registry security rules over the site's code. A "nosemgrep" comment a person wrote is an
//                 accepted risk: Semgrep itself skips it.
// Only findings in files the patch writer may change (oversight/patcher.js pathAllowed) are listed: a weakness in a
// workflow or a migration is reported by the run, never patched automatically.
//   node scripts/heal-findings.js codeql.json semgrep.json > findings.json
'use strict';
const fs = require('fs');
const crypto = require('crypto');
const { pathAllowed } = require('../oversight/patcher');

const RANK = { critical: 4, high: 3, error: 3, medium: 2, warning: 2, low: 1, note: 1, info: 0 };
const read = (f) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return null; } };
const fp = (...a) => crypto.createHash('sha256').update(a.join('\n')).digest('hex').slice(0, 10);

function fromCodeql(alerts) {
  return (Array.isArray(alerts) ? alerts : []).filter((a) => a && a.state === 'open').map((a) => {
    const loc = (a.most_recent_instance && a.most_recent_instance.location) || {};
    const sev = (a.rule && (a.rule.security_severity_level || a.rule.severity)) || 'warning';
    return { source: 'codeql', id: 'codeql-' + a.number, rule: a.rule && a.rule.id, severity: sev, path: loc.path, line: loc.start_line,
      message: String((a.most_recent_instance && a.most_recent_instance.message && a.most_recent_instance.message.text) || (a.rule && a.rule.description) || '').slice(0, 600) };
  });
}
function fromSemgrep(out) {
  return ((out && out.results) || []).map((r) => ({ source: 'semgrep', rule: r.check_id, severity: String((r.extra && r.extra.severity) || 'warning').toLowerCase(),
    path: r.path, line: r.start && r.start.line, message: String((r.extra && r.extra.message) || '').slice(0, 600) }))
    .map((f) => ({ ...f, id: 'semgrep-' + fp(f.rule, f.path, f.line) }));
}

function list(codeql, semgrep) {
  const all = [...fromCodeql(codeql), ...fromSemgrep(semgrep)].filter((f) => f.path && f.rule);
  const fixable = all.filter((f) => pathAllowed(f.path));
  const sorted = fixable.sort((a, b) => (RANK[b.severity] || 0) - (RANK[a.severity] || 0) || a.id.localeCompare(b.id));
  return { fixable: sorted, not_fixable: all.filter((f) => !pathAllowed(f.path)).map((f) => ({ id: f.id, rule: f.rule, path: f.path })) };
}

if (require.main === module) process.stdout.write(JSON.stringify(list(read(process.argv[2]), read(process.argv[3])), null, 1) + '\n');
module.exports = { list, fromCodeql, fromSemgrep };
