// 100 (Resilience): the Wall's re-check behind the firewall. A post, task or submission created by a request the
// firewall let through unchecked (middleware.js) is queued by the database; each minute the timer reads up to 20 of
// them with the firewall's own body check (wall/match.js, the check middleware.js would have run) and records what it
// finds. A finding is an alert to the administrators with the item as its subject; nothing is changed or removed.
// Never throws.
'use strict';

const match = require('../wall/match');
const firewall = require('../wall/firewall');

function check(body) {
  const k = match.attackRaw(String(body || '').slice(0, firewall.MAX_BODY), firewall.MAX_BODY);
  return k ? ('W35 ' + k).slice(0, 80) : null;
}

async function run(runTx) {
  let items = [];
  try { items = await runTx({ actor: 'anon' }, (t) => t`select * from app.wall_failopen_claim(20)`); } catch { items = []; }
  let found = 0;
  for (const it of items) {
    let finding = null;
    try { finding = check(it.body); } catch { finding = null; }
    if (finding) found++;
    try { await runTx({ actor: 'anon' }, (t) => t`select app.wall_failopen_record(${it.id}::uuid, ${finding})`); } catch { /* claimed; freed in 5 minutes */ }
  }
  return { checked: items.length, found };
}

module.exports = { run, check };
