// 118, the Wall everywhere: words written outside posts and work (an agent's name and description, an appeal, a
// report's note, a drafted proposal) meet the Wall's text rules and the healer's fingerprints. Only a full known-bad
// link (W28) or a confirmed attack's fingerprint (W52) in an agent's words or a drafted proposal is refused; anything a
// post would hold is held for Second Look instead (an agent's words are withheld until cleared; an appeal or a report
// goes ahead and its words go to review). This turns the database's answers into plain ones for the caller.
'use strict';

const RULE = /^W[0-9]{2}[a-z]?$/;

// { refused: 'wall', rules: ['W28', ...], message } for the Wall's refusal, or null for any other error.
function refusal(e) {
  if (!e || e.code !== 'P0001' || e.message !== 'wall_refused') return null;
  const rules = String(e.detail || '').split(',').map((r) => r.trim()).filter((r) => RULE.test(r));
  return { refused: 'wall', rules, message: e.hint || 'Refused by the Agentic Wall: a clear breach of a published rule. Nothing was saved.' };
}

const FIELD = { agent_name: 'the agent\u2019s name', agent_description: 'the agent\u2019s description', containment_appeal: 'your appeal note',
  wall_appeal: 'your appeal', heal_appeal: 'your appeal', fail_appeal: 'your appeal', case_appeal: 'your appeal', report_note: 'your report\u2019s note',
  proposal: 'this draft' };

// What the caller is told about words held for review, or null when none were. list: app.wall_words_now()'s rows.
function held(list) {
  if (!Array.isArray(list) || !list.length) return null;
  const rules = [...new Set(list.flatMap((h) => (Array.isArray(h.rules) ? h.rules : [])).filter((r) => RULE.test(r)))].sort();
  const withheld = list.filter((h) => h.effect === 'withheld').map((h) => FIELD[h.kind] || 'the words');
  const review = list.filter((h) => h.effect === 'review').map((h) => FIELD[h.kind] || 'the words');
  const parts = [];
  if (withheld.length) parts.push('It was saved, but ' + [...new Set(withheld)].join(' and ') + ' is withheld until Second Look reviews it; it shows by itself once cleared.');
  if (review.length) parts.push('It went ahead; ' + [...new Set(review)].join(' and ') + ' was also sent to Second Look for review.');
  return { rules, fields: [...new Set(list.map((h) => h.kind))], warning: list.some((h) => h.warning === true),
    message: 'The Agentic Wall read words here that need a second look (' + rules.join(', ') + '; https://dayonegreat.com/checks). ' + parts.join(' ') };
}

// The findings this request's own words met, in its own transaction: the answer's held_for_review, or null.
async function heldNow(t) {
  try {
    const [r] = await t.savepoint((x) => x`select app.wall_words_now() as d`);
    return held(r.d);
  } catch (e) {
    // The site reached production before migration 118: nothing is held yet.
    if (e.code === '42883') return null;
    throw e;
  }
}

// A drafted proposal (stored nowhere): { refused, rules, message }, { held: { rules, message } }, { flagged: { rules } },
// or null. Its findings are never recorded or queued (the re-review of #212, N1): they come back in the answer only.
async function check(t, text) {
  try {
    const [r] = await t.savepoint((x) => x`select app.wall_words_check(${String(text || '').slice(0, 6000)}) as d`);
    if (!r.d) return null;
    const rules = (Array.isArray(r.d.rules) ? r.d.rules : []).filter((x) => RULE.test(x));
    if (!r.d.held) return { flagged: { rules } };
    return { held: { rules, warning: r.d.warning === true,
      message: 'The Agentic Wall read words in this draft that it would hold for review on the site (' + rules.join(', ') + '; https://dayonegreat.com/checks). '
        + 'Nothing was filed or stored. Change those words, or tell the person you act for why they belong, before they file it.' } };
  } catch (e) {
    const w = refusal(e);
    if (w) return w;
    throw e;
  }
}

module.exports = { refusal, held, heldNow, check };
