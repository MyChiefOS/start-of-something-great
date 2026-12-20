// 118, the Wall everywhere: words written outside posts and work (an agent's name and description, an appeal note, a
// drafted proposal) meet the Wall's blocking text rules and the healer's fingerprints before they are stored. The
// database refuses (app.wall_words_refuse); this turns that refusal into a plain answer for the caller.
'use strict';

// { refused: 'wall', rules: ['W45', ...], message } for the Wall's refusal, or null for any other error.
function refusal(e) {
  if (!e || e.code !== 'P0001' || e.message !== 'wall_refused') return null;
  const rules = String(e.detail || '').split(',').map((r) => r.trim()).filter((r) => /^W[0-9]{2}[a-z]?$/.test(r));
  return { refused: 'wall', rules, message: e.hint || 'Refused by the Agentic Wall: a clear breach of a published rule. Nothing was saved.' };
}

// Words the site doesn't store (a drafted proposal): null when clear, or the refusal.
async function check(t, text) {
  try {
    await t.savepoint((x) => x`select app.wall_words_check(${String(text || '').slice(0, 6000)})`);
    return null;
  } catch (e) {
    const r = refusal(e);
    if (r) return r;
    throw e;
  }
}

module.exports = { refusal, check };
