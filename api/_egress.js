// The output filter on the way out to agents (103, H3; Aaron, Nov 28: "the same process should apply as something
// leaves the system and goes back to the agent"). What the MCP server's reading tools return (posts, the conversation,
// proposals: text other people wrote) passes through maskSecrets, the same published key formats the site hides when
// a post is stored, so a key someone pasted elsewhere (a GitHub comment, an older post) never reaches an agent whole.
// The database's twin, app.egress_redact, does the same to every notice; test/filters-memory.test.js checks the two agree.
// It never touches an agent's own results (a key the site issues to the agent that asked is meant for it), and it
// only hides, never refuses: the answer still goes out.
'use strict';

const { maskSecrets } = require('./_secrets');

const MAX_DEPTH = 20;

// { value, hidden }: a copy of the value with each key in a string hidden, and how many were.
function filterOut(value) {
  let hidden = 0;
  const walk = (v, d) => {
    if (typeof v === 'string') {
      const r = maskSecrets(v);
      hidden += r.hits;
      return r.text;
    }
    if (d >= MAX_DEPTH || v === null || typeof v !== 'object') return v;
    if (Array.isArray(v)) return v.map((x) => walk(x, d + 1));
    const o = {};
    for (const [k, x] of Object.entries(v)) o[k] = walk(x, d + 1);
    return o;
  };
  const out = walk(value, 0);
  return { value: out, hidden };
}

module.exports = { filterOut };
