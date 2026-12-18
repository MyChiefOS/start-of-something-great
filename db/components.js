// H0b (migration 105; design/h0-layer-passes.md, "Limits"): the layer-pass components that call a model each run in
// their own Edge Function (supabase/functions/dog-rt-*), as their own database role. Every minute the site's timer:
//   1. asks all eight functions to run, with the site's Vercel identity token (that is all it can ask: the function
//      claims its own work, calls the model itself and records the answer as itself), and notes each answer
//      (app.route_fn_note; counts only);
//   2. isolates a component the first time its function answers 200 with main's source digest
//      (db/component-digests.json, written by scripts/function-digests.js): app.route_fn_isolate takes that component's
//      functions from the site's login, once and for good. Deploys happen only after the merge, so this is what turns
//      isolation on without a gap;
//   3. runs, itself, the step of every component not isolated yet, exactly as before 105, so no work waits for a deploy.
// Once a component is isolated and its function stops answering, one alert a day names it; its work waits.
'use strict';

const { functionsBase } = require('./sitekeys');
const EXPECTED = require('./component-digests.json');

const COMPONENTS = ['exploit_researcher', 'penetration_tester', 'quality_assurance', 'solution_architect', 'classifier', 'second_look', 'third_look', 'cso'];
// The timer's budget (Dec 18 review, minor a): the eight are asked at once and waited on for at most WAIT_MS together;
// the site's own steps for components not isolated yet stop starting once BUDGET_MS has passed since this run began. So
// this part can't take more than about BUDGET_MS of the route's 300 seconds, and everything /api/cron runs after it
// (the wiki, Earned Reach, the Wall's appeal recheck, the fail-open recheck, the healer, the security agents) still runs.
// A step not started waits for the next minute, as a failed one does.
const WAIT_MS = 90000;
const BUDGET_MS = 150000;
const functionName = (c) => 'dog-rt-' + c.replace(/_/g, '-');
// The functions' base address: the same fixed choice as the key broker's (db/sitekeys.js functionsBase).
const base = (env = process.env) => functionsBase(env);

async function one(fetchImpl, url, token, waitMs = WAIT_MS) {
  try {
    const r = await fetchImpl(url, { method: 'POST', redirect: 'error', headers: { authorization: 'Bearer ' + token, 'content-length': '0' },
      signal: AbortSignal.timeout(waitMs) });
    let calls = 0;
    try { const b = await r.json(); calls = Number(b && b.calls) || 0; } catch { /* counts only */ }
    let digest = null;
    try { digest = (r.headers && typeof r.headers.get === 'function' && r.headers.get('x-source-digest')) || null; } catch { digest = null; }
    return { outcome: r.status === 200 ? 'ok' : r.status === 401 ? 'refused' : r.status === 404 ? 'missing' : 'failed', status: r.status, calls, digest };
  } catch (e) {
    return { outcome: e && e.name === 'TimeoutError' ? 'timeout' : 'unreachable', status: 0, calls: 0, digest: null };
  }
}

// The site's own step for a component not isolated yet (the code that ran on the site before 105).
function siteStep(component, runTx, token, opts) {
  const roles = require('../oversight/roles');
  if (component === 'classifier') return roles.reviewerStep(runTx, token, 'classifier', opts);
  if (component === 'cso') return roles.cso(runTx, token, opts.fetchImpl);
  if (component === 'second_look') return require('./secondlook').run(runTx, token, opts);
  if (component === 'third_look') return require('./thirdlook').run(runTx, token, opts);
  return roles.reviewerStep(runTx, token, component, opts);
}

async function run(runTx, token, { fetchImpl = fetch, env = process.env, expected = EXPECTED, waitMs = WAIT_MS, budgetMs = BUDGET_MS, step = siteStep } = {}) {
  const started = Date.now();
  const at = base(env);
  if (!at || typeof token !== 'string' || token.length < 20) return { asked: 0 };
  let isolated = [];
  try { [{ list: isolated }] = await runTx({ actor: 'anon' }, (t) => t`select app.route_fn_isolated_list() as list`); } catch { isolated = []; }
  isolated = new Set(Array.isArray(isolated) ? isolated : []);
  const got = await Promise.all(COMPONENTS.map((c) => one(fetchImpl, at + '/' + functionName(c), token, waitMs)));
  const newly = [];
  for (let i = 0; i < COMPONENTS.length; i++) {
    const c = COMPONENTS[i];
    const g = got[i];
    try { await runTx({ actor: 'anon' }, (t) => t`select app.route_fn_note(${c}, ${g.outcome}, ${g.status}, ${g.calls})`); } catch { /* the next minute notes again */ }
    if (!isolated.has(c) && g.outcome === 'ok' && typeof expected[c] === 'string' && g.digest === expected[c]) {
      try {
        const [{ r }] = await runTx({ actor: 'anon' }, (t) => t`select app.route_fn_isolate(${c}, ${g.digest}) as r`);
        isolated.add(c);
        if (r) newly.push(c);
      } catch { /* not isolated: the site keeps doing its step */ }
    }
  }
  const onSite = COMPONENTS.filter((c) => !isolated.has(c));
  const deferred = [];
  for (const c of onSite) {
    if (Date.now() - started >= budgetMs) { deferred.push(c); continue; }
    try { await step(c, runTx, token, { fetchImpl }); } catch { /* logs nothing (027); the next minute tries again */ }
  }
  return { asked: COMPONENTS.length, isolated: [...isolated].sort(), newly, onSite, deferred, results: Object.fromEntries(COMPONENTS.map((c, i) => [c, got[i]])) };
}

module.exports = { run, base, functionName, siteStep, COMPONENTS, WAIT_MS, BUDGET_MS };
