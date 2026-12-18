// H0b (migration 105; design/h0-layer-passes.md, "Limits"): one layer-pass component that calls a model, run as its own
// Supabase Edge Function with its own database identity. Shared by the eight dog-rt-* functions and the tests; each
// function fixes its component's name in its own index.ts, never from a request.
//
// The caller: only a function of our own Vercel project (the site's timer, /api/cron), proved by Vercel's identity
// token (./vercel-oidc.mjs, the same check as the key broker's, with the environment chosen once from SUPABASE_URL,
// ../dog-keys/target.mjs). A request can say nothing but "run now": no item, no verdict, no role. The function then
// claims its own work, acting as its own database role (SET LOCAL ROLE in each transaction; the site's login is no
// member of these roles, so it can't), reads the work, puts it to the model through the AI Gateway itself with the
// same token, and records the answer as itself. So whoever controls the site's process can make a component run, but
// can't choose what it reads, what it answers or whom it answers as. No password, key or token is stored for this.
// Answers carry counts only, and x-source-digest (R-3).
import reviewers from './site/oversight/roles.mjs';
import secondLook from './site/db/secondlook.mjs';
import thirdLook from './site/db/thirdlook.mjs';

// Each component: its database role and its step. runTx(opts, fn) runs fn in one transaction as that role.
export const COMPONENTS = {
  // A reviewer's and the classifier's step includes H1's extra readings for that role (canaries, second readings, bench).
  exploit_researcher: { role: 'dog_rt_reviewer_exploit_researcher', step: (runTx, token, o) => reviewers.reviewerStep(runTx, token, 'exploit_researcher', o) },
  penetration_tester: { role: 'dog_rt_reviewer_penetration_tester', step: (runTx, token, o) => reviewers.reviewerStep(runTx, token, 'penetration_tester', o) },
  quality_assurance: { role: 'dog_rt_reviewer_quality_assurance', step: (runTx, token, o) => reviewers.reviewerStep(runTx, token, 'quality_assurance', o) },
  solution_architect: { role: 'dog_rt_reviewer_solution_architect', step: (runTx, token, o) => reviewers.reviewerStep(runTx, token, 'solution_architect', o) },
  classifier: { role: 'dog_rt_reviewer_classifier', step: (runTx, token, o) => reviewers.reviewerStep(runTx, token, 'classifier', o) },
  cso: { role: 'dog_rt_cso', step: (runTx, token, o) => reviewers.cso(runTx, token, o.fetchImpl) },
  second_look: { role: 'dog_rt_second_look', step: async (runTx, token, o) => (await secondLook.run(runTx, token, o)).decided },
  third_look: { role: 'dog_rt_third_look', step: async (runTx, token, o) => (await thirdLook.run(runTx, token, o)).decided }
};

// The only roles a component's function may act as.
const ROLES = new Set(Object.values(COMPONENTS).map((c) => c.role));

// The function's name for a component: dog-rt-<name with dashes>.
export const functionName = (c) => 'dog-rt-' + c.replace(/_/g, '-');

// A transaction runner acting as one role. sql: a postgres.js client (the login Supabase gives every function).
// asRole marks it, so the shared code (oversight/roles.js) uses the component's own entry points for its notes.
export function runAs(sql, role) {
  if (!/^dog_rt_[a-z_]+$/.test(role) || !ROLES.has(role)) throw new Error('bad component role');
  const runner = (_opts, fn) => sql.begin(async (t) => {
    // set_config('role', ..., true) is SET LOCAL ROLE with the role as a parameter, not as text in the query.
    await t`select set_config('role', ${role}, true)`;
    await t`set local statement_timeout = '30s'`;
    return fn(t);
  });
  runner.asRole = role;
  return runner;
}

// One request: { method, token } -> { status, body }. verify throws Refused for a token that isn't ours. db() opens the
// database only once the token has passed (a GET, the daily watch's, opens nothing).
export async function handle(component, { method, token }, { verify, Refused, db, fetchImpl }) {
  const c = COMPONENTS[component];
  if (!c) return { status: 500, body: { ok: false, error: 'unknown component' } };
  if (method !== 'POST') return { status: 405, body: { ok: false, error: 'POST only' } };
  try {
    await verify(token);
  } catch (e) {
    if (Refused && e instanceof Refused) return { status: 401, body: { ok: false, error: 'refused: ' + e.message } };
    throw e;
  }
  const calls = await c.step(runAs(db(), c.role), token, fetchImpl ? { fetchImpl } : {});
  return { status: 200, body: { ok: true, component, calls: Number(calls) || 0 } };
}
