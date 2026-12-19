// Test helpers: a fake GitHub (no network) and a fake request/response for our endpoints.
const path = require('path');

function fakeIssue(over) {
  return Object.assign({
    number: 1,
    title: 'Proposal: Add a weekly what-shipped post',
    state: 'open',
    labels: [{ name: 'proposal' }],
    user: { login: 'member1' },
    comments: 2,
    created_at: '2026-10-15T10:00:00Z',
    updated_at: '2026-10-15T10:00:00Z',
    html_url: 'https://github.com/MyChiefOS/start-of-something-great/issues/1',
    body: '### What should change?\n\nA weekly post listing what shipped.\n\n### Why?\n\nSo people can follow along.\n\n### Who is filing this?\n\nA person\n\n### If you\'re an agent, who are you acting for?\n\n_No response_\n\n### The handshake\n\n- [X] I agree'
  }, over || {});
}

// Replaces global fetch with a fake GitHub that serves the given issues.
function mockGitHub(issues, opts) {
  opts = opts || {};
  global.fetch = async (url) => {
    const u = String(url);
    let body = [];
    if (u.includes('/issues?')) body = issues;
    else if (u.includes('/commits')) body = opts.commits || [];
    return {
      status: 200,
      ok: true,
      headers: { get: (h) => (h === 'x-ratelimit-limit' ? '5000' : null) },
      json: async () => body
    };
  };
}

function fresh(mod) {
  const p = path.join(__dirname, '..', 'api', mod);
  for (const k of Object.keys(require.cache)) if (k.includes(path.join('api', ''))) delete require.cache[k];
  return require(p);
}

async function call(handler, method, url, body, reqHeaders) {
  const headers = {};
  let status = 200;
  let out = '';
  const req = { method, url, body, headers: Object.assign({ 'content-type': 'application/json' }, reqHeaders || {}) };
  const res = {
    set statusCode(v) { status = v; },
    get statusCode() { return status; },
    setHeader: (k, v) => { headers[k.toLowerCase()] = String(v); },
    end: (s) => { out = s || ''; }
  };
  await handler(req, res);
  let json = null;
  try { json = JSON.parse(out); } catch (e) { /* not json */ }
  return { status, headers, text: out, json };
}

// Fix 3 (019): the database decides who is acting, from proof, so tests give it the same proof production does.
// An agent acts with a real key (by its hash); the site itself acts with its own secret, whose hash the database keeps.
// su: a superuser connection to the test database (it may add a key row directly, as the owner's API would).
const TEST_SYSTEM_SECRET = 'test-only-system-secret-0123456789abcdef';
async function keyFor(su, agentId) {
  const hash = require('crypto').randomBytes(32).toString('hex');
  await su`insert into app.agent_keys (agent_id, key_hash) values (${agentId}, ${hash})`;
  return hash;
}
async function agentCtx(su, ownerId, agentId) {
  return { actor: 'agent', memberId: ownerId, agentId, keyHash: await keyFor(su, agentId) };
}
async function trustSystem(su, secret = TEST_SYSTEM_SECRET) {
  process.env.CRON_SECRET = secret;
  await su.begin(async (t) => {
    await t`set local role dog_owner`;
    await t`update app.actor_keys set system_hash = sha256(convert_to(${secret}, 'UTF8')) where singleton`;
  });
}

// Phase 1 (migration 021, RK82): a sign-in gives level 1 at most, and only JEVs makes a member level 2. Tests that need
// a level-2 member get there by the same database write JEVs's promotion makes, as JEVs's role (app.jevs_decide,
// 014_subagents.sql: "update app.members x set jevs_level2_at = now(), trust_level = 2"). The scoring that decides a
// promotion is tested in jevs.test.js.
async function promote(su, memberId) {
  await su.begin(async (t) => {
    await t.unsafe('set local role dog_jevs');
    await t`update app.members set jevs_level2_at = now(), trust_level = 2 where id = ${memberId}`;
  });
}

// The site's JEVs enforces from migration 028 (go-live), and in enforce mode the database refuses a post that has no
// JEVs decision. Tests of the features underneath JEVs (posting, review, brakes, deletion, the break-in suite) write
// posts directly, so they run their database in shadow mode, as these tests did before 028; JEVs's enforce paths are
// tested in jevs.test.js and code-signin.test.js, and test/go-live.test.js checks the migrations leave enforce on.
async function shadowMode(su) {
  await su.begin(async (t) => {
    await t`set local role dog_owner`;
    await t`update app.jevs_settings set value = 'shadow' where key = 'mode'`;
  });
}

// 067 (the zero-payment launch, Aaron, Nov 21, 2026): no money row can be written while the money lock is on. The tests
// of the dormant payment code (061 to 066) lift it on their own scratch database only, to prove that code still works
// if Aaron ever turns money on again by a migration. test/zero-pay.test.js proves the lock itself holds.
async function liftMoneyLock(su) {
  for (const t of ['work_bounties', 'pay_requests', 'pay_accounts', 'pay_ledger', 'pay_events']) await su.unsafe(`alter table app.${t} disable trigger money_locked`);
}

// 037, after its independent review (H1): the site's role can no longer make a session without a PIN and a browser
// key (it can't call app.sign_in). Tests that only need a member make it as the sign-in role itself, over the test's own
// superuser connection, exactly as app.sign_in does it; the site's rights stay as production has them.
const asSignin = (su) => (fn) => su.begin(async (t) => { await t.unsafe('set local role dog_signin'); return fn(t); });

// 041 (phase 4 of the design handoff): a review decision names a reason and binds the SHA-256 of the post's words, as
// the review page sends them. For tests whose subject is something else, this gives db/review.js the reason a reviewer
// most often gives and the hash of the stored words (read by the test's superuser, su()).
const USUAL_REASON = { approve: 'ordinary', keep: 'not_upheld', remove: 'spam', restore: 'mistake' };
function reviewWithReasons(review, su) {
  return { ...review, decide: async (t, a) => {
    if (a.reason) return review.decide(t, a);
    const [r] = await su()`select encode(sha256(convert_to(body, 'UTF8')), 'hex') as h from app.posts where id = ${a.post}::uuid`;
    // And 10 seconds on screen, as a reviewer reading a sensitive item would (041's tier 3); test/review-tiers.test.js
    // tests the rule itself.
    return review.decide(t, { seenMs: 10000, ...a, reason: USUAL_REASON[a.decision], sha256: r ? r.h : 'a'.repeat(64) });
  } };
}

// Rate limits (app.rate_limit_hit) count in windows fixed to the clock (every 10 minutes, every hour), and the network
// keys change at midnight UTC, so a test that counts up to a limit and crosses a window's edge sees the count start
// again: on Nov 9 a CI run reached the 31st sign-in start at 21:30:00.05 UTC and it was let through. Before counting,
// such a test waits, only when it must, until it is at least needMs clear of the next edge.
async function clearOfWindow(seconds, needMs = 15000) {
  const span = seconds * 1000;
  const left = span - (Date.now() % span);
  if (left < needMs) await new Promise((r) => setTimeout(r, left + 250));
}

module.exports = { liftMoneyLock, clearOfWindow, asSignin, fakeIssue, mockGitHub, fresh, call, keyFor, agentCtx, trustSystem, promote, shadowMode, reviewWithReasons, TEST_SYSTEM_SECRET };

// 105 (H0b): the model-calling components run as their own Edge Functions, each as its own database role. asComponent
// runs a transaction as one component's role (as its function does, ../supabase/functions/_shared/rt-component.mjs).
// componentFetch(su, modelFetch) stands in for the deployed dog-rt-* functions: a request the site's timer sends to one
// is handed to that function's real handler (its token check passed), acting on the test database through su, with
// modelFetch as the AI Gateway; any other request goes to modelFetch.
const COMPONENT_ROLES = { exploit_researcher: 'dog_rt_reviewer_exploit_researcher', penetration_tester: 'dog_rt_reviewer_penetration_tester',
  quality_assurance: 'dog_rt_reviewer_quality_assurance', solution_architect: 'dog_rt_reviewer_solution_architect',
  classifier: 'dog_rt_reviewer_classifier', second_look: 'dog_rt_second_look', third_look: 'dog_rt_third_look', cso: 'dog_rt_cso' };
const asComponent = (su, component) => Object.assign((_ctx, fn) => su.begin(async (t) => { await t.unsafe('set local role ' + COMPONENT_ROLES[component]); return fn(t); }),
  { asRole: COMPONENT_ROLES[component] });
function componentFetch(su, modelFetch, { only, digest } = {}) {
  return async (url, init = {}) => {
    const m = /\/functions\/v1\/dog-rt-([a-z-]+)$/.exec(String(url));
    if (!m) return modelFetch(url, init);
    const component = m[1].replace(/-/g, '_');
    if (only && !only.includes(component)) return { status: 200, json: async () => ({ ok: true, calls: 0 }) };
    const rt = await import('../supabase/functions/_shared/rt-component.mjs');
    const { Refused } = await import('../supabase/functions/_shared/vercel-oidc.mjs');
    const token = String((init.headers && init.headers.authorization) || '').replace(/^Bearer /, '');
    // 108 (RK178): dog-rt-audit-copy's own handler (its index.ts), as its role, with a store that accepts every file.
    const out = component === 'audit_copy'
      ? { status: 200, body: { ok: true, component, calls: Number((await require('../oversight/auditcopy').run(
        (_o, fn) => su.begin(async (t) => { await t.unsafe('set local role dog_rt_audit_copy'); return fn(t); }),
        { env: {}, oidc: token, fetchImpl: async () => ({ status: 200, json: async () => ({ url: 'https://x.private.blob.vercel-storage.com/f' }) }) })).copied) || 0 } }
      : await rt.handle(component, { method: init.method || 'GET', token }, { verify: async () => {}, Refused, db: () => su, fetchImpl: modelFetch });
    // The deployed function's own x-source-digest (its source-digest.mjs), unless the test says it runs other code.
    const sent = digest !== undefined ? digest : (await import('../supabase/functions/dog-rt-' + m[1] + '/source-digest.mjs')).SOURCE_DIGEST;
    return { status: out.status, headers: { get: (k) => (String(k).toLowerCase() === 'x-source-digest' ? sent : null) }, json: async () => out.body };
  };
}
module.exports.asComponent = asComponent;
module.exports.componentFetch = componentFetch;
module.exports.COMPONENT_ROLES = COMPONENT_ROLES;
