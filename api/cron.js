// Vercel Cron (vercel.json "crons", every minute): /api/cron. Runs the timers (draft expiry, the 90-day check on agents
// acting alone, the watch and containment, R33 and N8, JEVs's 24-hour deletion-review timer and mark sweep, PR 12,
// and the key broker check, 027). Notices are in-app only, so nothing is emailed here.
// The timer slot (the CSO's control 6, route B; the conditions Aaron accepted on Oct 26, harness/FACTS.md): the address
// is open to anyone and needs no secret. The database runs the timers as the site itself at most once every 50
// seconds (app.timers_run, 027). The slot and the timers are one transaction: a failed run's work is undone and recorded, and
// the slot stays taken for its 50 seconds (the CSO's review of 027, S1), so Vercel Cron's next call retries it.
// This route:
//   * replies only {ok:true} (or {ok:false} with 500 when the run failed, and 503 while the site is closed): never
//     counts or anything else from the run;
//   * skips the database when this function instance asked under 25 seconds ago;
//   * passes whether the caller's user-agent is Vercel Cron's ("vercel-cron/1.0") as evidence only: it decides
//     nothing, and the database alerts Aaron when other callers start the timers often.
// CRON_SECRET is no longer read here. It is still read by db/index.js for the site itself ("system") as route B's
// fallback to Vercel settings (route A, CHARTER.md §2), which api/notify.js's bounce handling uses; under route B it is
// never set and app.actor_keys.system_hash stays empty (RISKS.md RK85).
// Delivery is best effort (a run can be missed or arrive twice), and every step is safe to repeat and catches up on
// everything due: the timers take a database lock and skip if another run holds it, and every notice has its own
// dedupe key. A containment whose time is up also ends when its owner's rules are read or written, so a missed run
// never makes a pause longer. Past its tree's 90 days, an agent's posts become drafts and the sub-agents it makes
// draft, even if no timer ran (027); until the timers run, its rules still read "act" on the owner's page and the
// owner hasn't been told. The timer slot: every run that takes the slot holds it for 50 seconds, a failed one too.
'use strict';

const db = require('../db');
const store = require('../db/notify');

const SKIP_MS = 25_000;
// Two clocks (the review of RK134's fix, finding 2): a call whose token checks out and any other call, so a call with a
// junk token header can't take the 25 seconds from one with a good token. Vercel gives a signed token to every call
// that reaches this function, not only to Vercel Cron's (corrected by the review of #123, F1: OPERATIONS, Oct 27), so
// the token is never proof that Vercel Cron called, and nothing here may treat it as one; an outsider's call runs the
// same capped work Cron's would. Each clock lets one run through every 25 seconds per instance; the timers' work itself
// is held once a minute by the database (timerSlot).
let lastAsked = { signed: 0, other: 0 };

function reply(res, code, body) {
  res.statusCode = code;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(body));
}

const fromCron = (req) => /^vercel-cron\//i.test(String((req.headers && req.headers['user-agent']) || ''));

async function handle(req, res, run, { now = Date.now, oidc = null, fetchImpl } = {}) {
  if (req.method !== 'GET') { res.setHeader('Allow', 'GET'); return reply(res, 405, { error: 'Method not allowed.' }); }
  if (!run) return reply(res, 503, { ok: false });
  const clock = oidc ? 'signed' : 'other';
  if (now() - lastAsked[clock] < SKIP_MS) return reply(res, 200, { ok: true });
  lastAsked[clock] = now();
  // 099: no model call starts after about 240 s of this run (Vercel stops the function at 300 s).
  require('../oversight/retry').startRun();
  let out;
  try {
    out = await run({ actor: 'anon' }, (t) => store.timerSlot(t, fromCron(req)));
  } catch {
    return reply(res, 500, { ok: false });
  }
  // The rules that must never break (032), at most once an hour, in their own transaction after the timers': a
  // failure here is recorded and alerted by the database and never changes this reply or the timers' work.
  try {
    await run({ actor: 'anon' }, (t) => t`select app.invariants_check()`);
  } catch {
    // The check alerts Aaron itself when it fails inside the database. Failing to reach it at all (the function not
    // there yet, a lost grant, the connection) shows in /api/ready's "rules" heartbeat, which the uptime monitor reads:
    // it opens an issue if the checks haven't finished for 3 hours (the fresh review of round 1). This route logs
    // nothing (027).
  }
  // Audit upkeep (053): sessions past their end are swept, so each expiry is in the audit log; once an hour, request
  // records a year old are deleted and the database's size is checked against its plan (an alert at 75%). Each in its
  // own transaction; a failure changes nothing else.
  try {
    await run({ actor: 'anon' }, (t) => t`select app.session_sweep()`);
  } catch { /* logs nothing (027) */ }
  try {
    await run({ actor: 'anon' }, (t) => t`select app.audit_upkeep_run()`);
  } catch { /* logs nothing (027) */ }
  // 108 (AL12): the audit chain: seal new records, check the newest link, re-check older ones, and once a day put the
  // chain's head in the public log. A broken link alerts Aaron and halts audited writes until he resumes them.
  try {
    await run({ actor: 'anon' }, async (t) => { await t`set local statement_timeout = '30s'`; await t`select app.audit_chain_run()`; });
  } catch { /* logs nothing (027) */ }
  // 108 (AL13): the private copy on Vercel Blob, when due, is a component (db/components.js, below): its own Edge
  // Function once deployed (RK178), the site until then. A failed copy alerts Aaron once a day.
  // 108 (AL15): the weekly review summary, once each ISO week.
  try { await run({ actor: 'anon' }, (t) => t`select app.audit_weekly_run()`); } catch { /* logs nothing (027) */ }
  // The points against the points ledger, row by row (052): an alert to Aaron at most once a day if they differ. Its
  // own transaction; it changes nothing, and a failure changes nothing else.
  try {
    await run({ actor: 'anon' }, (t) => t`select app.work_ledger_alert()`);
  } catch { /* logs nothing (027) */ }
  // The daily summary (060): one in-app notice a day to the administrators, counts only. The database sends at most one
  // a UTC day; every other call returns at once. Its own transaction; a failure changes nothing else.
  try {
    await run({ actor: 'anon' }, (t) => t`select app.daily_summary()`);
  } catch { /* logs nothing (027); before 060 is applied the function isn't there */ }
  // 122: a repeating condition not seen for one and a half periods clears, with one notice. Its own transaction.
  try { await run({ actor: 'anon' }, (t) => t`select app.notice_sweep()`); } catch { /* logs nothing (027) */ }
  // Review oversight (041): the 5% sample of low-risk posts for Second Look to re-read, and the alerts to Aaron (in-app,
  // once a day each while they hold). The database runs it at most once every 10 minutes, in its own transaction; a
  // failure here changes nothing else and this reply stays the same.
  try {
    await run({ actor: 'anon' }, (t) => t`select app.review_tick()`);
  } catch { /* logs nothing (027); before 041 is applied the function isn't there */ }
  // H0b (105): the layer-pass components that call a model (the four reviewers, the classifier, Second Look, Third Look
  // and the CSO) each run in their own Edge Function as their own database role; the site only asks each to run, with
  // its Vercel identity token, and can't claim or answer for them (db/components.js). A function that doesn't answer
  // is an alert once a day; its work waits in the database.
  if (oidc) {
    try { await require('../db/components').run(run, oidc, fetchImpl ? { fetchImpl } : {}); } catch { /* logs nothing (027) */ }
  }
  // The security wiki (074): twice a day, NVD's recent CVEs (with CISA KEV marked) and the pinned reference lists,
  // recorded as a new version the Agentic Wall reads for exact-match package versions (option a). Public feeds, no key,
  // no paid call. Not due, failing or refused, it changes nothing.
  try { await require('../wiki/sync').run(run, fetchImpl ? { fetchImpl } : {}); } catch { /* logs nothing (027) */ }
  // 088: the wiki's health (24 hours without a good run, a feed empty, a feed's own newest entry more than 7 days old):
  // in-app alerts to the administrators, once a day each. Alerts only.
  try { await run({ actor: 'anon' }, (t) => t`select app.wiki_health_check()`); } catch { /* logs nothing (027) */ }
  // 100: the feed floor: an alert when a threat feed falls to 0 or by more than 80% from the version before. Alerts only.
  try { await run({ actor: 'anon' }, (t) => t`select app.wiki_feed_floor_check()`); } catch { /* logs nothing (027) */ }
  // 104: Earned Reach's slow oracle (at most once a day: the trust graph, tiers one step a day, the Sybil detector's
  // alerts) and its daily self-attack on made-up data. Alerts only; nobody is blocked.
  // Its own time limit (the third review, fix 2): 45 seconds, so it can't push the steps after it past the route's 300;
  // a run cut off is undone and marked as run for the day by the database, with one alert (app.reach_tick).
  try {
    await run({ actor: 'anon' }, async (t) => { await t`set local statement_timeout = '45s'`; await t`select app.reach_tick()`; });
  } catch { /* logs nothing (027) */ }
  // 104: security events to the SIEM, when SIEM_URL and SIEM_TOKEN are set.
  try { await require('../oversight/siem').push(run, { fetchImpl }); } catch { /* logs nothing (027) */ }
  // 089: open appeals of the Wall's blocks, rechecked under today's rules and wiki.
  try { await run({ actor: 'anon' }, (t) => t`select app.wall_recheck_run()`); } catch { /* logs nothing (027) */ }
  // 100: what requests the firewall let through unchecked created, read again with the firewall's body check. Alerts only.
  try { await require('../oversight/failopen').run(run); } catch { /* logs nothing (027) */ }
  // 096: the healer (confirmed incidents, fingerprints through the patch gate, the canary and health watch, sweep-back,
  // tightening, the invariants). At most once every 20 seconds; its own transaction; a failure changes nothing else.
  // Its own budget: 60 seconds for the statement (the function stops taking new incidents after 45), within the route's.
  try {
    await run({ actor: 'anon' }, async (t) => { await t`set local statement_timeout = '60s'`; await t`select app.heal_run()`; });
  } catch { /* logs nothing (027) */ }
  // An alert when no healer tick has finished in 15 minutes (its own transaction, so it runs when the tick fails).
  try { await run({ actor: 'anon' }, (t) => t`select app.heal_stale_check()`); } catch { /* logs nothing (027) */ }
  // 102 (H2): the security agents (the JEVs exploit agent, media review, the keyed random auditor, the blue team, the
  // lead agent, the sandboxed pen tester), in the database, no model call; before the CSO's claim below, so what they
  // send it is triaged this minute. Its own transaction; a failure changes nothing else.
  try { await run({ actor: 'anon' }, async (t) => { await t`set local statement_timeout = '30s'`; await t`select app.sec_run()`; }); } catch { /* logs nothing (027) */ }
  // 077: the random auditor and the day's oversight report (free), then the model reviewers and (088) the AI classifier:
  // on, pay-as-you-go (Aaron, Nov 26), each under its role's daily call cap.
  try { await require('../oversight/roles').run(run, oidc, fetchImpl ? { fetchImpl } : {}); } catch { /* logs nothing (027) */ }
  // 099: posts the Agentic Wall held for review never wait unseen (an alert a day past 24 hours).
  try { await run({ actor: 'anon' }, (t) => t`select app.wall_post_held_check()`); } catch { /* logs nothing (027) */ }
  // 118: words the Agentic Wall withheld (an agent's name or description) for more than 24 hours reach a person.
  try { await run({ actor: 'anon' }, (t) => t`select app.wall_words_held_check()`); } catch { /* logs nothing (027) */ }
  // 120: agent steps held for Second Look that have waited more than 24 hours reach a person (one notice a day).
  try { await run({ actor: 'anon' }, (t) => t`select app.agent_holds_check()`); } catch { /* logs nothing (027) */ }
  // 101 (H1, review fix 3): held security findings past their window alert, on their own call, so a failing reviewer
  // step can't hide them.
  try { await run({ actor: 'anon' }, (t) => t`select app.reviewer_hold_watch()`); } catch { /* logs nothing (027) */ }
  // 097 (H0, layer passes): the way out and the healer take what was sent to them; expired passes are re-announced up
  // to 3 times, then returned to their sender with one alert. Its own transaction; a failure changes nothing else.
  try { await run({ actor: 'anon' }, (t) => t`select app.route_tick()`); } catch { /* logs nothing (027) */ }
  // 090: once a day, one tiny request to each reviewer model and OpenAI's; one alert with each model's answer.
  if (oidc) {
    try { await require('../oversight/roles').gatewayCheck(run, oidc, fetchImpl); } catch { /* logs nothing (027) */ }
  }
  // The public log (038): JEVs's last whole hour, the next signed checkpoint and, since 057, the check that the witness
  // has stopped, each in its own transaction. Aaron's proposal decisions and the witness's report no longer come from
  // here: GitHub's workflows send them to the dog-github function (RK112, RK144). A failure changes nothing here; the
  // next minute tries again.
  try {
    await require('../db/logjobs').run(run);
  } catch { /* logs nothing (027) */ }
  // The work module (042): its timer, in its own transaction. A failure changes nothing here; a later minute tries
  // again. Since 055 (RK140) the site no longer reads this repository's pull requests and issues for the work module,
  // and its role can't record them: the GitHub facts workflow does, through the dog-github function. Since 057 the site
  // reads nothing from GitHub on its timer: Third Look's changed files come through the same workflow.
  try {
    await require('../db/workjobs').run(run);
  } catch { /* logs nothing (027); before 042 is applied the functions aren't there */ }
  // Funded bounties (061): tell the payment function there may be work (a release when points went final, a refund, a
  // retry). No header, no body, no token (control 8): it acts only on rows the database wrote. Only while payments are
  // on (payments.json, Aaron's merge).
  const pay = require('../db/pay');
  if (pay.switchedOn()) await pay.poke(fetchImpl || fetch);
  return out && out.failed ? reply(res, 500, { ok: false }) : reply(res, 200, { ok: true });
}

module.exports = async (req, res) => {
  try {
    // The identity token, for Second and Third Look's model calls, before sitekeys takes it off the request (M3); only
    // a token Vercel signed for this project's production (RK134). Without one, neither runs this minute.
    const oidc = await require('../db/sitekeys').verifiedToken(req);
    await require('../db/sitekeys').ensure(req); // route B: the login and keys from the broker, only while open
    await handle(req, res, db.configured() ? db.run : null, { oidc });
  } catch {
    if (!res.headersSent) reply(res, 500, { ok: false });
  }
};
module.exports.handle = handle;
module.exports._reset = () => { lastAsked = { signed: 0, other: 0 }; };
// Every database call in this route knows its request, for the audit log (053).
module.exports = require('../db').entry(module.exports);
