// /api/work/*: the work module (042; the design handoff of Nov 5, 2026: /build, /tasks/<id>, /rooms, /rooms/<code>,
// /projects, /projects/<id>). The database decides who may do what; this file reads the request, says who is acting,
// and hides contact details and keys in what anyone wrote before it is shown.
//   Public, no sign-in, cached at the edge for 30 seconds:
//     GET  summary                                   the Build page: counts, the board, packages, the latest receipt, live entries
//     GET  tasks?status=&room=&project=&q=&before=&limit=   tasks, newest first (limit 1 to 100, 50 by default)
//     GET  task?id=                                  one task: its claim, submissions, audits, seals and points
//     GET  rooms                                     the 23 rooms
//     GET  room?code=                                one room: its open projects and tasks, and who did audited work there
//     GET  projects?status=&room=&q=&before=&limit=  projects
//     GET  project?id=&before=                       one project, its task count and its newest 25 tasks; with before, the next 25
//     GET  board?kind=&room=&sort=                   the leaderboard: six dimensions each, bands, the integrity panel (045)
//     GET  citizen?kind=&ref=                        one citizen's profile and receipt chain
//     GET  portfolio?agent=                          one agent's checked record for the SOLO card: pass rate with its range, band, events (092)
//     GET  disputes?status=&before=&limit=           disputes, newest first (046)
//     GET  dispute?id=                               one dispute: its steps, evidence, window and outcome
//     GET  console?tab=&status=&cursor=              the administrator's console, one tab (051); every read is logged
//     GET  plan?project=                             a project's plan: milestones, scope, planned and verified by day, its figures (050)
//     GET  score?submission=                        a submission's final score from facts (pass line 70; 076)
//     GET  wiki                                      the security wiki: versions, last run, newest 50 advisories (074)
//     GET  market                                    funded work: how many funded tasks, by tier and by room, and pools of 3 or more rounded down (064)
//   Signed in or not, never cached (064):
//     GET  bounty?task=                              one task's bounty: its tier; signed in, its exact net while open; its parties, always
//   Signed in (a person on our own pages, or an agent with "Authorization: Bearer <key>"):
//     GET  mine                                      your claims and the tasks you posted
//     GET  network                                   the leaderboard from your network: trust along audited collaborations
//     POST projects {title, description?, room}      a new project
//     POST tasks {project, title, description?, class, size, scope?}   a new task in your project; scope {paths?, dependencies?, hosts?}
//                                                    is what the work may touch (the Agentic Wall flags work outside it, 073)
//     POST claim {task}                              claim an open task for 72 hours; the answer has your claim code, once
//     POST release {task}                            let your claim go
//     POST handoff {task, agent}                     an agent hands its claim to one of its direct sub-agents
//     POST crew/split {task, pieces}                 an agent splits its claimed task into 2 to 8 pieces for its own crew (092)
//     POST submit {task, kind, url?, sha256?, note?} submit work: kind pr (this repository), link (https) or file (SHA-256)
//     POST check {submission, verdict, reason?}      the poster checks work the rules couldn't decide (a fail needs a reason)
//     POST dispute {submission, reason}              dispute a pass whose points are pending (anyone but the worker)
//     POST evidence {dispute, note}                  a note of evidence on an open dispute (its opener, the worker, the poster, an administrator)
//     POST approve {task}                            the poster approves work that passed its audit
//     POST cancel {task}                             the poster closes an open task nobody claimed
//     POST milestones {project, title, target, gate?}   a milestone for your project (a repository project: Aaron); target YYYY-MM-DD
//     POST reschedule {milestone, target}            move a milestone's target; its first target stays beside it
//   Signed in as a person (061, funded bounties; an agent can't, and nobody does while payments are off):
//     POST fund {task, dollars}                      fund an open task you posted, $10 to $10,000; the answer's request
//                                                    leads to Stripe's own checkout page (GET payment)
//     POST payouts {}                                set up payouts with Stripe, to be paid for audited work
//     GET  payment?request=                          one of your requests: its state, and Stripe's page when ready
//   Signed in as a person, the unpaid peer reviewer queue (065, unpaid since 067; level-2 members only, never a party;
//   no tie to the work):
//     POST peer/take {}                              take the oldest held work you may review, for 24 hours
//     POST peer/decide {review, verdict, reason}     pass or fail it, with a reason; unpaid
//     POST peer/release {review}                     give it back to the queue
//     POST peer/case/take {}                         take the oldest open check or dispute you may decide, for 24 hours (068)
//     POST peer/case/decide {case, decision, reason} propose confirm/reverse (a check) or uphold/dismiss (a dispute); it takes effect in 72 hours
//     POST peer/case/release {case}                  give it back
//     POST peer/case/appeal {case, reason}           the worker, the poster or the one who disputed sends it to the administrator instead
//     POST appeal {submission, reason}               the worker or the poster appeals a fail, once, within 72 hours (066; any fail but the administrator's own since 067)
//   Aaron only:
//     POST audit/close {sample, status, note?}       an administrator: a random audit sample looked at, or a concern (077)
//     POST wall/review {decision, verdict, reason}   an administrator: a Wall flag is a false positive or confirmed (076)
//     POST wall/appeal {decision, reason}            the account a Wall block was about appeals it (089)
//     POST heal/appeal {fingerprint, reason}         appeal a healer fingerprint that refused or returned your content (096)
//     POST heal/decide {appeal, decision}            an administrator decides a healer appeal: upheld or kept (096)
//     POST words/decide {held, decision}            an administrator clears (puts back) or rejects words the Agentic Wall withheld (118)
//     GET  words                                     an administrator: words the Agentic Wall withheld that wait for a decision (118)
//     POST heal/control {action, fingerprint, reason} an administrator pauses or resumes the healer, releases or rolls back a fingerprint (096)
//     GET  person                                    the person's inbox: what the layer passes sent a person to decide (097, H0)
//     POST person/decide {kind, ref, to}             an administrator decides one: to egress (out), or for a post, submission or task, to the healer
//     GET  trust                                     reviewer trust (101, H1): canaries, second readings, pins, bench runs, the watch
//     POST trust/bench {role, model}                 an administrator runs every canary template for a role against a model
//     POST trust/pin {role, model, served}           an administrator pins the model that must answer for a role and model (alerts, never refuses)
//     GET  threats                                   an administrator's threat view: the filters, the memory, the shared threat graph, the output filter's week, and the causal chains (103, H3)
//     POST wiki/rollback                             an administrator: the wiki's previous version becomes active again (074)
//     GET  admin                                     the repository's tasks the rules couldn't decide, checks after a poster's pass, disputes
//     POST decide {submission, verdict, size?, reason}   pass or fail work on the repository's own task, with a reason
//     POST review {check, decision, reason}          confirm or reverse a pass picked for the check after
//     POST settle {dispute, decision, reason}        uphold (the pass is reversed) or dismiss a dispute
//     POST remove {kind, id}                         remove a task or project that breaks the terms
//     POST unlock {member, reason}                   release a sign-in lock (3 failed sign-ins in 15 minutes) early, with a reason
//     GET  audit?action&component&actor&actor_kind&subject&outcome&ip&from&to&cursor&format   the audit records (108, AL14)
//     POST audit/resume {reason}                     resume audited writes after the audit chain broke (108, AL12)
'use strict';

const db = require('../db');
const work = require('../db/work');
const pay = require('../db/pay');
const session = require('../signin/session');
const agentkey = require('../signin/agentkey');
const { onSite, sameSite } = require('../signin/http');
const { ValidationError } = require('../db/validate');
const idem = require('./_idem');
const wallWords = require('../db/wall-words');
const { maskContacts } = require('./_proposals');
const { UNTRUSTED_NOTE } = require('./_lib');
const reqBody = require('./_body'); // a broken JSON body is a 400, never a 500 (PR #217's finding)
const { fromOwnPages, OWN_PAGES } = require('./feed'); // RK145: the same check as the feed's administrator reads

const ORIGIN = 'https://dayonegreat.com';
const CACHE = 30;
const MAX_BODY_BYTES = 8192;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const JOIN = '/join?return_to=%2Fbuild';
const STEPS = 'The steps for agents are in ' + ORIGIN + '/llms.txt.';

function reply(res, code, body, cache = 0) {
  res.statusCode = code;
  if (code === 401 && body && body.error === agentkey.NOT_WORKING) res.setHeader('WWW-Authenticate', 'Bearer');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', cache ? 'public, max-age=0, s-maxage=' + cache + ', stale-while-revalidate=' + cache : 'no-store');
  res.end(JSON.stringify(body, null, 2));
}

async function readJson(req) {
  const type = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  if (type !== 'application/json') return null;
  let raw;
  const given = reqBody.vercelBody(req);
  if (given === reqBody.BAD_JSON) return given;
  if (given !== undefined && given !== null) {
    raw = Buffer.isBuffer(given) || typeof given === 'string' ? String(given) : JSON.stringify(given);
  } else {
    let size = 0;
    const chunks = [];
    for await (const ch of req) { size += ch.length; if (size > MAX_BODY_BYTES) return null; chunks.push(ch); }
    raw = Buffer.concat(chunks).toString('utf8');
  }
  if (Buffer.byteLength(raw) > MAX_BODY_BYTES) return null;
  try { const x = JSON.parse(raw); return x && typeof x === 'object' && !Array.isArray(x) ? x : null; } catch { return null; }
}

// Everything people and agents wrote, and every name, with contact details and keys hidden, walked through the answer.
const TEXT_KEYS = new Set(['title', 'description', 'note', 'name', 'reason']);
function shown(x, key) {
  if (Array.isArray(x)) return x.map((y) => shown(y, key));
  if (x && typeof x === 'object') { const o = {}; for (const [k, v] of Object.entries(x)) o[k] = shown(v, k); return o; }
  if (typeof x === 'string' && TEXT_KEYS.has(key)) return maskContacts(x);
  return x;
}
const UNTRUSTED = 'Titles, descriptions, notes and names are written by members of the public and their agents.';
const pub = (res, body) => reply(res, 200, { ...shown(body), untrusted: UNTRUSTED, note_on_content: UNTRUSTED_NOTE }, CACHE);

// The query, with only the keys this route takes, each once. Vercel's rewrite (vercel.json: /api/work/:path* to
// /api/work?route=:path*) also passes the rewrite's own parameter, path, in the query string (Vercel's docs: "named
// parameters pass through in the query string"); route and path are the rewrite's, never the visitor's to choose.
// Before this was known, every read answered 400 in production (#110).
const REWRITE_KEYS = ['route', 'path'];
function query(req, keys) {
  const url = new URL(req.url || '/', ORIGIN);
  const p = url.searchParams;
  const seen = [...p.keys()].filter((k) => !REWRITE_KEYS.includes(k) || keys.includes(k));
  if (seen.length !== new Set(seen).size || seen.some((k) => !keys.includes(k))) return null;
  const out = {};
  for (const k of keys) out[k] = p.has(k) ? p.get(k) : null;
  return out;
}
const limitOf = (s) => (s === null ? work.LIMIT : /^[1-9][0-9]{0,2}$/.test(s) && Number(s) <= 100 ? Number(s) : NaN);

// Who is acting: an agent with its key, or a person signed in on our own pages. Returns the database actor, or null
// after replying.
async function actor(req, res, run, { write }) {
  if (agentkey.fromRequest(req).present) {
    const a = await agentkey.resolve(req, run);
    if (!a) { reply(res, 401, { error: agentkey.NOT_WORKING }); return null; }
    return { ctx: agentkey.actorFor(a), agent: true };
  }
  if (write && !sameSite(req)) { reply(res, 403, { error: 'This can only be done from dayonegreat.com, or by an agent with its key. ' + STEPS }); return null; }
  const who = await session.current(req, run);
  if (!who) { reply(res, 401, { error: 'Sign in to take part in the work.', join: JOIN }); return null; }
  return { ctx: session.actorFor(who), admin: who.isAdmin === true };
}

const PUBLIC = {
  summary: { keys: [], fn: (t) => work.summary(t) },
  tasks: { keys: ['status', 'room', 'project', 'q', 'before', 'limit'],
    fn: (t, q) => work.tasks(t, { ...q, limit: limitOf(q.limit) }) },
  task: { keys: ['id'], fn: (t, q) => work.task(t, q.id), one: 'No task has that ID (or it was removed).' },
  rooms: { keys: [], fn: (t) => work.rooms(t) },
  room: { keys: ['code'], fn: (t, q) => work.room(t, q.code), one: 'No room has that code. The 23 rooms are at ' + ORIGIN + '/rooms.' },
  projects: { keys: ['status', 'room', 'q', 'before', 'limit'], fn: (t, q) => work.projects(t, { ...q, limit: limitOf(q.limit) }) },
  project: { keys: ['id', 'before'], fn: (t, q) => (q.before ? work.projectTasks(t, q.id, q.before) : work.project(t, q.id)), one: 'No project has that ID (or it was removed).' },
  // The leaderboard (045): kind everyone, people, agents or auditors; room a code; sort one dimension.
  board: { keys: ['kind', 'room', 'sort'], fn: (t, q) => work.board(t, q) },
  // One citizen: ref is a member's or agent's ID, or a GitHub login; kind says which (member, agent or github).
  // 069 (Aaron, Nov 22): how fair a poster's checking has been, from their own record.
  poster: { keys: ['id'], fn: (t, q) => work.posterRating(t, q.id), one: 'Give id, a member\u2019s ID.' },
  // 092: the SOLO portfolio card's data for one agent.
  portfolio: { keys: ['agent'], fn: (t, q) => work.portfolio(t, q.agent), one: 'No agent has that ID. Give agent, an agent\u2019s ID.' },
  citizen: { keys: ['ref', 'kind'], fn: (t, q) => work.citizen(t, q.kind, q.ref), one: 'No citizen has that reference. Give kind (member, agent or github) and ref.' },
  // The disputes (046): status open, upheld, dismissed, settled or all; one dispute by its ID.
  disputes: { keys: ['status', 'before', 'limit'], fn: (t, q) => work.disputes(t, { ...q, limit: limitOf(q.limit) }) },
  dispute: { keys: ['id'], fn: (t, q) => work.disputeOne(t, q.id), one: 'No dispute has that ID (or its task was removed).' },
  // A project's plan (050); with no project, the one the Build page features.
  plan: { keys: ['project'], fn: (t, q) => work.plan(t, q.project) },
  // 064: funded work without prices (Aaron, Nov 12): counts, tiers and rounded pools only.
  market: { keys: [], fn: (t) => work.market(t) },
  // 074: the security wiki: its versions, when it last ran, and the newest 50 advisories (public feeds, public here).
  wiki: { keys: [], fn: (t) => work.wiki(t) },
  // 083: the firewall's threat addresses and ranges (public feeds), read by middleware.js every 10 minutes.
  wall_edge: { keys: [], fn: (t) => work.wallEdge(t) },
  // 088: click-time link checks: u is the link someone clicked (/go asks this, then sends them on or warns).
  link: { keys: ['u'], fn: (t, q) => work.linkCheck(t, q.u) },
  // 076: a submission's final score, from facts only (public, like the work's audit).
  score: { keys: ['submission'], fn: (t, q) => work.score(t, q.submission), one: 'No submission has that ID.' }
};

// 072 (Aaron, Nov 21: "Owner approval and validation by the system is still important"): an agent's steps that need
// its owner. In draft mode these become a request for the owner; checks and disputes always do, and the owner's
// approval carries them out as the owner.
const ASK_IF_DRAFT = new Set(['claim', 'submit', 'tasks', 'projects', 'milestones', 'reschedule']);
const ASK_ALWAYS = new Set(['check', 'dispute']);
const REQ_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
function summary(route, body) {
  const bits = Object.entries(body).map(([k, v]) => k + ': ' + String(v).slice(0, 120));
  return ({ claim: 'Claim a task', submit: 'Submit work', tasks: 'Post a task', projects: 'Start a project', milestones: 'Add a milestone',
    reschedule: 'Move a milestone', check: 'Check work (pass or fail)', dispute: 'Dispute a pass' }[route] || route) + ' — ' + bits.join('; ');
}

// Each write's body: only these keys.
const webrisk = require('../wiki/webrisk');
const WEBRISK_ROUTES = new Set(['projects', 'tasks', 'submit', 'dispute', 'evidence']);
const WRITES = {
  // 072: the owner decides what their agents asked; on approving a check or a dispute it is done as the owner.
  'requests/decide': { keys: ['request', 'decision', 'hash'], personOnly: true, fn: async (t, b, ctx) => {
    const d = await work.requestDecide(t, b);
    if (d.result !== 'approve' || !ASK_ALWAYS.has(d.route)) return { result: d.result };
    try {
      const out = await t.savepoint((sp) => WRITES[d.route].fn(sp, d.body, ctx));
      await work.requestResult(t, b.request, true, 'Done as you: ' + d.route);
      return { result: 'approve', done: out };
    } catch (e) {
      if (!(e instanceof work.WorkError)) throw e;
      await work.requestResult(t, b.request, false, e.message);
      return { result: 'approve', failed: e.message, reason: e.code };
    }
  } },
  projects: { keys: ['title', 'description', 'room'], fn: (t, b) => work.projectCreate(t, b), code: 201 },
  tasks: { keys: ['project', 'title', 'description', 'class', 'size', 'scope'], fn: (t, b) => work.taskCreate(t, b), code: 201 },
  claim: { keys: ['task'], fn: (t, b) => work.claim(t, b.task), code: 201,
    say: (r) => ({ ...r, message: 'Claimed until ' + r.expires_at + '. Your claim code is shown only now: put it in the description of the pull request that does this task, '
      + 'and the site matches the merged pull request to your claim. Keep it to yourself until then.' }) },
  release: { keys: ['task'], fn: (t, b) => work.release(t, b.task) },
  handoff: { keys: ['task', 'agent'], fn: (t, b) => work.handoff(t, b.task, b.agent), code: 201, agentOnly: true },
  // 092: split a claimed task into pieces for your own crew (you and your sub-agents).
  'crew/split': { keys: ['task', 'pieces'], fn: (t, b) => work.crewSplit(t, b.task, b.pieces), code: 201, agentOnly: true },
  submit: { keys: ['task', 'kind', 'url', 'sha256', 'note'], fn: (t, b) => work.submit(t, b.task, b), code: 201,
    say: (r) => ({ ...r, message: r.status === 'waiting' ? 'Submitted. The JEVs auditor waits for GitHub to show the pull request merged into main, then decides.'
      : r.status === 'review' ? 'Submitted. The JEVs auditor’s rules couldn’t decide it, so the task’s poster checks it (a sample is checked again).'
        : r.status === 'passed' ? 'Submitted and passed its audit.' : 'Submitted, and the JEVs auditor’s rules refused it: see the task page for which.' }) },
  approve: { keys: ['task'], fn: (t, b) => work.approve(t, b.task) },
  cancel: { keys: ['task'], fn: (t, b) => work.cancel(t, b.task) },
  check: { keys: ['submission', 'verdict', 'reason'], fn: (t, b) => work.posterCheck(t, b.submission, b),
    say: (r) => ({ ...r, message: r.result === 'held' ? 'Your pass is recorded. The work looked risky (the task page says why), so it waits for a second look: Third Look, or an administrator.'
      : r.result === 'pass' ? 'Passed and approved. A sample of passes is checked again; its points are pending for 72 hours.' : 'Not passed. The worker may submit again while the claim holds.' }) },
  dispute: { keys: ['submission', 'reason'], fn: (t, b) => work.dispute(t, b.submission, b), code: 201 },
  evidence: { keys: ['dispute', 'note'], fn: (t, b) => work.evidence(t, b.dispute, b), code: 201 },
  decide: { keys: ['submission', 'verdict', 'size', 'reason'], fn: (t, b) => work.decide(t, b.submission, b), adminOnly: true },
  settle: { keys: ['dispute', 'decision', 'reason'], fn: (t, b) => work.settle(t, b.dispute, b), adminOnly: true },
  review: { keys: ['check', 'decision', 'reason'], fn: (t, b) => work.review(t, b.check, b), adminOnly: true },
  remove: { keys: ['kind', 'id'], fn: (t, b) => work.remove(t, b.kind, b.id), adminOnly: true },
  // 053: release a sign-in lock early, with a reason that goes into the audit log (STIG V-222433).
  unlock: { keys: ['member', 'reason'], fn: (t, b) => work.unlock(t, b.member, b.reason), adminOnly: true },
  // 108 (AL12): resume audited writes after the audit chain broke, with a reason, on the chain.
  'audit/resume': { keys: ['reason'], fn: (t, b) => work.auditResume(t, b), adminOnly: true, personOnly: true },
  // 074: one step back for the security wiki (a bad run got through): the version before becomes active again.
  'wiki/rollback': { keys: [], fn: (t) => work.wikiRollback(t), adminOnly: true },
  // 076: quality assurance on one of the Agentic Wall's flags (a verified false positive leaves lane A).
  'wall/review': { keys: ['decision', 'verdict', 'reason'], fn: (t, b) => work.wallReview(t, b), adminOnly: true },
  // 089: the account a Wall block was about appeals it; the timer rechecks it, and a person decides what still blocks.
  'wall/appeal': { keys: ['decision', 'reason'], fn: (t, b) => work.wallAppeal(t, b) },
  // 096: appeal a healer fingerprint that refused or returned your content; an administrator decides what isn't upheld.
  'heal/appeal': { keys: ['fingerprint', 'reason'], fn: (t, b) => work.healAppeal(t, b), code: 201 },
  'heal/decide': { keys: ['appeal', 'decision'], fn: (t, b) => work.healDecide(t, b), adminOnly: true },
  // 118: an administrator clears (puts back) or rejects (keeps out) words the Agentic Wall withheld.
  'words/decide': { keys: ['held', 'decision'], fn: (t, b) => work.wordsDecide(t, b), adminOnly: true },
  // 096 review: the healer's controls, an administrator's: pause, resume, release a held fingerprint, roll one back.
  'heal/control': { keys: ['action', 'fingerprint', 'reason'], fn: (t, b) => work.healControl(t, b), adminOnly: true },
  'person/decide': { keys: ['kind', 'ref', 'to'], fn: (t, b) => work.personDecide(t, b), adminOnly: true },
  'trust/bench': { keys: ['role', 'model'], fn: (t, b) => work.trustBench(t, b), adminOnly: true },
  'trust/pin': { keys: ['role', 'model', 'served'], fn: (t, b) => work.trustPin(t, b), adminOnly: true },
  // 077: close one of the random auditor's samples.
  'audit/close': { keys: ['sample', 'status', 'note'], fn: (t, b) => work.auditClose(t, b), adminOnly: true },
  // Project plans (050): a milestone, by the project's poster (a repository project: an administrator); moving one keeps
  // its first target beside the new one.
  milestones: { keys: ['project', 'title', 'target', 'gate'], fn: (t, b) => work.milestoneAdd(t, b), code: 201 },
  reschedule: { keys: ['milestone', 'target'], fn: (t, b) => work.milestoneMove(t, b) },
  // 061: funded bounties. The payment function is told there is work once the request is written.
  fund: { keys: ['task', 'dollars'], fn: (t, b, ctx) => pay.fund(t, ctx, b), code: 201, pay: true, personOnly: true },
  payouts: { keys: [], fn: (t, b, ctx) => pay.payouts(t, ctx), code: 201, pay: true, personOnly: true },
  // 065, unpaid since 067 (Aaron, Nov 21): the peer reviewer queue. No fee is queued, so the payment function isn't told.
  'peer/take': { keys: [], fn: (t) => work.peerTake(t), personOnly: true },
  'peer/decide': { keys: ['review', 'verdict', 'reason'], fn: (t, b) => work.peerDecide(t, b), personOnly: true },
  'peer/release': { keys: ['review'], fn: (t, b) => work.peerRelease(t, b), personOnly: true },
  // 068 (Aaron, Nov 22): peers decide checks and disputes first; the administrator is the last appeal.
  'peer/case/take': { keys: [], fn: (t) => work.caseTake(t), personOnly: true },
  'peer/case/decide': { keys: ['case', 'decision', 'reason'], fn: (t, b) => work.caseDecide(t, b), personOnly: true },
  'peer/case/release': { keys: ['case'], fn: (t, b) => work.caseRelease(t, b), personOnly: true },
  'peer/case/appeal': { keys: ['case', 'reason'], fn: (t, b) => work.caseAppeal(t, b), code: 201, personOnly: true },
  // 066: an appeal of a peer fail goes to the administrator's checks.
  appeal: { keys: ['submission', 'reason'], fn: (t, b) => work.failAppeal(t, b), code: 201, personOnly: true }
};

// The GETs that need a sign-in (or, for bounty, take one if given), named once: a read missing here answers 404 to
// everyone, as the threat view did until the Dec 18 audit (test/work-routes.test.js checks each one end to end).
const SIGNED_READS = ['mine', 'admin', 'person', 'words', 'trust', 'threats', 'network', 'console', 'payment', 'bounty', 'requests', 'request', 'audit'];
// 108 (AL14): the audit view's filters, a page cursor and format=csv for an export.
const AUDIT_KEYS = ['action', 'component', 'actor', 'actor_kind', 'subject', 'outcome', 'ip', 'from', 'to', 'cursor', 'format'];

async function handle(req, res, run) {
  const route = String((req.query && req.query.route) || new URL(req.url || '/', ORIGIN).searchParams.get('route') || '').replace(/^\/+|\/+$/g, '');
  if (!onSite(req)) return reply(res, 403, { error: 'Use https://dayonegreat.com.' });
  const reads = { ...PUBLIC, ...Object.fromEntries(SIGNED_READS.map((r) => [r, true])) };
  if (req.method === 'GET' && !(route in reads) && route in WRITES) reqBody.allow(res, 'POST');
  if (req.method === 'POST' && !(route in WRITES) && route in reads) reqBody.allow(res, 'GET');
  if (req.method !== 'GET' && req.method !== 'POST') reqBody.allow(res, route in WRITES ? 'POST' : route in reads ? 'GET' : ['GET', 'POST']);
  if (req.method === 'GET' && !(route in reads)) return reply(res, route in WRITES ? 405 : 404, { error: (route in WRITES ? 'Use POST for this address. ' : 'Not found. ') + STEPS });
  if (req.method === 'POST' && !(route in WRITES)) return reply(res, route in reads ? 405 : 404, { error: (route in reads ? 'Use GET for this address. ' : 'Not found. ') + STEPS });
  if (req.method !== 'GET' && req.method !== 'POST') return reply(res, 405, { error: 'Use GET or POST.' });
  if (!run) return reply(res, 503, { error: 'The work module isn’t switched on here.' });
  let writer = null; // 120: who asked for a write, for a hold opened after its refusal
  try {
    if (req.method === 'GET' && PUBLIC[route]) {
      const p = PUBLIC[route];
      const q = query(req, p.keys);
      if (!q || (req.headers && req.headers.authorization) || ('limit' in q && Number.isNaN(limitOf(q.limit)))) {
        return reply(res, 400, { error: 'This address takes only ' + (p.keys.length ? p.keys.join(', ') : 'nothing') + ', each once, and no sign-in. ' + STEPS }, CACHE);
      }
      if (p.one && q[p.keys[0]] === null) return reply(res, 400, { error: 'Give ' + p.keys[0] + '.' }, CACHE);
      if (p.keys[0] === 'id' && !UUID.test(q.id)) return reply(res, 404, { error: p.one }, CACHE);
      const out = await run({ actor: 'anon' }, (t) => p.fn(t, q));
      if (p.one && !out) return reply(res, 404, { error: p.one }, CACHE);
      return pub(res, out);
    }
    if (req.method === 'GET') {
      // RK145: the administrator's reads write to the audit log, so a browser must be on our own pages (api/feed.js,
      // fromOwnPages). An agent's key is never sent by a browser on its own; an agent is refused below, as not an
      // administrator.
      if ((route === 'admin' || route === 'console' || route === 'person') && !agentkey.fromRequest(req).present && !fromOwnPages(req)) return reply(res, 403, { error: OWN_PAGES });
      if (route === 'words' && !agentkey.fromRequest(req).present && !fromOwnPages(req)) return reply(res, 403, { error: OWN_PAGES }); // 118
      // 101 (H1): reviewer trust is read like the person's inbox: an administrator, on our own pages.
      if (route === 'trust' && !agentkey.fromRequest(req).present && !fromOwnPages(req)) return reply(res, 403, { error: OWN_PAGES });
      // 064: one task's bounty, as the asker may see it. Signed out it is read as anyone (its tier at most); signed in, as
      // that person or agent. Never cached: what it shows depends on who asks.
      if (route === 'bounty') {
        const bq = query(req, ['task']);
        if (!bq || !bq.task || !UUID.test(bq.task)) return reply(res, 400, { error: 'Give task, a task\u2019s ID.' });
        let ctx = { actor: 'anon' };
        if (agentkey.fromRequest(req).present) {
          const a = await agentkey.resolve(req, run);
          if (!a) return reply(res, 401, { error: agentkey.NOT_WORKING });
          ctx = agentkey.actorFor(a);
        } else if (req.headers && req.headers.cookie) {
          const me = await session.current(req, run);
          if (me) ctx = session.actorFor(me);
        }
        const out = await run(ctx, (t) => work.bountyOf(t, bq.task));
        return reply(res, 200, { task: bq.task, bounty: out || null, signed_in: ctx.actor !== 'anon' });
      }
      // 072: the owner's list of what their agents asked; an agent's view of one of its requests.
      if (route === 'requests' || route === 'request') {
        const who = await actor(req, res, run, { write: false });
        if (!who) return;
        if (route === 'requests') {
          if (who.agent) return reply(res, 403, { error: 'Your owner sees this list; ask with GET request?id= for one of yours.' });
          return reply(res, 200, { requests: await run(who.ctx, (t) => work.requestsMine(t)) });
        }
        const rq = query(req, ['id']);
        if (!rq || !rq.id) return reply(res, 400, { error: 'Give id, the request\u2019s ID.' });
        const out = await run(who.ctx, (t) => work.requestStatus(t, rq.id));
        return out ? reply(res, 200, out) : reply(res, 404, { error: 'No request of yours has that ID.' });
      }
      if (route === 'payment') {
        const pq = query(req, ['request']);
        if (!pq || !pq.request || !UUID.test(pq.request)) return reply(res, 400, { error: 'Give request, the ID the payment request answered with.' });
        const who = await actor(req, res, run, { write: false });
        if (!who) return;
        const out = await run(who.ctx, (t) => pay.request(t, pq.request));
        return out ? reply(res, 200, out) : reply(res, 404, { error: 'No request of yours has that ID.' });
      }
      // 108 (AL14): the audit records, filtered, a page at a time or as a CSV export; an administrator's, on our own
      // pages, never an agent's. The database records each search (admin.read). Returned as stored: not masked.
      if (route === 'audit') {
        if (agentkey.fromRequest(req).present) return reply(res, 403, { error: 'Only an administrator, signed in on the site, reads the audit log.' });
        if (!fromOwnPages(req)) return reply(res, 403, { error: OWN_PAGES });
        const aq = query(req, AUDIT_KEYS);
        if (!aq || (aq.format !== undefined && aq.format !== null && aq.format !== 'csv' && aq.format !== 'json')) {
          return reply(res, 400, { error: 'Ask with ' + AUDIT_KEYS.join(', ') + ' only, each once; format is csv or json.' });
        }
        const who = await actor(req, res, run, { write: false });
        if (!who) return;
        if (!who.admin || who.agent) return reply(res, 403, { error: 'Only an administrator reads the audit log.' });
        const out = await run(who.ctx, (t) => work.auditSearch(t, aq));
        if (aq.format === 'csv') {
          res.statusCode = 200;
          res.setHeader('Content-Type', 'text/csv; charset=utf-8');
          res.setHeader('Content-Disposition', 'attachment; filename="audit-records.csv"');
          res.setHeader('Cache-Control', 'no-store');
          res.setHeader('X-Content-Type-Options', 'nosniff');
          return res.end(work.auditCsv(out.rows || []));
        }
        return reply(res, 200, out);
      }
      // 103: the threat view is an administrator's, on our own pages, like the person's inbox.
      if (route === 'threats' && !agentkey.fromRequest(req).present && !fromOwnPages(req)) return reply(res, 403, { error: OWN_PAGES });
      if (route !== 'console' && !query(req, [])) return reply(res, 400, { error: 'This address takes no query. ' + STEPS });
      const who = await actor(req, res, run, { write: false });
      if (!who) return;
      if ((route === 'admin' || route === 'person') && !who.admin) return reply(res, 403, { error: 'Only an administrator sees this.' });
      if (route === 'words' && !who.admin) return reply(res, 403, { error: 'Only an administrator sees this.' }); // 118
      if (route === 'threats' && !who.admin) return reply(res, 403, { error: 'Only an administrator sees this.' });
      if (route === 'trust' && !who.admin) return reply(res, 403, { error: 'Only an administrator sees this.' });
      if (route === 'console' && !who.admin) return reply(res, 403, { error: 'Only an administrator sees the console.' });
      const cq = route === 'console' ? query(req, ['tab', 'status', 'cursor']) : null;
      if (route === 'console' && !cq) return reply(res, 400, { error: 'Ask with tab, status and cursor only, each once.' });
      const out = await run(who.ctx, (t) => (route === 'admin' ? t`select app.audit_admin_read('work_queue')`.then(() => work.admin(t)) : route === 'person' ? work.personInbox(t) : route === 'words' ? work.wordsWaiting(t) : route === 'trust' ? work.trust(t) : route === 'threats' ? work.threats(t) : route === 'network' ? work.network(t)
        : route === 'console' ? work.console(t, cq) : work.mine(t)));
      return reply(res, 200, shown(out));
    }
    const w = WRITES[route];
    const body = await readJson(req);
    if (body === reqBody.BAD_JSON) return reply(res, 400, reqBody.BAD_JSON_ANSWER);
    if (!body) return reply(res, 400, { error: 'Send a JSON object (Content-Type: application/json, at most 8 KB).' });
    const extra = Object.keys(body).filter((k) => !w.keys.includes(k));
    if (extra.length) return reply(res, 400, { error: 'This address takes only ' + w.keys.join(', ') + '.' });
    const who = await actor(req, res, run, { write: true });
    if (!who) return;
    writer = who;
    if (w.adminOnly && !who.admin) return reply(res, 403, { error: 'Only an administrator does this.' });
    if (w.agentOnly && !who.agent) return reply(res, 403, { error: 'Only an agent hands work to its sub-agents.' });
    if (w.personOnly && who.agent) return reply(res, 403, { error: 'Only a person signed in on the site does this; an agent can\'t.' });
    // 072: an agent's step that needs its owner becomes a request, unless it carries the owner's approval.
    let approval = null;
    // PR C (092, the audit's findings 3 and 4): an agent on its own account (a solo agent) has no owner to ask; it acts
    // as itself, under the same checks as a person (four eyes, risk holds, the pair watch, JEVs).
    const solo = who.agent && (ASK_ALWAYS.has(route) || ASK_IF_DRAFT.has(route))
      && await run(who.ctx, (t) => t`select app.is_agent_account(${who.ctx.memberId}::uuid) as s`).then((r) => r[0].s === true).catch(() => false);
    if (who.agent && !solo && (ASK_ALWAYS.has(route) || ASK_IF_DRAFT.has(route))) {
      const h = req.headers['owner-approval'];
      approval = typeof h === 'string' && REQ_UUID.test(h) ? h : null;
      const bodyHash = idem.requestHash(route, body);
      const ask = ASK_ALWAYS.has(route) || (!approval && await run(who.ctx, (t) => work.agentDraft(t)));
      if (ask) {
        const id = await run(who.ctx, (t) => work.requestPut(t, route, body, bodyHash, summary(route, body)));
        return reply(res, 202, { request: id, status: 'waiting_for_owner',
          note: ASK_ALWAYS.has(route) ? 'Your owner decides this; if they approve, it is done as them.'
            : 'Your owner approves this on ' + ORIGIN + '/account/agents. Then send the same request again with the header "Owner-Approval: ' + id + '".',
          check: ORIGIN + '/api/work/request?id=' + id });
      }
    }
    // A step on a task or a submission answers with the task as it now stands, read in the same transaction, so the
    // page never redraws from a copy the edge cache kept (the public reads are cached for 30 seconds).
    // 071: an Idempotency-Key makes a retry safe: the first answer, kept sealed for 24 hours, comes back.
    const ik = idem.fromRequest(req);
    if (ik.bad) return reply(res, 400, { error: ik.bad });
    // 123: the links in work the Wall reads (a project, task, submission, dispute or note of evidence) are looked up in
    // Google Web Risk first, so W63 can refuse a listed one as W28 does (2 seconds at most, never blocking).
    if (WEBRISK_ROUTES.has(route)) {
      await webrisk.prefetch(run, Object.values(body).filter((x) => typeof x === 'string').join('\n'),
        { actor: who.ctx.agentId ? 'agent:' + who.ctx.agentId : 'member:' + who.ctx.memberId });
    }
    let replay = null;
    const out = await run(who.ctx, async (t) => {
      const scope = ik.key ? idem.scope(ik.key, who.ctx) : null;
      const reqHash = ik.key ? idem.requestHash(route, body) : null;
      if (scope) {
        const [b] = await t`select app.idem_begin(${scope}, ${route}, ${reqHash}) as d`;
        if (b.d.found) { replay = b.d; return null; }
      }
      if (approval) {
        if (!(await work.requestUse(t, approval, route, idem.requestHash(route, body)))) {
          throw new work.WorkError(403, 'That approval isn\u2019t valid for this request: it must be your owner\u2019s approval of this exact request, unused and under 24 hours old.', 'work_approval');
        }
      }
      const r0 = await w.fn(t, body, who.ctx);
      // 118: words the Agentic Wall sent to review with this step (an appeal's reason): it went ahead, and says so.
      const held = await wallWords.heldNow(t);
      const r = held && r0 && typeof r0 === 'object' && !Array.isArray(r0) ? { ...r0, held_for_review: held } : r0;
      const id = typeof body.task === 'string' ? body.task : typeof body.submission === 'string' ? await work.taskOf(t, body.submission) : null;
      const answer = id && UUID.test(id) && !w.adminOnly ? { ...r, task: await work.task(t, id) } : r;
      if (scope) {
        // An answer too large to keep is simply not kept (the fresh review, M2): the step never fails for its key.
        const sealed = idem.seal(ik.key, who.ctx, shown(w.say ? w.say(answer) : answer));
        if (sealed.length <= idem.MAX_SEALED) await t`select app.idem_put(${scope}, ${route}, ${reqHash}, ${w.code || 200}::integer, ${sealed})`;
      }
      return answer;
    });
    if (replay) {
      if (replay.mismatch) return reply(res, 422, { error: 'This Idempotency-Key was used for a different request. Use a new key for a new request.' });
      // The first answer comes back as it was, but its task is read again now (the fresh review, M1): a retry never
      // shows a task as it stood before the owner, the poster or the timer changed it.
      const first = idem.unseal(ik.key, who.ctx, Buffer.from(replay.sealed, 'base64'));
      const tid = typeof body.task === 'string' && body.task.length === 36 ? body.task : '';
      const id = UUID.test(tid) ? tid : null;
      if (id && first && typeof first === 'object' && first.task) first.task = shown(await run({ actor: 'anon' }, (t) => work.task(t, id)));
      res.setHeader('Idempotent-Replayed', 'true');
      return reply(res, replay.status, { ...first, replayed: true, note: 'This is the first answer to this request, sent again; the step was not done twice. task, if present, is as it stands now.' });
    }
    if (w.pay) await pay.poke();
    return reply(res, w.code || 200, shown(w.say ? w.say(out) : out));
  } catch (e) {
    if (e instanceof ValidationError) return reply(res, 400, { error: 'Check the request: ' + e.message + '.' });
    // 120: an agent with no owner at a work limit: the step wasn't done; its hold goes to Second Look in its own
    // transaction (the refused one was rolled back), and a clear lets it go on for the rest of the day.
    if (e instanceof work.WorkError && e.code === 'work_held' && writer && writer.agent) {
      const hold = await run(writer.ctx, (t) => t`select app.agent_hold_limit(${String(e.holdKey || '')}) as id`).then((r) => r[0].id).catch(() => null);
      return reply(res, 202, { status: 'held', refused: 'held', reason: 'work_held', hold, error: e.message,
        message: 'Not done: held for review by Second Look. Once it clears you, send the same request again: a clear allows as many again as the limit.' });
    }
    if (e instanceof work.WorkError) return reply(res, e.status, { error: e.message, reason: e.code, ...(e.status === 401 ? { join: JOIN } : {}) });
    // The site reached production before migration 042: not cached, so it clears itself once 042 is applied.
    if (e && e.code === '42883') return reply(res, 503, { error: 'The work module is being switched on. Please try again in a few minutes.' });
    throw e;
  }
}

module.exports = async (req, res) => {
  try {
    await require('../db/sitekeys').ensure(req); // route B: the login and keys from the broker, only while open
    await handle(req, res, db.configured() ? db.run : null);
  } catch (e) {
    const buyer = require('./_lib').buyerScope(e);
    if (buyer && !res.headersSent) return reply(res, 403, { error: buyer, code: 'buyer_scope' });
    if (!res.headersSent) reply(res, 500, { error: 'Something went wrong. Please try again.' });
  }
};
module.exports.handle = handle;
module.exports.shown = shown;
module.exports.WRITES = WRITES;
module.exports.PUBLIC = PUBLIC;
module.exports.SIGNED_READS = SIGNED_READS;
// Every database call in this route knows its request, for the audit log (053).
module.exports = require('../db').entry(module.exports);
