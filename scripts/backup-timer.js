// 100 (Resilience): the backup scheduler. The timers (the healer, the route tick, the reviewers, everything in
// api/cron.js) ran only from Vercel Cron. Every 10 minutes GitHub Actions reads /api/ready; only when the site is open
// and its timers (or the healer) haven't finished for STALE_S seconds does it call /api/cron itself, the same address
// Vercel Cron calls. That address needs no secret by design (027, the conditions Aaron accepted on Oct 26), the
// database still runs the work at most once a minute, and Vercel signs its identity token for every call that reaches
// the function, so the reviewers' model calls run too. No new secret, account or path. It alerts every time it takes
// over: one issue labelled "backup-timer" (commented on each takeover), closed when Vercel's timer is fresh again.
// It never runs while the site is closed (the timers don't run then) and never calls /api/cron while the timers are fresh.
// Dec 18 audit: a database read error ("unreadable") is not a stale timer. It is read again once after READ_RETRY_MS;
// if it is still unreadable, it alerts on its own issue ("Readiness check couldn't read the timers", label
// backup-timer-read) and calls nothing. Only a fresh stale reading (an age past STALE_S, or "never") takes over.
// Two schedules run this script (this workflow and the uptime monitor's), because GitHub runs each only a few times a
// day; both share the "backup-timer" concurrency group, so they never run at once.
const github = require('./_github');

const SITE = process.env.SITE_URL || 'https://dayonegreat.com';
const LABEL = 'backup-timer';
const STALE_S = 300; // 5 minutes: Vercel Cron runs every minute
const UA = 'dog-backup-timer/1.0 (GitHub Actions)';
const READ_LABEL = 'backup-timer-read';
const READ_TITLE = 'Readiness check couldn\u2019t read the timers';
const READ_RETRY_MS = 20000;

const age = (x) => (x && typeof x === 'object' && typeof x.last_run_s_ago === 'number' ? x.last_run_s_ago : null);

// Pure: given /api/ready's answer, whether to take over and why. A read error is its own case, never a takeover.
function decide(ready) {
  if (!ready || typeof ready !== 'object' || ready.error) return { action: 'none', why: 'ready unreadable' };
  if (ready.timers === 'closed' || ready.stage !== 'public') return { action: 'none', why: 'site closed' };
  const t = age(ready.timers);
  const h = age(ready.healer);
  const stale = [];
  if (ready.timers === 'never' || (t !== null && t > STALE_S)) stale.push('timers ' + (t === null ? ready.timers : t + ' s'));
  if (h !== null && h > STALE_S) stale.push('healer ' + h + ' s');
  if (stale.length) return { action: 'take_over', why: stale.join(', ') };
  const unread = [['timers', ready.timers], ['healer', ready.healer]].filter(([, v]) => v === 'unreadable').map(([k]) => k);
  if (unread.length) return { action: 'unreadable', why: unread.join(' and ') + ' unreadable' };
  return { action: 'fresh', why: 'timers ' + t + ' s' };
}

async function get(path, fetchImpl) {
  const r = await fetchImpl(SITE + path, { headers: { 'user-agent': UA, accept: 'application/json' }, redirect: 'error', signal: AbortSignal.timeout(60000) });
  let body = null;
  try { body = JSON.parse(await r.text()); } catch { body = null; }
  return { status: r.status, body };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function readReady(fetchImpl) {
  try { return (await get('/api/ready', fetchImpl)).body; } catch { return null; }
}

async function closeIssue(gh, issue, line) {
  await gh.gh('/issues/' + issue.number + '/comments', { method: 'POST', body: { body: line } });
  await gh.gh('/issues/' + issue.number, { method: 'PATCH', body: { state: 'closed', state_reason: 'completed' } });
}

async function main({ fetchImpl = fetch, gh = github, retryMs = READ_RETRY_MS, wait = sleep } = {}) {
  let d = decide(await readReady(fetchImpl));
  if (d.action === 'unreadable') {
    console.log('backup timer: ' + d.why + '; reading again in ' + Math.round(retryMs / 1000) + ' s');
    await wait(retryMs);
    d = decide(await readReady(fetchImpl));
  }
  console.log('backup timer: ' + d.action + ' (' + d.why + ')');
  if (d.action === 'none') return d;
  const now = new Date().toISOString();
  const readOpen = (await gh.listIssues('labels=' + READ_LABEL + '&state=open'))[0];
  if (d.action === 'unreadable') {
    const line = '**' + READ_TITLE + '** at ' + now + ' (' + d.why + ', twice, ' + Math.round(retryMs / 1000) + ' s apart). /api/cron was not called: a read error is not a stale timer.';
    if (readOpen) await gh.gh('/issues/' + readOpen.number + '/comments', { method: 'POST', body: { body: line } });
    else {
      await gh.ensureLabel(READ_LABEL, 'fbca04', 'The backup timer could not read the timers from /api/ready (a database read error)');
      await gh.gh('/issues', { method: 'POST', body: { title: READ_TITLE, labels: [READ_LABEL],
        body: line + '\n\nThis says the readiness check could not read the database, not that Vercel Cron stopped. It closes itself once the timers can be read again. Alerts only; nothing is switched off or taken over.' } });
    }
    return d;
  }
  if (readOpen) await closeIssue(gh, readOpen, '**Recovered.** The timers can be read again (' + d.why + ').');
  const open = (await gh.listIssues('labels=' + LABEL + '&state=open'))[0];
  if (d.action === 'take_over') {
    let cron;
    try { cron = await get('/api/cron', fetchImpl); } catch (e) { cron = { status: e && e.name === 'TimeoutError' ? 'timeout' : 'network' }; }
    const line = '**The backup timer took over** at ' + now + ': Vercel\u2019s timer is stale (' + d.why + '). It called /api/cron, which answered ' + cron.status + '.';
    if (open) await gh.gh('/issues/' + open.number + '/comments', { method: 'POST', body: { body: line } });
    else {
      await gh.ensureLabel(LABEL, 'd93f0b', 'The backup timer ran the site\u2019s timers because Vercel Cron had stopped');
      await gh.gh('/issues', { method: 'POST', body: { title: 'Backup timer took over: Vercel\u2019s timer is stale', labels: [LABEL],
        body: line + '\n\nWhile Vercel Cron stays stale, this runs the same work on each backup check and comments here. It closes itself once Vercel\u2019s timer is fresh again. Alerts only; nothing is switched off.' } });
    }
    return { ...d, cron: cron.status };
  }
  if (open) await closeIssue(gh, open, '**Recovered.** Vercel\u2019s timer is fresh again (' + d.why + ').');
  return d;
}

if (require.main === module) main().catch((e) => { console.error(e.message); process.exit(1); });

module.exports = { decide, main, STALE_S, LABEL, READ_LABEL, READ_TITLE, READ_RETRY_MS, UA };
