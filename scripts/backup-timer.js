// 100 (Resilience): the backup scheduler. The timers (the healer, the route tick, the reviewers, everything in
// api/cron.js) ran only from Vercel Cron. Every 10 minutes GitHub Actions reads /api/ready; only when the site is open
// and its timers (or the healer) haven't finished for STALE_S seconds does it call /api/cron itself, the same address
// Vercel Cron calls. That address needs no secret by design (027, the conditions Aaron accepted on Oct 26), the
// database still runs the work at most once a minute, and Vercel signs its identity token for every call that reaches
// the function, so the reviewers' model calls run too. No new secret, account or path. It alerts every time it takes
// over: one issue labelled "backup-timer" (commented on each takeover), closed when Vercel's timer is fresh again.
// It never runs while the site is closed (the timers don't run then) and never calls /api/cron while the timers are fresh.
const github = require('./_github');

const SITE = process.env.SITE_URL || 'https://dayonegreat.com';
const LABEL = 'backup-timer';
const STALE_S = 300; // 5 minutes: Vercel Cron runs every minute
const UA = 'dog-backup-timer/1.0 (GitHub Actions)';

const age = (x) => (x && typeof x === 'object' && typeof x.last_run_s_ago === 'number' ? x.last_run_s_ago : null);

// Pure: given /api/ready's answer, whether to take over and why.
function decide(ready) {
  if (!ready || typeof ready !== 'object' || ready.error) return { action: 'none', why: 'ready unreadable' };
  if (ready.timers === 'closed' || ready.stage !== 'public') return { action: 'none', why: 'site closed' };
  const t = age(ready.timers);
  const h = age(ready.healer);
  const stale = [];
  if (ready.timers === 'never' || ready.timers === 'unreadable' || (t !== null && t > STALE_S)) stale.push('timers ' + (t === null ? ready.timers : t + ' s'));
  if (h !== null && h > STALE_S) stale.push('healer ' + h + ' s');
  return stale.length ? { action: 'take_over', why: stale.join(', ') } : { action: 'fresh', why: 'timers ' + t + ' s' };
}

async function get(path, fetchImpl) {
  const r = await fetchImpl(SITE + path, { headers: { 'user-agent': UA, accept: 'application/json' }, redirect: 'error', signal: AbortSignal.timeout(60000) });
  let body = null;
  try { body = JSON.parse(await r.text()); } catch { body = null; }
  return { status: r.status, body };
}

async function main({ fetchImpl = fetch, gh = github } = {}) {
  let ready;
  try { ready = (await get('/api/ready', fetchImpl)).body; } catch { ready = null; }
  const d = decide(ready);
  console.log('backup timer: ' + d.action + ' (' + d.why + ')');
  const open = (await gh.listIssues('labels=' + LABEL + '&state=open'))[0];
  if (d.action === 'take_over') {
    let cron;
    try { cron = await get('/api/cron', fetchImpl); } catch (e) { cron = { status: e && e.name === 'TimeoutError' ? 'timeout' : 'network' }; }
    const line = '**The backup timer took over** at ' + new Date().toISOString() + ': Vercel’s timer is stale (' + d.why + '). It called /api/cron, which answered ' + cron.status + '.';
    if (open) await gh.gh('/issues/' + open.number + '/comments', { method: 'POST', body: { body: line } });
    else {
      await gh.ensureLabel(LABEL, 'd93f0b', 'The backup timer ran the site’s timers because Vercel Cron had stopped');
      await gh.gh('/issues', { method: 'POST', body: { title: 'Backup timer took over: Vercel’s timer is stale', labels: [LABEL],
        body: line + '\n\nWhile Vercel Cron stays stale, this runs the same work every 10 minutes and comments here. It closes itself once Vercel’s timer is fresh again. Alerts only; nothing is switched off.' } });
    }
    return { ...d, cron: cron.status };
  }
  if (d.action === 'fresh' && open) {
    await gh.gh('/issues/' + open.number + '/comments', { method: 'POST', body: { body: '**Recovered.** Vercel’s timer is fresh again (' + d.why + ').' } });
    await gh.gh('/issues/' + open.number, { method: 'PATCH', body: { state: 'closed', state_reason: 'completed' } });
  }
  return d;
}

if (require.main === module) main().catch((e) => { console.error(e.message); process.exit(1); });

module.exports = { decide, main, STALE_S, LABEL, UA };
