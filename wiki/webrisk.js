// Google Web Risk's Lookup API (123; Aaron, Dec 20: "Go set the free ones up: Google Web Risk, and AbuseIPDB"). Each
// distinct link in a post, an agent's post or draft, or a task, submission, dispute or note of evidence is checked
// against Google's malware, social-engineering and unwanted-software lists before the text is written, so the Wall's
// rule W63 can read the answer when it decides (a post is held for Second Look, never removed; work is refused as W28
// refuses it).
//
// Off without WEB_RISK_API_KEY (Aaron sets it in Vercel; never seen, printed or logged here): nothing is sent and
// W63 never fires. With it:
//   - The database picks the links and reserves each lookup first (app.webrisk_plan): a link with a fresh answer costs
//     nothing (a listing is kept until Google's expireTime, a clean answer for 24 hours), and each lookup is counted
//     in app.webrisk_calls, whose limit (50,000 a month, half of Google's 100,000 free) is a check on the table
//     itself: the 50,001st is refused and never sent. No spending without Aaron's OK (CHARTER.md section 3).
//   - The key travels in Google's x-goog-api-key header, which Google's docs prefer to the key= parameter ("this
//     method includes your API key in the URL, exposing your key to theft through URL scans"), so the address holds
//     only the link being checked and no log can record the key.
//   - Every lookup has 2 seconds, in parallel. A slow or failed answer is "not checked" (counted in the month's row)
//     and the post goes ahead: Google being slow never blocks anyone.
//   - One member or agent may cause at most 200 lookups a day (actor: "member:<id>" or "agent:<id>"; the database
//     keeps only a hash of it), so nobody can use up the month for everyone.
//   - A link another request is already looking up is waited on, within the same 2 seconds. If its answer still
//     hasn't come, the Wall holds the text for review (W63b): it is never published unchecked.
// Never throws: any failure here leaves the text to the Wall's other rules.
'use strict';

const ENDPOINT = 'https://webrisk.googleapis.com/v1/uris:search';
const TYPES = ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE'];
const TIMEOUT_MS = 2000;
const MONTHLY_CAP = 50000;
const MAX_TEXT = 20000;

function on(env = process.env) { return Boolean(env.WEB_RISK_API_KEY); }

// The lookup's address: the link and the three threat types, never the key.
function lookupUrl(uri) {
  return ENDPOINT + '?' + TYPES.map((t) => 'threatTypes=' + t).join('&') + '&uri=' + encodeURIComponent(uri);
}

// One link: 'listed' (with the first threat type and Google's expireTime), 'clean', 'timeout' or 'error'.
async function lookup(uri, key, { fetchImpl = fetch, timeoutMs = TIMEOUT_MS } = {}) {
  try {
    const r = await fetchImpl(lookupUrl(uri), { method: 'GET', signal: AbortSignal.timeout(timeoutMs),
      headers: { 'x-goog-api-key': key, accept: 'application/json' } });
    if (!r || r.status !== 200) return { result: 'error' };
    const b = await r.json();
    const th = b && b.threat;
    const types = th && Array.isArray(th.threatTypes) ? th.threatTypes.filter((t) => TYPES.includes(t)) : [];
    if (types.length) return { result: 'listed', threat: types[0], expire: typeof th.expireTime === 'string' ? th.expireTime.slice(0, 40) : null };
    if (b && typeof b === 'object' && !th) return { result: 'clean' };
    return { result: 'error' };
  } catch (e) {
    return { result: e && (e.name === 'TimeoutError' || e.name === 'AbortError') ? 'timeout' : 'error' };
  }
}

// Checks the links in one text before it is written. run: the site's database runner; actor: who is writing it.
// Returns what happened, for the caller's own use: { state: 'off' | 'none' | 'checked' | 'error', checked, listed,
// cached, capped, over_budget, not_checked, waited, still_pending }.
const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
async function prefetch(run, text, { key = process.env.WEB_RISK_API_KEY, actor = 'site', fetchImpl = fetch, timeoutMs = TIMEOUT_MS, now = Date.now } = {}) {
  if (!key) return { state: 'off' };
  const t = typeof text === 'string' ? text.slice(0, MAX_TEXT) : '';
  if (!run || !/(https?|hxxps?):\/\//i.test(t)) return { state: 'none' };
  const until = now() + timeoutMs;
  try {
    const who = String(actor || 'site').slice(0, 100);
    const [{ p }] = await run({ actor: 'anon' }, (q) => q`select app.webrisk_plan(${t}, ${who}) as p`);
    const check = p && Array.isArray(p.check) ? p.check : [];
    let pending = p && Array.isArray(p.pending) ? p.pending.slice(0, 10) : [];
    const out = { state: 'checked', checked: 0, listed: 0, not_checked: 0, cached: Number(p && p.cached) || 0, capped: Number(p && p.capped) || 0,
      over_budget: Number(p && p.over_budget) || 0, waited: pending.length, still_pending: 0 };
    if (check.length) {
      const got = await Promise.all(check.map(async (c) => ({ key: c.key, ...(await lookup(c.url, key, { fetchImpl, timeoutMs })) })));
      await run({ actor: 'anon' }, (q) => q`select app.webrisk_record(${JSON.stringify(got)}::text::jsonb)`);
      out.checked = got.length;
      out.listed = got.filter((g) => g.result === 'listed').length;
      out.not_checked = got.filter((g) => g.result === 'timeout' || g.result === 'error').length;
    }
    // Links another request is looking up: wait for their answers, within the same time.
    while (pending.length && now() < until) {
      await sleep(Math.min(150, Math.max(1, until - now())));
      const [{ k }] = await run({ actor: 'anon' }, (q) => q`select app.webrisk_pending(${JSON.stringify(pending)}::text::jsonb) as k`);
      pending = Array.isArray(k) ? k : [];
    }
    out.still_pending = pending.length;
    if (!check.length && !out.waited) out.state = 'none';
    return out;
  } catch {
    return { state: 'error' };
  }
}

module.exports = { ENDPOINT, TYPES, TIMEOUT_MS, MONTHLY_CAP, on, lookupUrl, lookup, prefetch };
