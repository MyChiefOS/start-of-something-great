// 099 (PR F): one retry for a model call that failed for a passing reason. Every model call on the site goes through
// Vercel's AI Gateway; a dropped connection, a 429 (the free tier answers it when several calls land in the same
// second) or a 5xx is tried once more after a short wait. Never retried: a timeout (a slow gateway retried would
// double the minute's run), any other answer (a 4xx such as 403 for a model the account can't use), or a first try
// that already used more than half its timeout. Since the review of dee894c: the timer sets a run deadline (about
// 240 s into its 300 s), after which no call is started at all, and each retry is reported (onRetry) so it counts
// against the role's daily call cap. Never throws.
'use strict';

const WAIT_MS = 2000;
const RUN_MS = 240000;
const passing = (status) => status === 429 || status >= 500;
const STALE_MS = 300000;
let deadline = 0;

// The timer's run starts: no model call starts after RUN_MS from now. A deadline from a run that started more than
// 300 s ago (Vercel's limit; a warm function reused for a later request) no longer applies.
function startRun() { deadline = Date.now() + RUN_MS; }
function clearRun() { deadline = 0; }
const pastDeadline = (t) => deadline !== 0 && t > deadline && t < deadline - RUN_MS + STALE_MS;

async function gatewayCall(fetchImpl, url, init, timeoutMs, { waitMs = WAIT_MS, onRetry = null, now = Date.now } = {}) {
  let last = null;
  for (let attempt = 0; attempt < 2; attempt++) {
    if (pastDeadline(now())) return { ...(last || { error: 'run deadline' }), attempts: attempt };
    if (attempt) {
      if (onRetry) { try { await onRetry(); } catch { /* counting is best effort; the retry still goes */ } }
      await new Promise((ok) => setTimeout(ok, waitMs));
    }
    const started = now();
    try {
      const r = await fetchImpl(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
      if (attempt === 0 && passing(r.status) && now() - started <= timeoutMs / 2) { last = { r }; continue; }
      return { r, attempts: attempt + 1 };
    } catch (e) {
      if (e && (e.name === 'TimeoutError' || e.name === 'AbortError')) return { error: 'timeout', attempts: attempt + 1 };
      if (attempt === 0 && now() - started <= timeoutMs / 2) { last = { error: 'network' }; continue; }
      return { error: 'network', attempts: attempt + 1 };
    }
  }
  return { ...last, attempts: 2 };
}

module.exports = { gatewayCall, startRun, clearRun, WAIT_MS, RUN_MS };
