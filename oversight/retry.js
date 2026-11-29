// 099 (PR F): one retry for a model call that failed for a passing reason. Every model call on the site goes through
// Vercel's AI Gateway; a dropped connection, a 429 (the free tier answers it when several calls land in the same
// second) or a 5xx is tried once more after a short wait. A timeout is not retried: a slow gateway retried would double
// the minute's run (the timer has 300 s), and the next minute's run picks the item up again. Any other answer (a 4xx
// such as 403 for a model the account can't use) is final at once. Never throws.
'use strict';

const WAIT_MS = 2000;
const passing = (status) => status === 429 || status >= 500;

async function gatewayCall(fetchImpl, url, init, timeoutMs, { waitMs = WAIT_MS } = {}) {
  let last = null;
  for (let attempt = 0; attempt < 2; attempt++) {
    if (attempt) await new Promise((ok) => setTimeout(ok, waitMs));
    try {
      const r = await fetchImpl(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
      if (attempt === 0 && passing(r.status)) { last = { r }; continue; }
      return { r, attempts: attempt + 1 };
    } catch (e) {
      if (e && (e.name === 'TimeoutError' || e.name === 'AbortError')) return { error: 'timeout', attempts: attempt + 1 };
      last = { error: 'network' };
    }
  }
  return { ...last, attempts: 2 };
}

module.exports = { gatewayCall, WAIT_MS };
