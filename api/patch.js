// POST /api/patch: the automatic patch writer and reviewer (oversight/patcher.js), for one caller only: the Heal code
// workflow (.github/workflows/heal-code.yml) on main, proven by its GitHub identity token (the same verifier the
// Supabase functions use: signature, issuer, audience, repository, owner, branch, workflow, event, age). Each token is
// used once and calls are capped a day (app.patch_take, migration 116). The models are reached through the Vercel AI
// Gateway with this deployment's own Vercel identity token, so GitHub holds no model key (Aaron, Dec 20, 2026: "use
// Qwen or Mistrial ... I needed to to be automated"). Body: {"mode":"write"|"review", "finding", "files"|"diff"}; a write
// may add "feedback" (the earlier fix and why it was refused, a string) and "escalate" (true: the stronger writer).
'use strict';

const db = require('../db');
const sitekeys = require('../db/sitekeys');
const patcher = require('../oversight/patcher');
const reqBody = require('./_body'); // a broken JSON body is a 400, never a 500 (PR #217's finding)

const AUDIENCE = 'https://dayonegreat.com/api/patch';
const WORKFLOW = '.github/workflows/heal-code.yml';
const EVENTS = ['schedule', 'workflow_dispatch', 'workflow_run'];
const MAX_BODY = 200_000;

function reply(res, code, body) {
  res.statusCode = code;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(body));
}
async function readJson(req) {
  if (String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase() !== 'application/json') return null;
  let s;
  const given = reqBody.vercelBody(req);
  if (given === reqBody.BAD_JSON) return given;
  if (given !== undefined && given !== null) s = Buffer.isBuffer(given) || typeof given === 'string' ? String(given) : JSON.stringify(given);
  else {
    let size = 0; const chunks = [];
    for await (const ch of req) { size += ch.length; if (size > MAX_BODY) return null; chunks.push(ch); }
    s = Buffer.concat(chunks).toString('utf8');
  }
  if (Buffer.byteLength(s) > MAX_BODY) return null;
  try { const x = JSON.parse(s); return x && typeof x === 'object' && !Array.isArray(x) ? x : null; } catch { return null; }
}

async function handle(req, res, run, { verify = null, gatewayToken = null, fetchImpl = globalThis.fetch } = {}) {
  // The site's own Vercel token is read (checked) for the gateway, then taken off the request (M3).
  const site = gatewayToken ? gatewayToken() : sitekeys.verifiedToken(req);
  sitekeys.takeToken(req);
  if (req.method !== 'POST') { res.setHeader('Allow', 'POST'); return reply(res, 405, { error: 'POST only' }); }
  const auth = String(req.headers.authorization || '');
  const gh = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  let claims;
  try {
    const check = verify || (await import('../supabase/functions/_shared/github-oidc.mjs')).verify;
    claims = await check(gh, { audience: AUDIENCE, workflow: WORKFLOW, events: EVENTS });
  } catch { return reply(res, 401, { error: 'not the Heal code workflow on main' }); }
  if (!run) return reply(res, 503, { error: 'database not configured' });
  const body = await readJson(req);
  if (body === reqBody.BAD_JSON) return reply(res, 400, reqBody.BAD_JSON_ANSWER);
  if (!body || !['write', 'review'].includes(body.mode)) return reply(res, 400, { error: 'bad request' });
  // Checked before a call is counted: escalate is a boolean, feedback a bounded string, and both only for a write.
  if (body.escalate !== undefined && (typeof body.escalate !== 'boolean' || body.mode !== 'write')) return reply(res, 400, { error: 'bad escalate' });
  if (body.feedback !== undefined && (typeof body.feedback !== 'string' || body.feedback.length > patcher.MAX_FEEDBACK || body.mode !== 'write')) return reply(res, 400, { error: 'bad feedback' });
  let ok = false;
  try { [{ ok }] = await run({ actor: 'anon' }, (t) => t`select app.patch_take(${String(claims.jti)}, ${body.mode}) as ok`); } catch { ok = false; }
  if (!ok) return reply(res, 429, { error: 'token already used or the daily cap is reached' });
  const token = await site;
  if (!token) return reply(res, 503, { error: 'the site\'s identity token is not available' });
  const out = body.mode === 'write' ? await patcher.write(body, { token, fetchImpl }) : await patcher.review(body, { token, fetchImpl });
  return reply(res, out.error ? 422 : 200, out);
}

module.exports = async (req, res) => {
  try {
    // As every route: the identity token captured (checked only when used, RK134) before sitekeys takes it off the
    // request (M3), then the database login and keys from the broker (route B). Without ensure() this function has
    // no database address: Heal code's first live runs got "database not configured" (Dec 20).
    const oidc = sitekeys.tokenCheck(req);
    await sitekeys.ensure(req);
    await handle(req, res, db.configured() ? db.run : null, { gatewayToken: () => (typeof oidc === 'function' ? oidc() : oidc) });
  } catch {
    if (!res.headersSent) reply(res, 500, { error: 'Something went wrong.' });
  }
};
module.exports.handle = handle;
module.exports.AUDIENCE = AUDIENCE;
module.exports = require('../db').entry(module.exports);
