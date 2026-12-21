// The Agentic Wall's firewall in front of every request (083). Runs on Vercel's Routing Middleware, before any page
// or API code. The decisions are wall/firewall.js (tested there); this file only reads the request, keeps the threat
// list fresh, and answers. Anything that fails here lets the request through: a broken firewall never takes the site
// down (Aaron, Oct 23: "A denial of service against our selves is not the goal").
import { next, ipAddress, geolocation, waitUntil } from '@vercel/functions';
import firewall from './wall/firewall.js';

// Pages and the API; not static files (083 review: assets would count toward the rate limit and cost time each).
export const config = { runtime: 'nodejs', matcher: ['/((?!.*\\.(?:css|js|mjs|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|map|txt|xml|webmanifest)$).*)'] };

// The wiki's threat addresses, from the site's own API, kept for 10 minutes per instance.
const LIST = '/api/work/wall_edge';
// Refreshed in the background (083 review): a request never waits for it; until the first answer the list is empty
// and every rule but the country only logs.
let list = { at: 0, addresses: [], scoreAddresses: [], since: null };
function refresh(origin) {
  if (Date.now() - list.at < 600000) return;
  list.at = Date.now();
  waitUntil(fetch(origin + LIST, { headers: { 'x-wall-internal': '1' }, signal: AbortSignal.timeout(3000) })
    .then((r) => (r.status === 200 ? r.json() : null))
    .then((b) => { if (b && Array.isArray(b.addresses)) list = { at: list.at, addresses: b.addresses.slice(0, 100000).map(String),
      scoreAddresses: Array.isArray(b.score_addresses) ? b.score_addresses.slice(0, 20000).map(String) : [], since: b.firewall_since || null }; })
    .catch(() => { /* keep the last list */ }));
}

// 087: the body's first 64 KB, for text bodies only (JSON, forms, text, XML, GraphQL), read from a copy so the page
// or API still gets the whole body. A file upload's bytes are the file scanner's job (wall/files.js), not this one's.
const TEXT_TYPES = ['application/json', 'application/x-www-form-urlencoded', 'text/', 'application/xml', 'application/graphql', 'multipart/form-data', 'application/ld+json'];
async function bodyOf(request) {
  if (request.method === 'GET' || request.method === 'HEAD' || !request.body) return '';
  const type = String(request.headers.get('content-type') || '').toLowerCase();
  if (type && !TEXT_TYPES.some((t) => type.startsWith(t))) return '';
  const reader = request.clone().body.getReader();
  const parts = []; let size = 0;
  try {
    while (size < firewall.MAX_BODY) {
      const { done, value } = await reader.read();
      if (done) break;
      parts.push(value); size += value.length;
    }
  } finally { reader.cancel().catch(() => {}); }
  return Buffer.concat(parts.map((x) => Buffer.from(x))).subarray(0, firewall.MAX_BODY);
}

// 100 (Resilience): a request let through unchecked (the firewall failed, or its body couldn't be read in time) carries
// x-wall-unchecked with the reason to the page or API, which records it (db/index.js: app.wall_failopen_note, no body)
// and has the Wall re-read any post, task or submission it created (the timer, oversight/failopen.js). The header is
// always this file's own: one sent by a visitor is removed. Each fail-open is also one log line, the reason only.
const UNCHECKED = 'x-wall-unchecked';
function pass(request, why, init = {}) {
  try {
    if (!why && !request.headers.has(UNCHECKED)) return next(init);
    const h = new Headers(request.headers);
    h.delete(UNCHECKED);
    if (why) { h.set(UNCHECKED, why); console.log(JSON.stringify({ wall: 'fail_open', why })); }
    return next({ ...init, request: { headers: h } });
  } catch {
    return next();
  }
}

export default async function middleware(request) {
  try {
    const url = new URL(request.url);
    if (url.pathname === LIST) return pass(request, null);
    const headers = {};
    for (const [k, v] of request.headers) headers[k] = v;
    let reqBody = Buffer.alloc(0);
    // A slow sender can't hold the request: after 1.5 s the body is checked as far as it came (or not at all).
    let why = null; let read = false;
    try {
      reqBody = await Promise.race([bodyOf(request).then((b) => { read = true; return b; }), new Promise((ok) => setTimeout(() => ok(Buffer.alloc(0)), 1500))]);
      if (!read) why = 'body_timeout';
    } catch { reqBody = Buffer.alloc(0); why = 'body_error'; }
    if (typeof reqBody === 'string') reqBody = Buffer.from(reqBody);
    const req = { method: request.method, path: url.pathname, query: url.search.slice(1), ua: request.headers.get('user-agent') || '',
      ip: ipAddress(request) || '', country: (geolocation(request) || {}).country || '', headers,
      body: reqBody.toString('utf8'), bodyBytes: reqBody, contentType: request.headers.get('content-type') || '' };
    refresh(url.origin);
    const d = firewall.decide(req, { badAddresses: list.addresses, scoreAddresses: list.scoreAddresses, since: list.since });
    if (d.action === 'allow') return pass(request, why);
    // One line per hit for the runtime log and the digest: the rule, what kind, and whether it was enforced. No address
    // or path is written out (people's data stays out of logs).
    console.log(JSON.stringify({ wall: d.rule, kind: d.kind, action: d.action, enforced: d.enforced }));
    if (!d.enforced) return pass(request, why, { headers: { 'x-wall': d.rule + ' ' + (d.action === 'flag' ? 'flagged' : 'logged') } });
    const body = d.status === 429 ? 'Too many requests. Try again in a minute.\n' : 'Refused by the Agentic Wall (' + d.rule + ').\n';
    return new Response(body, { status: d.status, headers: Object.assign({ 'content-type': 'text/plain; charset=utf-8', 'x-wall': d.rule + ' blocked', 'cache-control': 'no-store' },
      d.status === 429 ? { 'retry-after': '60' } : {}) });
  } catch {
    return pass(request, 'error');
  }
}

