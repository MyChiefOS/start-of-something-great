// Reading a request body safely (Dec 20, 2026: the outside-in security check, PR #217, found that malformed JSON got
// a 500 on five routes). Vercel's Node runtime parses the body lazily, in a getter on req.body, and that getter throws
// when the Content-Type says JSON but the body isn't. Every body reader in api/ takes req.body through vercelBody, once,
// inside a try, so a broken body becomes a 400 {"error": "bad JSON"} (no-store, like every refusal here) and nothing of
// the parser's error reaches the answer. The getter isn't cached after a throw, so it is read exactly once.
'use strict';

// What a reader returns for a body that claims to be JSON and isn't. A symbol, so it can't be mistaken for a body.
const BAD_JSON = Symbol('bad JSON');
const BAD_JSON_ANSWER = Object.freeze({ error: 'bad JSON' });

// req.body as Vercel gives it (undefined when there is none, or outside Vercel), or BAD_JSON if reading it threw.
function vercelBody(req) {
  try { return req.body; } catch { return BAD_JSON; }
}

// The methods a router accepts for one route, from keys like "POST read" (the agents, notify and auth routers).
function methodsFor(routes, route) {
  return [...new Set(Object.keys(routes).filter((k) => k.slice(k.indexOf(' ') + 1) === route).map((k) => k.split(' ')[0]))];
}

// RFC 9110 15.5.6: a 405 answer lists the methods the address does take.
function allow(res, methods) {
  res.setHeader('Allow', [].concat(methods).join(', '));
}

module.exports = { vercelBody, BAD_JSON, BAD_JSON_ANSWER, methodsFor, allow };
