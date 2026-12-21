// Sign-in for Release 2: /auth/<route>, rewritten here by vercel.json. Its writes are all same-site form POSTs:
// starting an email link, finishing one, logging out, and (PR 8) renaming yourself or deleting your account. Sign-up
// steps decline the EU, EEA, UK and Switzerland before anything is stored, and a member travelling there confirms
// where they live before signing in (PR 12, in signin/flow.js). PR 15 adds unlinking a sign-in method.
// Off unless every production setting is present and the request is for dayonegreat.com itself.
'use strict';

const config = require('../signin/config');
const { PROVIDERS } = require('../signin/providers');
const { make } = require('../signin/flow');
const db = require('../db');
const notifyConfig = require('../notify/config');
const { signinSender } = require('../notify/sender');

// The flow holds keys derived from the settings below (the OAuth state, form time and region keys, the previous
// session key's, the IP key and the fingerprint keys). It is rebuilt whenever any of them changes, so a key rotation
// (signin/rotation.js; the key broker refreshes them in process.env every 10 minutes) reaches a warm instance at its next
// request (Dec 18 confirming review, B1). Compared by a hash of the values, never kept as text. The other settings the
// flow reads (GITHUB_*, X_*, the email settings) are Vercel settings, never sent by the broker: changing one means a
// redeploy, which starts fresh instances, so they need no rebuild here.
const KEYED = /^(SESSION_SECRET|SESSION_SECRET_PREVIOUS|IP_HASH_KEY|IP_HASH_KEY_PREVIOUS|KEY_ROTATION_ENDS|FINGERPRINT_KEY_\d+|FINGERPRINT_ROTATION_ENDS)$/;
function keySignature(env = process.env) {
  const h = require('crypto').createHash('sha256');
  for (const k of Object.keys(env).filter((n) => KEYED.test(n)).sort()) h.update(k + '=' + String(env[k]) + '\n');
  return h.digest('hex');
}
let flow;
let flowSig = null;
function get({ env = process.env, configured = db.configured, makeFlow = make } = {}) {
  const sig = keySignature(env);
  if (!flow || sig !== flowSig) { // off (null) is never kept: the broker may set the database and keys on a later request
    const cfg = config.load(env);
    // PR 13: email links go out through Amazon SES once Aaron switches it on (EMAIL-SETUP.md), skipping addresses that
    // bounced or complained; until then they stay off.
    const sendEmail = configured() ? signinSender(notifyConfig.load(), { run: db.run, keys: cfg.fingerprintKeys }) : null;
    flow = cfg.ready && configured() ? makeFlow({ config: cfg, run: db.run, providers: PROVIDERS, sendEmail }) : null;
    flowSig = sig;
  }
  return flow;
}

const ROUTES = {
  'GET github/start': (f, q, s) => f.start(q, s, 'github'),
  'GET github/callback': (f, q, s) => f.callback(q, s, 'github'),
  'GET x/start': (f, q, s) => f.start(q, s, 'x'),
  'GET x/callback': (f, q, s) => f.callback(q, s, 'x'),
  'POST email/start': (f, q, s) => f.emailStart(q, s),
  'GET email/continue': (f, q, s) => f.emailContinue(q, s),
  'POST email/finish': (f, q, s) => f.emailFinish(q, s),
  'POST logout': (f, q, s) => f.logout(q, s, false),
  'POST logout-all': (f, q, s) => f.logout(q, s, true),
  'GET me': (f, q, s) => f.me(q, s),
  // PR 8: your account (F8).
  'GET account': (f, q, s) => f.account(q, s),
  'POST account/name': (f, q, s) => f.rename(q, s),
  'POST account/delete': (f, q, s) => f.deleteAccount(q, s),
  // PR 15: unlink one of your sign-in methods (a fresh session, never the last one).
  'POST account/unlink': (f, q, s) => f.unlink(q, s),
  // PR 12: the email form's sealed time stamp (a bot check), and a traveller's confirmation before signing in from
  // a region where we don't sign people up (Continue finishes signing in; Cancel stores nothing).
  'GET form': (f, q, s) => f.formToken(q, s),
  'POST region/continue': (f, q, s) => f.regionContinue(q, s),
  'POST region/cancel': (f, q, s) => f.regionCancel(q, s),
  // 023 (Aaron, Oct 28, 2026): sign in by posting a one-time code through giscus on /join.
  'POST code/start': (f, q, s) => f.codeStart(q, s),
  'POST code/finish': (f, q, s) => f.codeFinish(q, s),
  // Lane 2, a new browser (Aaron, Oct 28; 037): the same username and file, no post, and the PIN.
  'POST key': (f, q, s) => f.keyFileSignIn(q, s),
  // 037 (Aaron, Nov 5, 2026): a one-time challenge for the browser key to sign; lane 3, this browser again with its
  // key and the PIN; and on /account, changing the PIN and removing a browser.
  'POST challenge': (f, q, s) => f.challenge(q, s),
  'POST browser': (f, q, s) => f.browserSignIn(q, s),
  'POST account/pin': (f, q, s) => f.pinChange(q, s),
  'POST account/browser/remove': (f, q, s) => f.browserRemove(q, s),
  // 063 (Aaron, Nov 11, 2026): the buyer door, a buyer key (a WebAuthn passkey) and no GitHub account, for posting,
  // funding, reviewing and disputing tasks only. Shut while payments are off.
  'POST buyer/register': (f, q, s) => f.buyerRegister(q, s),
  'POST buyer/sign-in': (f, q, s) => f.buyerSignIn(q, s),
  // 065 (Aaron, Nov 12): a signed-in buyer's one backup passkey.
  'POST buyer/backup': (f, q, s) => f.buyerBackup(q, s)
};

function plain(res, status, text) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(text);
}

module.exports = async (req, res) => {
  await require('../db/sitekeys').ensure(req); // route B: the login and keys from the broker, only while open
  const route = String((req.query && req.query.route) || '').replace(/^\/+|\/+$/g, '');
  const handler = ROUTES[req.method + ' ' + route];
  if (!handler) {
    const known = Object.keys(ROUTES).some((k) => k.endsWith(' ' + route));
    if (known) require('./_body').allow(res, require('./_body').methodsFor(ROUTES, route));
    return plain(res, known ? 405 : 404, known ? 'Method not allowed' : 'Not found');
  }
  const { onSite } = require('../signin/http');
  const f = get();
  if (!f || !onSite(req)) return plain(res, 503, 'Sign-in is not switched on here yet.');
  try {
    await handler(f, req, res);
  } catch {
    // Never show internal errors; the audit log and Vercel's logs have what we need.
    if (!res.headersSent) plain(res, 500, 'Something went wrong. Please try again.');
  }
};

module.exports.ROUTES = ROUTES;
module.exports._get = get;
module.exports._reset = () => { flow = undefined; flowSig = null; };
// Every database call in this route knows its request, for the audit log (053).
module.exports = require('../db').entry(module.exports);
