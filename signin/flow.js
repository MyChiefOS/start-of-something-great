// The sign-in flows behind /auth/... (S5, S6, S12, SF4, F1, F10).
//   GitHub and X: /auth/<provider>/start sends the visitor to the provider with a fresh state and PKCE challenge,
//   kept in a sealed, 10-minute, single-use cookie; /auth/<provider>/callback checks both, asks the provider who the
//   person is, and signs them in.
//   Email: /auth/email/start (POST) sends a 15-minute, single-use link. Its token is after the "#", so it never
//   reaches our server or its logs by opening the page. Opening it shows a Continue button
//   (/auth/email/continue); only pressing it (/auth/email/finish, POST) signs in, so mail scanners that open links
//   can't use them up or sign anyone in. A link opened in another browser than the one that asked for it asks
//   first, so nobody can quietly sign someone else into the asker's account.
//   Sessions: a fresh random token at every sign-in, kept by the browser in a __Host- cookie and by us only as a
//   SHA-256. /auth/logout and /auth/logout-all are POSTs; /auth/me says who is signed in.
//   PR 12: the regional gate declines sign-up from the EU, EEA, UK and Switzerland before anything is stored (only a
//   daily count per country). It decides only after the provider or the emailed link has confirmed who the person
//   is, so whether an account exists is never told to anyone else: a new person is declined, and a member who lives
//   elsewhere sees a confirmation page (/auth/region/continue or /cancel) before sign-in finishes (Aaron, Oct 16).
//   The email form carries two bot checks people never notice (a field they can't see, and a sealed time stamp from
//   /auth/form, so a form sent within a second of the page opening is turned back); a sign-up leaves JEVs's network
//   mark, and every sign-in an account check, which can promote a member to level 2 automatically.
//   PR 15: linking another sign-in method needs a fresh session (begun in the last 10 minutes, by the database clock)
//   to start, completes only for that same session, makes no new session (so a link can never make anyone fresh),
//   ends every other session of the member and tells them in-app. A method can be unlinked from /account the same way,
//   never the last one, and only a method added after the one the session signed in with (seniority: whoever holds
//   the older method wins). After the review: a link starts only from our own pages, a failed one returns to /account,
//   and a traveller's sealed confirmation is used once.
//   023 (Aaron, Oct 28, 2026): signing in with a code posted through giscus, which needs no GitHub sign-in app.
//   /auth/code/start (POST) makes a code for this browser, kept 10 minutes as keyed hashes only. The person posts the
//   code in the giscus box on /join; the JEVs gate claims it for the GitHub account that posted it. /auth/code/finish
//   (POST, asked every 2 seconds by /join.js) signs in once the code is claimed: the database takes the account from
//   the claimed code, so the site never names who signs in. From a declined region the page asks where the person
//   lives before any code is made (the CLJO's review, B1), and a new person is declined at sign-in, which deletes the
//   claimed code and the fingerprint it held. The JEVs gate still records every GitHub post, from anywhere, as it
//   always has (it can't know where a poster is): the gap between the Oct 24 and Oct 16 decisions, put to Aaron.
//   037 (Aaron, Nov 5, 2026): every way in ends at the same check. The browser makes a key pair it can't export (Web
//   Crypto, P-256, kept in this site's IndexedDB) and signs a one-time challenge from /auth/challenge with this site's
//   address; the database checks that signature itself and the member's six-digit PIN. Lane 1 (a code posted through
//   giscus) sets the PIN; lane 2 (/auth/key: the key file and the PIN) adds a new browser; lane 3 (/auth/browser: the
//   PIN alone) is this browser again. A wrong PIN counts against the browser key or key file it was tried with: the
//   5th alerts, the 10th cancels it. Since 053 (the STIG, V-222432), 3 failed sign-ins in 15 minutes lock the account,
//   every way in, GitHub's too, for 15 minutes.
'use strict';

const nodeCrypto = require('crypto');

const c = require('./crypto');
const h = require('./http');
const { ORIGIN, SESSION_DAYS, IDLE_DAYS, STATE_MINUTES } = require('./config');
const store = require('../db/signin');
const v = require('../db/validate');
const jevs = require('../db/jevs');
const region = require('./region');

const session = require('./session');
const rotation = require('./rotation');
const notices = require('../db/notify');
const { SESSION, isToken } = session;
const EMAIL_BROWSER = '__Host-dog_email';
// A sign-in waiting for a traveller's confirmation: sealed, 10 minutes, cleared when used. Nothing is stored for it.
const REGION = '__Host-dog_region';
const REGION_MINUTES = 10;
// A session whose member confirmed they live outside the declined regions: a keyed tag of the session, so JEVs's
// region question (J13) doesn't challenge them on every post while they travel. Cleared with the session.
const RESIDENT = jevs.RESIDENT;
const NEW_NAME = 'New member'; // names from GitHub or X are not kept (S12); members choose their own later
const stateCookie = (p) => '__Host-dog_oauth_' + p;
// The browser's tag for a sign-in code: random, 10 minutes, only its SHA-256 is stored.
const CODE_BROWSER = '__Host-dog_code';
const CODE_MINUTES = 10;
// Codes: DOG- and two groups of four from 32 characters with no 0, O, 1 or I (40 random bits), as the gate reads them
// (supabase/functions/jevs/core.mjs, signinCode).
const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const ANON = { actor: 'anon' };

// Rate limits (S6): sign-in attempts per IP range, email links per IP range and per address.
const LIMITS = {
  signin_ip: { windowSeconds: 600, max: 30 },
  // The key file (Aaron, Oct 28) shares the signin_ip limit above (keyFileSignIn); the database also counts wrong files per
  // username, and the 10th cancels the key file (the member then gets a new code; the account is unchanged).
  // 037: one-time challenges, one per sign-in try; a network that asks for more than this in 10 minutes waits.
  challenge_ip: { windowSeconds: 600, max: 60 },
  // 053 (NIST SP 800-63B 3.2.2, a risk-based limit by network): key-file tries per wider network (IPv6 /48, IPv4 /24) per
  // hour, so one provider's block can't keep members locked out by sending wrong key files for their usernames (the
  // reviews of 053; RISKS RK138).
  keyfile_ip: { windowSeconds: 3600, max: 10 },
  email_ip: { windowSeconds: 3600, max: 10 },
  email_addr: { windowSeconds: 3600, max: 5 },
  // A ceiling on all sign-in emails, so nobody can turn the form into a way to flood inboxes.
  email_all: { windowSeconds: 3600, max: 500 }
  // There is no ceiling on all GitHub and X sign-ins together: one network could use it to lock everyone out (the
  // JEVs review, F8). The per-network limit and the providers' own limits stand.
};
// The email form must have been open at least this long (a person needs longer to type or pick an address; scripts
// send at once), and its time stamp lasts this long.
const MIN_FILL_MS = 1000;
const FORM_TTL_MS = 2 * 3600 * 1000;
const ALL = '0'.repeat(64);

function make(deps) {
  const { config, run, providers, sendEmail } = deps;
  // 037, after its independent review (H1): the switched-off GitHub, X and email sign-ins end in app.sign_in, which made a
  // session with no PIN and no browser key; the site's role can no longer call it, so in production (no runOff) those
  // sign-ins can't make a session at all. Switching one on needs the browser key and PIN step first (db/README.md).
  // Tests of their logic pass a runner that acts as the sign-in role.
  const runOff = deps.runOff || run;
  const stateKey = config.sessionKey ? c.subkey(config.sessionKey, 'oauth state') : null;
  const formKey = config.sessionKey ? c.subkey(config.sessionKey, 'form time') : null;
  const regionKey = config.sessionKey ? c.subkey(config.sessionKey, 'region confirmation') : null;
  // Dec 18 audit: during a SESSION_SECRET rotation, a value sealed with the previous key still opens (sealing is always
  // with the current key) until KEY_ROTATION_ENDS plus 2 hours, then not (signin/rotation.js); each use is counted.
  const previousKey = (purpose) => (config.sessionKey && config.sessionKeyPrevious ? c.subkey(config.sessionKeyPrevious, purpose) : null);
  const previousKeys = { 'oauth state': previousKey('oauth state'), 'form time': previousKey('form time'), 'region confirmation': previousKey('region confirmation') };
  const openSealed = (purpose, key, sealed) => {
    if (!key) return null;
    const now = c.open(key, sealed);
    if (now !== null || !previousKeys[purpose]) return now;
    const old = c.open(previousKeys[purpose], sealed);
    if (old === null) return null;
    return rotation.used('SESSION_SECRET') ? old : null;
  };
  const keys = config.fingerprintKeys;

  // 109: the JEVs gate reads every fingerprint key from Vault (dog_fingerprint_key_<n>, at most a minute old) and tries
  // each, so a code is hashed with the newest key, as every other new hash is. During a rotation's overlap the username
  // and key file are hashed with the previous key too (signin/rotation.js fingerprintPrevious), so a key file stored
  // before the rotation still signs in and the member moves to the new key then. Key 1 is never dropped (db/README.md);
  // without any key code sign-in is off and says so.
  const codeKey = (keys && keys[0]) || null;
  const previousCodeKey = () => {
    const v = codeKey ? rotation.fingerprintPrevious({ ...Object.fromEntries(keys.map((k) => ['FINGERPRINT_KEY_' + k.version, k.key.toString('base64')])),
      FINGERPRINT_ROTATION_ENDS: config.fingerprintEnds }) : null;
    return v ? keys.find((k) => k.version === v) || null : null;
  };
  const codeHash = (code) => c.hmacHex(codeKey.key, 'signin-code:' + code);
  const newCode = () => {
    const pick = () => Array.from({ length: 4 }, () => CODE_ALPHABET[nodeCrypto.randomInt(CODE_ALPHABET.length)]).join('');
    return 'DOG-' + pick() + '-' + pick();
  };
  // The username, and the key file's SHA-256 as the browser sends it, both keyed with the gate's key (the key file
  // with the username too, so the same file is a different key for each account).
  // Where a code or key-file sign-in goes next: back to the page that sent the person to /join (its return_to), checked
  // by returnPath so only a path on this site is ever followed; the feed otherwise.
  const goAfter = (form) => { const p = h.returnPath(form && form.return_to); return p === '/' ? '/feed' : p; };
  const loginOf = (form) => {
    const l = String(form.login || '').trim().replace(/^@/, '');
    return /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/.test(l) ? l : null;
  };
  const fileOf = (form) => (typeof form.file === 'string' && /^[0-9a-f]{64}$/.test(form.file) ? form.file : null);
  // 037: the browser's proof and the PIN, as /join sends them (base64url without padding). Checked character by
  // character against a fixed set, after the length, so no pattern ever runs over what a visitor sent.
  const B64URL = new Set('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_');
  const HEX = new Set('0123456789abcdef');
  const onlyOf = (x, set) => { for (const ch of x) if (!set.has(ch)) return false; return true; };
  const isUuid = (x) => typeof x === 'string' && x.length === 36
    && [8, 13, 18, 23].every((i) => x[i] === '-') && onlyOf(x.replace(/-/g, ''), HEX) && x.replace(/-/g, '').length === 32;
  const b64 = (x, len) => {
    if (typeof x !== 'string' || x.length === 0 || x.length > 100 || !onlyOf(x, B64URL)) return null;
    const b = Buffer.from(x, 'base64url');
    return b.length === len && b.toString('base64url') === x ? b : null;
  };
  const pinOf = (form) => (typeof form.pin === 'string' && /^[0-9]{6}$/.test(form.pin) ? form.pin : null);
  // The browser's proof: its public key (65 bytes) where one is being added, the challenge and the signature over the
  // challenge and this site's address. Node's crypto checks it first; the database checks it again and decides.
  const proofOf = (form, pub) => {
    const challenge = typeof form.challenge === 'string' && form.challenge.length === 43 && onlyOf(form.challenge, B64URL) ? form.challenge : null;
    const signature = b64(form.sig, 64);
    if (!challenge || !signature) return null;
    // Always checked here, in every lane (the review of 037, M2: lane 3 used to leave it to the database alone).
    if (!pub || !c.p256Verify(pub, c.signinMessage(ORIGIN, challenge), signature)) return null;
    return { challenge, origin: ORIGIN, signature };
  };
  const labelOf = (form) => (typeof form.label === 'string' && session.BROWSER_LABELS.has(form.label) ? form.label : null);
  const PROOF_HELP = 'This browser couldn\u2019t prove its sign-in key. Please try again.';
  const WEAK_PIN = 'Please choose a PIN that\u2019s harder to guess: not one digit repeated, a run like 123456, or a short pattern repeated.';
  const PIN_HELP = 'Type a PIN of six digits.';
  // What a name, an email or anything else that isn't a GitHub username gets (the sign-in simulation, Oct 30: 2 of 10
  // people typed their name or email, and "letters, numbers and dashes" didn't tell them where to find it).
  const LOGIN_HELP = 'That isn\u2019t a GitHub username. Use the username in your GitHub address (github.com/your-username), '
    + 'not your name or email. To find it, open github.com signed in and click your picture: it\u2019s at the top of the menu.';
  const loginHash = (login, k = codeKey) => c.hmacHex(k.key, 'signin-login:' + login.toLowerCase());
  const fileKey = (login, file, k = codeKey) => c.hmacHex(k.key, 'signin-file:' + login.toLowerCase() + ':' + file);
  // The username and key file under the current key, and under the previous one during a rotation's overlap (109).
  const fileHashes = (login, file) => {
    const p = previousCodeKey();
    return { loginHash: loginHash(login), fileKey: fileKey(login, file), keyVersion: codeKey.version,
      loginHash2: p ? loginHash(login, p) : null, fileKey2: p ? fileKey(login, file, p) : null, keyVersion2: p ? p.version : null };
  };
  const json = (res, status, body) => {
    res.statusCode = status;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.end(JSON.stringify(body));
  };

  // 110 (Aaron, Oct 30: "we need to know that 99.8% of people can login correctly"): every answer the three ways in
  // give is counted by its outcome, by day, in app.signin_steps: counts only, no person, no address, no hash. A region
  // question and a code still waiting aren't outcomes and aren't counted. Counting never fails or slows an answer
  // beyond one short write; a failed write is dropped.
  const outcomeOf = (status, b) => {
    if (status === 429) return 'rate_limited';
    if (status !== 200 || !b || b.region || b.waiting || b.claimed) return null;
    if (b.signed_in) return 'finished';
    if (b.code) return 'issued';
    if (b.declined) return 'declined';
    if (b.refused) return b.refused === 'locked' ? 'locked' : 'refused';
    if (b.expired) return 'expired';
    if (b.start_again) return 'start_again';
    if (b.paused) return 'paused';
    if (b.confirm_pin) return 'confirm_pin';
    if (b.cancelled) return 'cancelled';
    if (b.no_key) return 'no_key';
    if (b.tries_left !== undefined) return 'wrong_pin';
    if (b.retry) return 'bad_proof';
    const e = String(b.error || '');
    if (e === LOGIN_HELP) return 'bad_username';
    if (e.startsWith('Choose your key file')) return 'no_file';
    if (e === PIN_HELP) return 'pin_format';
    if (e.includes(WEAK_PIN)) return 'weak_pin';
    if (e.includes('don\u2019t match')) return 'no_match';
    return b.error ? 'error' : null;
  };
  // lane: code, key_file or browser; first: whether this request starts an attempt (counted as "started" too).
  // The security review of 4dd89d7 (minor a): only outcomes the server checked against its own records are counted. A
  // request turned away for its form alone (a bad username, no key file, a PIN in the wrong format, a rate limit, a
  // malformed request) is not, so nobody can move the measured rate by sending requests.
  const UNVERIFIED = new Set(['bad_username', 'no_file', 'pin_format', 'rate_limited', 'error']);
  const counted = (lane, first) => async (res, status, body) => {
    const step = outcomeOf(status, body);
    if (step && !UNVERIFIED.has(step)) {
      try { await run(ANON, (t) => store.signinStep(t, lane, first ? ['started', step] : [step])); } catch { /* counts only */ }
    }
    return json(res, status, body);
  };

  const limited = async (bucket, keyHash) => !(await run(ANON, (t) => store.rateLimitHit(t, { bucket, keyHash, ...LIMITS[bucket] })));
  const sessionHash = session.sessionHash;
  const current = (req) => session.current(req, run);

  // Signs in and sets a fresh session cookie. Returns the outcome so the caller can redirect. A traveller who just
  // confirmed (args.region) also gets the resident tag for this session.
  async function finish(res, ctx, args) {
    const token = c.token(32);
    const out = await runOff(ctx, (t) => store.signIn(t, { ...args, sessionHash: c.sha256hex(token), sessionDays: SESSION_DAYS }));
    // The new session's hash, which proves who is acting in the steps right after (fix 3, 019).
    if (!out.refused) out.sessionHash = c.sha256hex(token);
    if (!out.refused) {
      h.addCookie(res, h.cookie(SESSION, token, { maxAge: SESSION_DAYS * 86400 }));
      if (args.region && config.ipKey) h.addCookie(res, h.cookie(RESIDENT, jevs.residentTag(config.ipKey, c.sha256hex(token)), { maxAge: SESSION_DAYS * 86400 }));
    }
    return out;
  }

  // The polite refusal for a new sign-up from a declined region. Nothing is kept but one more in that country's count
  // for today; no cookie is set.
  async function countDecline(country) {
    try { await run(ANON, (t) => jevs.regionDecline(t, country)); } catch { /* the count is not worth failing the answer */ }
  }
  async function decline(res, country) {
    await countDecline(country);
    res.statusCode = 451;
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Robots-Tag', 'noindex');
    res.end(region.page());
  }

  // Someone the provider (or the emailed link) has just confirmed, signing in from a declined region. A new person is
  // declined. A member (or a signed-in member linking another method) sees the confirmation page; what the sign-in
  // (or the link) needs waits in a sealed cookie, so nothing is stored until they press Continue.
  async function regional(res, country, args, extra) {
    if (!args.linkMember && !(await run(ANON, (t) => store.known(t, { provider: args.provider, fingerprints: args.fingerprints })))) {
      return decline(res, country);
    }
    if (!regionKey) return h.redirect(res, '/join?error=unavailable');
    // n: a random nonce, recorded as used when Continue is pressed, so a copy of this cookie works once (review F6).
    h.addCookie(res, h.cookie(REGION, c.seal(regionKey, { a: args, c: country, x: extra, n: c.token(32), e: Date.now() + REGION_MINUTES * 60000 }), { maxAge: REGION_MINUTES * 60 }));
    res.statusCode = 200;
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Referrer-Policy', 'same-origin');
    res.setHeader('X-Robots-Tag', 'noindex');
    res.end(region.confirmPage(country));
  }

  // After a sign-in: a new account's network mark (sign-up only, so an established member's network never counts
  // against them; the JEVs review, F3) and an email link's marks, then JEVs's account check, which can promote the
  // member to level 2. A failure here never undoes the sign-in; it is logged.
  const f0 = (req) => (req ? region.country(req) : null);
  async function afterSignIn(req, out, emailToken = null, confirmed = false) {
    try {
      const f = { ...jevs.facts(req, config.ipKey), ...(confirmed ? { confirmed: true } : {}) };
      // Proved by the session sign-in just made (fix 3). After a link that added a method every session has ended
      // (R4), so the check waits for the next sign-in, and the failure is logged like any other.
      await run({ actor: out.isAdmin ? 'admin' : 'member', memberId: out.memberId, session: out.sessionHash || null }, async (t) => {
        if (emailToken) await jevs.claimMarks(t, emailToken);
        if (out.isNew && f.netHash) await jevs.mark(t, { kind: 'net', keyHash: f.netHash });
        await jevs.check(t, { action: out.isNew ? 'signup' : 'account.check', ...f });
      });
    } catch (e) {
      jevs.logFailure('after sign-in', e);
    }
    // The JEVs behaviour watch (Aaron, Oct 28; 026): many sessions at once, a new country, and for the administrator a
    // new network. Keyed with the gate's key, so the database never holds a country or network in readable form.
    // Alerts only, and a failure here never stops the sign-in.
    if (codeKey && out.memberId) {
      try {
        const country = f0(req);
        await run({ actor: out.isAdmin ? 'admin' : 'member', memberId: out.memberId, session: out.sessionHash || null }, (t) => store.watchSignin(t, {
          // Each includes the member's ID, so the same country gives each member a different hash (the review, S1).
          country: country ? c.hmacHex(codeKey.key, 'watch-country:' + out.memberId + ':' + country) : null,
          net: req ? c.hmacHex(codeKey.key, 'watch-net:' + out.memberId + ':' + h.netRange(req)) : null }));
      } catch (e) {
        jevs.logFailure('behaviour watch', e);
      }
    }
  }

  // An email link asked for from a declined region (see emailStart). Only for an address with an account: within the
  // usual limits, a link without JEVs's sign-up marks. The reply is the same in every case.
  async function regionalEmail(req, res, country, email, emailFps) {
    const SAME = '/join?sent=region';
    if (!(await run(ANON, (t) => store.known(t, { provider: 'email', fingerprints: emailFps })))) {
      await countDecline(country);
      return h.redirect(res, SAME);
    }
    if (await limited('email_ip', h.ipKey(req, config.ipKey)) || await limited('email_addr', emailFps[0]) || await limited('email_all', ALL)) {
      return h.redirect(res, SAME);
    }
    let nonce = h.cookies(req)[EMAIL_BROWSER];
    if (!isToken(nonce)) nonce = c.token(32);
    h.addCookie(res, h.cookie(EMAIL_BROWSER, nonce, { maxAge: 20 * 60 }));
    const token = c.token(32);
    await run(ANON, (t) => store.emailTokenIssue(t, { tokenHash: c.sha256hex(token), emailFingerprints: emailFps, browserHash: c.sha256hex(nonce), keyVersion: keys[0].version }));
    try { await sendEmail(email, ORIGIN + '/auth/email/continue#t=' + token); } catch { /* the reply is the same either way */ }
    return h.redirect(res, SAME);
  }

  // Where a refused sign-in goes.
  const REFUSED = { banned: '/join?error=unavailable', disabled: '/join?error=disabled', taken: '/join?error=taken', locked: '/join?error=locked' };
  // Linking or unlinking from a session that didn't begin in the last 10 minutes (PR 15).
  const FRESH_METHOD = '/account?error=fresh_method';
  // A link that didn't go through returns to the account page (the member is still signed in), never /join.
  const LINK_FAILED = '/account?error=link';
  const LINK_REFUSED = { taken: '/account?error=taken_method', busy: '/account?error=busy' };

  // A link starts only from our own pages (the review, F5): the browser must say the request came from this origin,
  // and an Origin or Referer, where sent, must be ours. A plain sign-in may still start from anywhere.
  function fromOurPages(req) {
    if (req.headers['sec-fetch-site'] !== 'same-origin') return false;
    if (req.headers.origin !== undefined && req.headers.origin !== ORIGIN) return false;
    const ref = req.headers.referer;
    return ref === undefined || ref === ORIGIN || String(ref).startsWith(ORIGIN + '/');
  }

  // Whether this request still carries the very session that started a link (PR 15: not merely the same member).
  function sameSession(req, me, memberId, sessionHashSealed) {
    const now = sessionHash(req);
    return Boolean(me && now && me.memberId === memberId && c.same(now, sessionHashSealed));
  }

  // PR 15: finishes a link for the signed-in member, from the session they started it in. No session cookie is set,
  // and once a method is added every session of theirs ends, this one too (the re-review, R4): the browser is signed
  // out and sent to /join to sign in again. Verifying again a method that is already theirs keeps the session. A traveller who
  // confirmed (country) gets the resident tag for this session, as after a sign-in.
  async function completeLink(req, res, me, args, ret, country = null) {
    const hash = sessionHash(req);
    const out = await run(session.strongActorFor(me), (t) => store.link(t, { provider: args.provider,
      fingerprints: args.fingerprints, keyVersion: args.keyVersion, level: args.level, recheckAfter: args.recheckAfter || null,
      sessionHash: hash, region: country }));
    if (out.refused === 'fresh') return h.redirect(res, FRESH_METHOD);
    if (out.refused) return h.redirect(res, LINK_REFUSED[out.refused] || REFUSED[out.refused] || LINK_FAILED);
    await afterSignIn(req, { memberId: out.memberId, isAdmin: out.isAdmin, isNew: false, sessionHash: hash }, null, Boolean(country));
    // A new method ended every session of the member, this one too (PR 15's re-review, R4): this browser signs in
    // again, with whichever method they like, and the join page says why.
    if (out.linked) {
      h.addCookie(res, h.clear(SESSION));
      return h.redirect(res, '/join?linked=1');
    }
    if (country && config.ipKey) h.addCookie(res, h.cookie(RESIDENT, jevs.residentTag(config.ipKey, hash), { maxAge: SESSION_DAYS * 86400 }));
    return h.redirect(res, ret || '/');
  }

  // 063: the buyer door's one path, for a new buyer key (fresh) or a buyer signing in.
  const BUYER_HELP = 'Your device couldn’t prove your passkey. Please try again.';
  const bytesOf = (x, min, max) => {
    if (typeof x !== 'string' || x.length === 0 || x.length > Math.ceil(max * 4 / 3) || !onlyOf(x, B64URL)) return null;
    const b = Buffer.from(x, 'base64url');
    return b.length >= min && b.length <= max && b.toString('base64url') === x ? b : null;
  };
  // The browser's report, read here only to turn away the wrong kind early; the database checks it in full.
  const clientDataOk = (cd, type) => {
    try { const j = JSON.parse(cd.toString('utf8')); return j && j.type === type && j.origin === ORIGIN && j.crossOrigin !== true; } catch { return false; }
  };
  async function buyerDoor(req, res, fresh) {
    if (!h.sameSite(req)) return json(res, 403, { error: 'Please start again from the buyer page.' });
    if (!require('../db/pay').switchedOn()) return json(res, 503, { error: 'Buyer accounts open when funded tasks do. Nothing is charged until then.' });
    // From a declined region: no new buyer account; a buyer who lives elsewhere confirms it and signs in (Aaron, Oct 16;
    // the fresh review of PR #3, M1), as on the other ways in.
    const country = region.declined(req);
    if (country && fresh) { await countDecline(country); return json(res, 200, { declined: true }); }
    const form = (await h.form(req, 8192)) || {};
    if (country && form.confirm !== '1') return json(res, 200, { region: region.countryName(country) || country });
    if (await limited('signin_ip', h.ipKey(req, config.ipKey))) return json(res, 429, { error: 'Too many tries in a short time. Please wait a few minutes.' });
    const cred = bytesOf(form.cred, 16, 1023), cd = bytesOf(form.cd, 50, 2048), ad = bytesOf(form.ad, 37, 4096);
    if (!cred || !cd || !ad || !clientDataOk(cd, fresh ? 'webauthn.create' : 'webauthn.get')) return json(res, 200, { error: BUYER_HELP, retry: true });
    const token = c.token(32);
    const common = { credentialId: cred, clientData: cd, authData: ad, displayName: NEW_NAME, sessionHash: c.sha256hex(token), sessionDays: SESSION_DAYS };
    let out;
    if (fresh) {
      const pub = c.p256FromSpki(bytesOf(form.spki, 91, 91));
      if (!pub || form.alg !== '-7') return json(res, 200, { error: 'This device made a kind of passkey we don’t take. Please try another device or browser.' });
      out = await run(ANON, (t) => store.buyerRegister(t, { ...common, publicKey: pub }));
    } else {
      const sig = c.derToRaw(bytesOf(form.sig, 8, 72));
      const pub = sig && await run(ANON, (t) => store.buyerKeyPublic(t, cred));
      if (!pub) return json(res, 200, { no_key: true, error: 'We don’t know that passkey. Make a buyer account with it first, or use another passkey.' });
      if (!c.p256Verify(pub, Buffer.concat([ad, nodeCrypto.createHash('sha256').update(cd).digest()]), sig)) return json(res, 200, { error: BUYER_HELP, retry: true });
      out = await run(ANON, (t) => store.buyerSignIn(t, { ...common, signature: sig, region: country || null }));
    }
    if (out.status === 'no_key') return json(res, 200, { no_key: true, error: 'We don’t know that passkey. Make a buyer account with it first, or use another passkey.' });
    if (out.status === 'bad_key' || out.status === 'bad_proof') return json(res, 200, { error: BUYER_HELP, retry: true });
    if (out.refused === 'taken') return json(res, 200, { error: 'This passkey already has a buyer account. Sign in with it instead.' });
    if (out.refused === 'locked') return json(res, 200, { error: 'Signing in to this account is locked for 15 minutes after 3 failed tries. Please try again then.' });
    if (out.refused === 'region') { await countDecline(country); return json(res, 200, { declined: true }); }
    if (out.refused) return json(res, 200, { refused: out.refused });
    if (out.status !== 'ok') return json(res, 200, { error: BUYER_HELP, retry: true });
    h.addCookie(res, h.cookie(SESSION, token, { maxAge: SESSION_DAYS * 86400 }));
    if (country && config.ipKey) h.addCookie(res, h.cookie(RESIDENT, jevs.residentTag(config.ipKey, c.sha256hex(token)), { maxAge: SESSION_DAYS * 86400 }));
    await afterSignIn(req, { ...out, sessionHash: c.sha256hex(token) }, null, Boolean(country));
    const old = sessionHash(req);
    if (old) await run(ANON, (x) => store.sessionEnd(x, old));
    return json(res, 200, { signed_in: true, go: '/projects' });
  }

  return {
    async start(req, res, provider) {
      const p = providers[provider];
      const creds = config[provider];
      if (!p || !creds) return h.redirect(res, '/join?error=unavailable');
      // From a declined region nothing is stored before the provider says who this is (not even a rate-limit count);
      // the provider's own limits stand in front of its sign-in page.
      if (!region.declined(req) && await limited('signin_ip', h.ipKey(req, config.ipKey))) return h.redirect(res, '/join?error=slow');
      const url = new URL(req.url, ORIGIN);
      // Adding a second sign-in method is only for someone already signed in, and only links after they
      // complete that provider's sign-in. A matching email address never joins two accounts.
      // PR 15: and only from a fresh session (begun in the last 10 minutes), so a stolen or forgotten session cookie
      // can't link its holder's own GitHub or X. The link is bound to this very session, sealed with the state.
      let link = null;
      if (url.searchParams.get('link') === '1') {
        const me = await current(req);
        if (!me) return h.redirect(res, '/join?error=signin');
        if (!fromOurPages(req)) return h.redirect(res, LINK_FAILED);
        if (me.fresh !== true) return h.redirect(res, FRESH_METHOD);
        link = { m: me.memberId, k: sessionHash(req) };
      }
      const state = c.token(32);
      const { verifier, challenge } = c.pkce();
      const sealed = c.seal(stateKey, { p: provider, s: state, v: verifier, r: h.returnPath(url.searchParams.get('return_to')),
        l: link ? link.m : null, k: link ? link.k : null, e: Date.now() + STATE_MINUTES * 60000 });
      h.addCookie(res, h.cookie(stateCookie(provider), sealed, { maxAge: STATE_MINUTES * 60 }));
      return h.redirect(res, p.authorizeUrl(creds, { state, challenge }), 302);
    },

    async callback(req, res, provider) {
      const p = providers[provider];
      const creds = config[provider];
      const url = new URL(req.url, ORIGIN);
      const saved = openSealed('oauth state', stateKey, h.cookies(req)[stateCookie(provider)]);
      // Single use: the state cookie is cleared whatever happens next.
      h.addCookie(res, h.clear(stateCookie(provider)));
      if (!p || !creds) return h.redirect(res, '/join?error=unavailable');
      // A link that fails at any step returns to /account (the member is still signed in there).
      const linking = Boolean(saved && saved.l);
      if (url.searchParams.has('error')) return h.redirect(res, linking ? LINK_FAILED : '/join?error=cancelled');
      const code = url.searchParams.get('code');
      if (!saved || saved.p !== provider || !(saved.e > Date.now()) || !c.same(url.searchParams.get('state'), saved.s)
          || typeof code !== 'string' || code.length < 1 || code.length > 512) {
        return h.redirect(res, linking ? LINK_FAILED : '/join?error=expired');
      }
      let who;
      try { who = await p.identify(creds, { code, verifier: saved.v }); } catch { who = null; }
      if (!who) return h.redirect(res, linking ? LINK_FAILED : '/join?error=provider');

      const args = { provider, fingerprints: c.fingerprints(keys, provider, who.accountId), keyVersion: keys[0].version,
        level: who.level, displayName: NEW_NAME, recheckAfter: who.recheckAfter };
      const country = region.declined(req);
      if (saved.l) {
        // Still the same session that started the link (PR 15), not just the same member?
        const me = await current(req);
        if (!sameSession(req, me, saved.l, saved.k)) return h.redirect(res, me ? LINK_FAILED : '/join?error=signin');
        if (country) return regional(res, country, { ...args, linkMember: saved.l, linkSession: saved.k }, { r: saved.r || null });
        return completeLink(req, res, me, args, saved.r);
      }
      if (country) return regional(res, country, args, { r: saved.r || null });
      const out = await finish(res, ANON, args);
      if (out.refused) return h.redirect(res, REFUSED[out.refused] || '/join?error=unavailable');
      await afterSignIn(req, out);
      // A fresh session replaces any older one in this browser.
      const old = sessionHash(req);
      if (old) await run(ANON, (t) => store.sessionEnd(t, old));
      return h.redirect(res, saved.r || '/');
    },

    // 023: a sign-in code for this browser. Same-site POST only; within the usual sign-in rate limit. From a declined
    // region, { region } first, and nothing is made until the person says they live elsewhere (confirm=1).
    async codeStart(req, res) {
      const say = counted('code', true);
      if (!h.sameSite(req)) return json(res, 403, { error: 'Please start again from the join page.' });
      if (!codeKey) return json(res, 503, { error: 'Sign-in with a code isn\u2019t switched on here yet.' });
      const form = (await h.form(req)) || {};
      const country = region.declined(req);
      if (country && form.confirm !== '1') return say(res, 200, { region: region.countryName(country) || country });
      if (await limited('signin_ip', h.ipKey(req, config.ipKey))) return say(res, 429, { error: 'Too many tries in a short time. Please wait a few minutes.' });
      // The GitHub username this code is for (Aaron, Oct 28: option 2): only a post by that account claims it.
      const login = loginOf(form);
      if (!login) return say(res, 200, { error: LOGIN_HELP });
      // The key file's SHA-256, made in the browser (the file never leaves the device), kept if this code signs in.
      const file = fileOf(form);
      if (!file) return say(res, 200, { error: 'Choose your key file first.' });
      const code = newCode();
      const tag = c.token(32);
      await run(ANON, (t) => store.codeIssue(t, { codeHash: codeHash(code), browserHash: c.sha256hex(tag), ...fileHashes(login, file) }));
      h.addCookie(res, h.cookie(CODE_BROWSER, tag, { maxAge: CODE_MINUTES * 60 }));
      return say(res, 200, { code, expires_in: CODE_MINUTES * 60 });
    },

    // 023: asked every 2 seconds by /join.js. { waiting } until the code is posted and claimed; then (037) { claimed },
    // and the page asks for a new PIN, makes this browser's key and sends both with a signed challenge, which signs in.
    // From a declined region, { region } first: the page asks where the person lives, and asks again with confirm=1.
    async codeFinish(req, res) {
      const say = counted('code', false);
      if (!h.sameSite(req)) return json(res, 403, { error: 'Please start again from the join page.' });
      const tag = h.cookies(req)[CODE_BROWSER];
      if (!isToken(tag)) return say(res, 200, { expired: true });
      const body = (await h.form(req)) || {};
      const country = region.declined(req);
      if (country && body.confirm !== '1') return say(res, 200, { region: region.countryName(country) || country });
      if (body.pin === undefined) {
        const st = await run(ANON, (t) => store.codeStatus(t, c.sha256hex(tag)));
        if (st.status === 'waiting') return say(res, 200, { waiting: true });
        // Claimed: the person's own account says whether it has a PIN already and how many browsers, so the page can
        // offer to remove the others when the PIN is replaced (the review of 037, L2).
        if (st.status === 'claimed') return say(res, 200, { claimed: true, expires_in: st.secondsLeft, has_pin: st.hasPin, browsers: st.browsers });
        h.addCookie(res, h.clear(CODE_BROWSER));
        return say(res, 200, { expired: true });
      }
      const pin = pinOf(body);
      if (!pin) return say(res, 200, { error: PIN_HELP, pin_error: true });
      const pub = b64(body.pub, 65);
      const proof = pub && proofOf(body, pub);
      const label = labelOf(body);
      if (!proof || !label) return say(res, 200, { error: PROOF_HELP, retry: true });
      const token = c.token(32);
      const out = await run(ANON, (t) => store.codeSignInPin(t, { browserHash: c.sha256hex(tag), displayName: NEW_NAME,
        sessionHash: c.sha256hex(token), sessionDays: SESSION_DAYS, region: country || null, pin, publicKey: pub, label,
        removeOthers: body.remove_others === '1', ...proof }));
      if (out.status === 'waiting') return say(res, 200, { waiting: true });
      if (out.status === 'bad_key') return say(res, 200, { error: PROOF_HELP, retry: true });
      if (out.status === 'weak_pin') return say(res, 200, { error: WEAK_PIN, pin_error: true });
      if (out.status === 'bad_proof') return say(res, 200, { error: PROOF_HELP, retry: true });
      h.addCookie(res, h.clear(CODE_BROWSER));
      if (out.status === 'expired') return say(res, 200, { expired: true });
      if (out.status === 'region' || out.refused === 'region') {
        await countDecline(country);
        return say(res, 200, { declined: true });
      }
      if (out.refused) return say(res, 200, { refused: out.refused });
      h.addCookie(res, h.cookie(SESSION, token, { maxAge: SESSION_DAYS * 86400 }));
      if (country && config.ipKey) h.addCookie(res, h.cookie(RESIDENT, jevs.residentTag(config.ipKey, c.sha256hex(token)), { maxAge: SESSION_DAYS * 86400 }));
      await afterSignIn(req, { ...out, sessionHash: c.sha256hex(token) }, null, Boolean(country));
      const old = sessionHash(req);
      if (old) await run(ANON, (x) => store.sessionEnd(x, old));
      return say(res, 200, { signed_in: true, go: goAfter(body), key_id: out.keyId });
    },

    // 037: a one-time challenge for this browser to sign, good for 2 minutes, made for this site's own address.
    async challenge(req, res) {
      if (!h.sameSite(req)) return json(res, 403, { error: 'Please start again from the join page.' });
      if (await limited('challenge_ip', h.ipKey(req, config.ipKey))) return json(res, 429, { error: 'Too many tries in a short time. Please wait a few minutes.' });
      const ch = await run(ANON, (t) => store.challengeIssue(t, ORIGIN));
      return json(res, 200, { challenge: ch, origin: ORIGIN, expires_in: 120 });
    },

    // Lane 2, a new browser (Aaron, Oct 28; 037): the same username and key file, with no post, and the PIN. Rate
    // limited per network; the 10th wrong file for a username cancels its key file, and so does the 10th wrong PIN with
    // it (the database counts); either way the person starts again with a new code. This browser gets its key and the
    // member a notice, "New browser added". A member who has no PIN yet (an account from before 037) sets it here.
    async keyFileSignIn(req, res) {
      const say = counted('key_file', true);
      if (!h.sameSite(req)) return json(res, 403, { error: 'Please start again from the join page.' });
      if (!codeKey) return json(res, 503, { error: 'Sign-in isn\u2019t switched on here yet.' });
      const form = (await h.form(req)) || {};
      const login = loginOf(form), file = fileOf(form);
      if (!login) return say(res, 200, { error: LOGIN_HELP });
      if (!file) return say(res, 200, { error: 'Choose your key file.' });
      const pin = pinOf(form);
      if (!pin) return say(res, 200, { error: PIN_HELP, pin_error: true });
      const country = region.declined(req);
      if (country && form.confirm !== '1') return say(res, 200, { region: region.countryName(country) || country });
      if (await limited('signin_ip', h.ipKey(req, config.ipKey))) {
        return say(res, 429, { error: 'Too many tries in a short time. Please wait a few minutes.' });
      }
      if (await limited('keyfile_ip', h.netKey(req, config.ipKey))) {
        return say(res, 429, { error: 'Too many key-file sign-ins from your network this hour. Please try again within the hour; your PIN in a browser that already has a key, or a new code, still work, unless the account\u2019s sign-in is locked.' });
      }
      const pub = b64(form.pub, 65);
      const proof = pub && proofOf(form, pub);
      const label = labelOf(form);
      if (!proof || !label) return say(res, 200, { error: PROOF_HELP, retry: true });
      const token = c.token(32);
      const fh = fileHashes(login, file);
      const out = await run(ANON, (t) => store.fileSignInPin(t, { loginHash: fh.loginHash, keyHash: fh.fileKey, keyVersion: fh.keyVersion,
        loginHash2: fh.loginHash2, keyHash2: fh.fileKey2, keyVersion2: fh.keyVersion2,
        displayName: NEW_NAME, sessionHash: c.sha256hex(token), sessionDays: SESSION_DAYS, region: country || null, pin,
        pinAgain: typeof form.pin_again === 'string' ? form.pin_again : null, publicKey: pub, label, ...proof }));
      if (out.status === 'start_again') return say(res, 200, { start_again: true, error: '10 wrong PINs were tried with your key file, so it was cancelled. Please start again: get a new code, post it, and choose a key file. You\u2019ll be back in your same account.' });
      // Aaron (Nov 5): after 3 wrong key files for a username, key-file sign-in for it pauses for 10 minutes; the member is
      // told in-app. When the same failures also locked the account (053), the answer is 'locked' instead, so 'paused'
      // means only the pause: this browser's PIN (if it has a key) and a new code still work.
      if (out.status === 'paused') return say(res, 200, { paused: true, wait_seconds: out.waitSeconds, error: 'Signing in with a key file is paused for this username for ' + Math.ceil((out.waitSeconds || 600) / 60) + ' minutes, after 3 wrong key files. Try again then, or sign in with a new code.' });
      // A member from before PINs sets their first one here, typed twice (the review of 037, L3).
      if (out.status === 'confirm_pin') return say(res, 200, { confirm_pin: true, error: 'This is your first PIN. Type it again to set it.' });
      if (out.status === 'bad_key') return say(res, 200, { error: PROOF_HELP, retry: true });
      if (out.status === 'no_match') return say(res, 200, { error: 'That username and key file don\u2019t match. Check both, or get a new code.' });
      if (out.status === 'wrong_pin') return say(res, 200, { pin_error: true, tries_left: out.triesLeft, error: 'That PIN isn\u2019t right.' + (out.triesLeft ? ' ' + out.triesLeft + (out.triesLeft === 1 ? ' try is' : ' tries are') + ' left before your key file is cancelled.' : '') });
      if (out.status === 'weak_pin') return say(res, 200, { error: 'This is your first PIN. ' + WEAK_PIN, pin_error: true });
      if (out.status === 'bad_proof') return say(res, 200, { error: PROOF_HELP, retry: true });
      if (out.refused === 'region') { await countDecline(country); return say(res, 200, { declined: true }); }
      if (out.refused) return say(res, 200, { refused: out.refused });
      h.addCookie(res, h.cookie(SESSION, token, { maxAge: SESSION_DAYS * 86400 }));
      if (country && config.ipKey) h.addCookie(res, h.cookie(RESIDENT, jevs.residentTag(config.ipKey, c.sha256hex(token)), { maxAge: SESSION_DAYS * 86400 }));
      h.addCookie(res, h.clear(CODE_BROWSER)); // signed in by the key file: a code still waiting here has nothing left to do
      await afterSignIn(req, { ...out, sessionHash: c.sha256hex(token) }, null, Boolean(country));
      const old = sessionHash(req);
      if (old) await run(ANON, (x) => store.sessionEnd(x, old));
      return say(res, 200, { signed_in: true, go: goAfter(form), key_id: out.keyId });
    },

    // Lane 3 (037): this browser again, with its key and the PIN, no file. A wrong PIN counts against this browser's
    // key; the 10th cancels it ({ cancelled }), and the page offers the other two ways in.
    async browserSignIn(req, res) {
      const say = counted('browser', true);
      if (!h.sameSite(req)) return json(res, 403, { error: 'Please start again from the join page.' });
      const form = (await h.form(req)) || {};
      const keyId = isUuid(form.key_id) ? form.key_id : null;
      if (!keyId) return say(res, 200, { no_key: true });
      const pin = pinOf(form);
      if (!pin) return say(res, 200, { error: PIN_HELP, pin_error: true });
      const country = region.declined(req);
      if (country && form.confirm !== '1') return say(res, 200, { region: region.countryName(country) || country });
      if (await limited('signin_ip', h.ipKey(req, config.ipKey))) {
        return say(res, 429, { error: 'Too many tries in a short time. Please wait a few minutes.' });
      }
      // The review of 037 (M2): the site checks this browser's signature itself too, with the key's public half, before
      // the database checks it again; a key that isn't there is no_key, and the PIN is never sent on.
      const pub = await run(ANON, (t) => store.browserKeyPublic(t, keyId));
      if (!pub) return say(res, 200, { no_key: true });
      const proof = proofOf(form, pub);
      if (!proof) return say(res, 200, { error: PROOF_HELP, retry: true });
      const token = c.token(32);
      const out = await run(ANON, (t) => store.browserSignIn(t, { keyId, displayName: NEW_NAME, sessionHash: c.sha256hex(token),
        sessionDays: SESSION_DAYS, region: country || null, pin, ...proof }));
      if (out.status === 'no_key') return say(res, 200, { no_key: true });
      if (out.status === 'cancelled') return say(res, 200, { cancelled: true, error: '10 wrong PINs were tried in this browser, so its sign-in key was cancelled. Sign in with your key file and PIN, or with a new code.' });
      if (out.status === 'wrong_pin') return say(res, 200, { pin_error: true, tries_left: out.triesLeft, error: 'That PIN isn\u2019t right.' + (out.triesLeft ? ' ' + out.triesLeft + (out.triesLeft === 1 ? ' try is' : ' tries are') + ' left before this browser\u2019s key is cancelled.' : '') });
      if (out.status === 'bad_proof') return say(res, 200, { error: PROOF_HELP, retry: true });
      if (out.refused === 'region') { await countDecline(country); return say(res, 200, { declined: true }); }
      if (out.refused) return say(res, 200, { refused: out.refused });
      h.addCookie(res, h.cookie(SESSION, token, { maxAge: SESSION_DAYS * 86400 }));
      if (country && config.ipKey) h.addCookie(res, h.cookie(RESIDENT, jevs.residentTag(config.ipKey, c.sha256hex(token)), { maxAge: SESSION_DAYS * 86400 }));
      h.addCookie(res, h.clear(CODE_BROWSER));
      await afterSignIn(req, { ...out, sessionHash: c.sha256hex(token) }, null, Boolean(country));
      const old = sessionHash(req);
      if (old) await run(ANON, (x) => store.sessionEnd(x, old));
      return say(res, 200, { signed_in: true, go: goAfter(form) });
    },

    // 063, the buyer door (Aaron, Nov 11, 2026): a person who only posts and pays for work signs in with a buyer key, a
    // WebAuthn passkey their own device makes for this site, with no GitHub account. Shut while payments are off. The
    // site checks the browser's report and the signature itself, then the database checks them again and decides. From a
    // declined region nobody gets a buyer account; a buyer who lives elsewhere confirms it to sign in. /join/buyer
    // (buyer.js) sends these.
    async buyerRegister(req, res) {
      return buyerDoor(req, res, true);
    },
    async buyerSignIn(req, res) {
      return buyerDoor(req, res, false);
    },
    // 065 (Aaron, Nov 12, RK151): a signed-in buyer adds one backup passkey, from a session begun in the last 10
    // minutes. The database checks the key exactly as at sign-up, and that this is the buyer's own fresh session.
    async buyerBackup(req, res) {
      if (!h.sameSite(req)) return json(res, 403, { error: 'Please start again from the buyer page.' });
      const me = await current(req);
      if (!me) return json(res, 401, { error: 'Sign in with your passkey first, then add a backup within 10 minutes.' });
      const form = (await h.form(req, 8192)) || {};
      const cred = bytesOf(form.cred, 16, 1023), cd = bytesOf(form.cd, 50, 2048), ad = bytesOf(form.ad, 37, 4096);
      const pub = c.p256FromSpki(bytesOf(form.spki, 91, 91));
      if (!cred || !cd || !ad || !clientDataOk(cd, 'webauthn.create')) return json(res, 200, { error: BUYER_HELP, retry: true });
      if (!pub || form.alg !== '-7') return json(res, 200, { error: 'This device made a kind of passkey we don\u2019t take. Please try another device or browser.' });
      const out = await run(session.strongActorFor(me), (t) => store.buyerKeyBackup(t, { credentialId: cred, publicKey: pub, clientData: cd, authData: ad, sessionHash: sessionHash(req) }));
      const SAY = { fresh: 'For safety, sign in with your passkey again, then add the backup within 10 minutes.', full: 'Your account already has a backup passkey (2 in all).',
        taken: 'That passkey is already on an account.', not_buyer: 'Backup passkeys are for buyer accounts.', bad_proof: BUYER_HELP };
      if (out === 'ok') return json(res, 200, { added: true });
      return json(res, 200, { error: SAY[out] || BUYER_HELP });
    },

    async emailStart(req, res) {
      if (!h.sameSite(req)) return h.redirect(res, '/join?error=expired');
      if (!sendEmail) return h.redirect(res, '/join?error=email_off');
      const body = await h.form(req);
      // Bot checks (S6, PR 12). A field people never see must be empty: if a script filled it in, it is told the
      // link was sent and nothing is done or kept. And the form's sealed time stamp must be at least a second old.
      if (body && typeof body.website === 'string' && body.website !== '') return h.redirect(res, '/join?sent=1');
      const stamp = formKey && body && typeof body.ft === 'string' ? openSealed('form time', formKey, body.ft) : null;
      const age = stamp && stamp.k === 'join' && Number.isFinite(stamp.t) ? Date.now() - stamp.t : NaN;
      if (!(age >= 0 && age <= FORM_TTL_MS)) return h.redirect(res, '/join?error=expired');
      if (age < MIN_FILL_MS) return h.redirect(res, '/join?error=fast');
      let email;
      try {
        email = v.text('email', body && body.email, { max: 254, pattern: /^[^\s@]+@[^\s@]+\.[^\s@]+$/ }).toLowerCase();
      } catch { return h.redirect(res, '/join?error=email'); }
      const emailFps = c.fingerprints(keys, 'email', email);
      // From a declined region, a link goes only to an address that already has an account, and the answer is the
      // same either way, so it tells nobody whether one exists. Nothing is stored for a new address but the count.
      const country = region.declined(req);
      if (country) return regionalEmail(req, res, country, email, emailFps);
      if (await limited('email_ip', h.ipKey(req, config.ipKey)) || await limited('email_addr', emailFps[0]) || await limited('email_all', ALL)) {
        return h.redirect(res, '/join?error=slow');
      }
      // Remembers this browser, so the link can tell whether it is opened where it was asked for.
      let nonce = h.cookies(req)[EMAIL_BROWSER];
      if (!isToken(nonce)) nonce = c.token(32);
      h.addCookie(res, h.cookie(EMAIL_BROWSER, nonce, { maxAge: 20 * 60 }));
      const token = c.token(32);
      await run(ANON, async (t) => {
        await store.emailTokenIssue(t, { tokenHash: c.sha256hex(token), emailFingerprints: emailFps, browserHash: c.sha256hex(nonce), keyVersion: keys[0].version });
        // JEVs's marks for this address (J03, J05): its domain, keyed, unless everyone uses it, and whether it is a
        // throwaway service. They wait with the link and become the member's when it is used; never the address.
        for (const m of jevs.emailMarks(email, config.ipKey)) await jevs.mark(t, { kind: m.kind, keyHash: m.keyHash, token: c.sha256hex(token) });
      });
      // The link is always built from our own address, never from the request.
      const link = ORIGIN + '/auth/email/continue#t=' + token;
      try { await sendEmail(email, link); } catch { /* the reply is the same either way */ }
      // The same answer whether or not the address has an account (no enumeration).
      return h.redirect(res, '/join?sent=1');
    },

    // Shows a button; changes nothing. The token stays in the address after "#", which browsers never send, and a
    // small script (/signin.js) copies it into the form.
    async emailContinue(req, res) {
      htmlPage(res, 200, '<h1>Continue signing in</h1><p>Press the button to finish signing in to Day One Great.</p>'
        + '<form id="finish" method="post" action="/auth/email/finish"><input type="hidden" name="t" value="">'
        + '<button type="submit" class="button">Continue</button></form>'
        + '<noscript><p>This page needs JavaScript to read your link. Please turn it on, or ask for a new link from a browser that has it.</p></noscript>'
        + '<script src="/signin.js"></script>');
    },

    // A sealed time stamp for the email form (PR 12), fetched by /join.js when the page opens. It names no one.
    async formToken(req, res) {
      res.statusCode = formKey ? 200 : 503;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      res.end(JSON.stringify(formKey ? { token: c.seal(formKey, { k: 'join', t: Date.now() }) } : { error: 'Sign-in is not switched on here yet.' }));
    },

    async emailFinish(req, res) {
      if (!h.sameSite(req)) return h.redirect(res, '/join?error=expired');
      const body = await h.form(req);
      const t = body && body.t;
      if (!isToken(t)) return h.redirect(res, '/join?error=expired');
      const nonce = h.cookies(req)[EMAIL_BROWSER];
      const used = await run(ANON, (x) => store.emailTokenRedeem(x, { tokenHash: c.sha256hex(t),
        browserHash: isToken(nonce) ? c.sha256hex(nonce) : null, confirmed: body.confirm === '1' }));
      if (!used) return h.redirect(res, '/join?error=expired');
      if (used.status === 'confirm') {
        return htmlPage(res, 200, '<h1>Was this you?</h1><p>This link was asked for in a different browser or on another device. '
          + 'If you asked for it, continue. If you didn\u2019t, close this page: someone may be trying to sign you in to their account.</p>'
          + '<form method="post" action="/auth/email/finish"><input type="hidden" name="t" value="' + t + '"><input type="hidden" name="confirm" value="1">'
          + '<button type="submit" class="button">Yes, I asked for it</button></form>');
      }
      const args = { provider: 'email', fingerprints: used.emailFingerprints, keyVersion: used.keyVersion, level: 0, displayName: NEW_NAME };
      h.addCookie(res, h.clear(EMAIL_BROWSER));
      const country = region.declined(req);
      if (country) return regional(res, country, args, { et: c.sha256hex(t) });
      const out = await finish(res, ANON, args);
      if (out.refused) return h.redirect(res, REFUSED[out.refused] || '/join?error=unavailable');
      await afterSignIn(req, out, c.sha256hex(t));
      const old = sessionHash(req);
      if (old) await run(ANON, (x) => store.sessionEnd(x, old));
      return h.redirect(res, '/');
    },

    // The traveller pressed Continue: sign-in finishes, recording only that they confirmed (when, the country, the
    // member). If the account went away meanwhile, sign-in doesn't make a new one ('region').
    async regionContinue(req, res) {
      if (!h.sameSite(req)) return h.redirect(res, '/join?error=expired');
      const p = openSealed('region confirmation', regionKey, h.cookies(req)[REGION]);
      h.addCookie(res, h.clear(REGION));
      if (!p || !(p.e > Date.now()) || !p.a || !region.countryName(p.c)) return h.redirect(res, '/join?error=expired');
      // Used once, in the database too (review F6): a replayed copy of the cookie signs nobody in.
      if (!isToken(p.n) || !(await run(ANON, (t) => store.regionConfirmUse(t, c.sha256hex(p.n))))) return h.redirect(res, '/join?error=expired');
      if (p.a.linkMember) {
        // A link waiting for the traveller's confirmation (PR 15): the same session that started it, as at the callback.
        const me = await current(req);
        if (!sameSession(req, me, p.a.linkMember, p.a.linkSession)) return h.redirect(res, me ? LINK_FAILED : '/join?error=signin');
        return completeLink(req, res, me, p.a, (p.x && p.x.r) || null, p.c);
      }
      const out = await finish(res, ANON, { ...p.a, region: p.c });
      if (out.refused === 'region') return decline(res, p.c);
      if (out.refused) return h.redirect(res, REFUSED[out.refused] || '/join?error=unavailable');
      await afterSignIn(req, out, (p.x && p.x.et) || null, true);
      // A fresh session replaces any older one in this browser, as after any sign-in.
      const old = sessionHash(req);
      if (old) await run(ANON, (x) => store.sessionEnd(x, old));
      return h.redirect(res, (p.x && p.x.r) || '/');
    },

    // Cancel: the sealed cookie goes and nothing is stored.
    async regionCancel(req, res) {
      h.addCookie(res, h.clear(REGION));
      return h.redirect(res, '/');
    },

    async logout(req, res, everywhere) {
      if (!h.sameSite(req)) return h.redirect(res, '/');
      const hash = sessionHash(req);
      if (hash) {
        if (everywhere) {
          let me;
          try {
            me = await run(ANON, (t) => store.sessionResolve(t, hash, IDLE_DAYS, { strict: true }));
          } catch (e) {
            // Nothing ended and the cookie stays, so the member is told to try again rather than wrongly reassured.
            if (e && e.code === 'SESSION_BUSY') return h.redirect(res, '/account?error=busy');
            throw e;
          }
          if (me) await run({ actor: me.isAdmin ? 'admin' : 'member', memberId: me.memberId, session: hash }, (t) => store.sessionsEndAll(t));
        }
        await run(ANON, (t) => store.sessionEnd(t, hash));
      }
      h.addCookie(res, h.clear(SESSION));
      h.addCookie(res, h.clear(RESIDENT));
      // A code this browser asked for and never finished goes too, so /join (which keeps a waiting code across the
      // comment box's GitHub round trip) can't finish it for whoever uses this browser next (the review of the sign-in
      // friction PR, Low 1).
      h.addCookie(res, h.clear(CODE_BROWSER));
      return h.redirect(res, '/');
    },

    // The account page's data (PR 8): who you are, how you sign in, how many sessions are open.
    async account(req, res) {
      const who = await current(req);
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      if (!who) { res.statusCode = 401; return res.end(JSON.stringify({ signed_in: false })); }
      const a = await run(session.actorFor(who), (t) => store.account(t));
      // 037: the PIN (whether set, and when), the key file and this member's browsers; never key material.
      const m = await run(session.actorFor(who), (t) => store.signinMethods(t));
      res.statusCode = 200;
      res.end(JSON.stringify({ signed_in: true, member_id: a.memberId, display_name: a.displayName, trust_level: a.trustLevel, joined: a.joined,
        is_admin: who.isAdmin === true, sign_ins: a.signIns.map((i) => ({ id: i.id, provider: i.provider, level: i.level, verified_at: i.verifiedAt })), sessions: a.sessions,
        pin: m.pin ? { set_at: m.pin.set_at } : null, key_file: m.key_file || null,
        browsers: (m.browsers || []).map((b) => ({ id: b.id, label: b.label, added: b.created_at, used: b.used_at })),
        deletion_review: a.deletionReview ? { since: a.deletionReview.since, disables_at: a.deletionReview.disablesAt } : null }));
    },

    async rename(req, res) {
      if (!h.sameSite(req)) return h.redirect(res, '/account');
      const who = await current(req);
      if (!who) return h.redirect(res, '/join?error=signin');
      const body = await h.form(req);
      try {
        await run(session.actorFor(who), (t) => store.rename(t, body && body.name));
      } catch (e) {
        if (e instanceof v.ValidationError) return h.redirect(res, '/account?error=name');
        throw e;
      }
      return h.redirect(res, '/account?saved=name');
    },

    // F8: delete your account. A form on /account, from our own pages, signed in within the last few minutes (RK3; the
    // database decides), with the word DELETE typed in. Aaron can't delete himself here (the database refuses too).
    async deleteAccount(req, res) {
      if (!h.sameSite(req)) return h.redirect(res, '/account');
      const who = await current(req);
      if (!who) return h.redirect(res, '/join?error=signin');
      const body = await h.form(req);
      if (!body || body.confirm !== 'DELETE') return h.redirect(res, '/account?error=confirm');
      if (who.isAdmin) return h.redirect(res, '/account?error=admin');
      // Signed in within the last few minutes first (RK3), so a stolen session cookie can't even start a review.
      if (who.fresh !== true) return h.redirect(res, '/account?error=fresh');
      // JEVs checks the deletion (PR 12): low risk deletes; medium risk is confirmed by that fresh sign-in; high risk
      // (or a check that couldn't finish) deletes nothing and goes to Aaron as a deletion review (Oct 16, 2026). The
      // member is told their account was flagged; if he hasn't decided in 24 hours it is disabled, never deleted.
      const d = await run(session.strongActorFor(who),
        (t) => jevs.check(t, { action: 'account.delete', ...jevs.facts(req, config.ipKey) }));
      if (jevs.blocks(d)) return h.redirect(res, '/account?error=' + (d.effect === 'challenge' ? 'fresh' : 'review'));
      const out = await run(session.strongActorFor(who), (t) => store.deleteAccount(t));
      if (out.refused === 'fresh') return h.redirect(res, '/account?error=fresh');
      if (out.refused === 'under_review') return h.redirect(res, '/account?error=review');
      if (out.refused) return h.redirect(res, '/account?error=' + (out.refused === 'not_member' ? 'admin' : 'gone'));
      h.addCookie(res, h.clear(SESSION));
      // 060: under a legal hold the account is closed and hidden, not deleted, and the member is told so.
      return h.redirect(res, out.held ? '/join?deleted=held' : '/join?deleted=1');
    },

    // PR 15: unlink one of your sign-in methods. A form on /account, from our own pages, signed in within the last 10
    // minutes (the database decides, by its clock); never the last method. Every other session of yours ends, and you
    // get a notice. What that method's sessions did goes with it (the second review, R1): the methods they linked, the
    // agent keys they made, and the agents they let act on their own (back to drafting).
    async unlink(req, res) {
      if (!h.sameSite(req)) return h.redirect(res, '/account');
      const who = await current(req);
      if (!who) return h.redirect(res, '/join?error=signin');
      if (who.fresh !== true) return h.redirect(res, FRESH_METHOD);
      const body = await h.form(req);
      const out = await run(session.strongActorFor(who), (t) => store.unlink(t, { identity: body && body.id, sessionHash: sessionHash(req) }));
      if (out.refused === 'fresh') return h.redirect(res, FRESH_METHOD);
      if (out.refused === 'last') return h.redirect(res, '/account?error=last_method');
      if (out.refused === 'senior') return h.redirect(res, '/account?error=senior');
      if (out.refused === 'busy') return h.redirect(res, '/account?error=busy');
      if (out.refused) return h.redirect(res, '/account?error=unlink');
      return h.redirect(res, '/account?saved=unlinked');
    },

    // 037: change the PIN from a signed-in session, with the current one (or set a new one by signing in with a code). A
    // form on /account, from our own pages. The 10th wrong current PIN signs this session out.
    async pinChange(req, res) {
      if (!h.sameSite(req)) return h.redirect(res, '/account');
      const who = await current(req);
      if (!who) return h.redirect(res, '/join?error=signin');
      const body = (await h.form(req)) || {};
      if (body.next !== body.again) return h.redirect(res, '/account?error=pin_again#pin');
      const out = await run(session.actorFor(who), (t) => store.pinChange(t, { current: body.current, next: body.next }));
      if (out.status === 'ok') return h.redirect(res, '/account?saved=pin#pin');
      if (out.status === 'signed_out') { h.addCookie(res, h.clear(SESSION)); return h.redirect(res, '/join?error=pin_signed_out'); }
      if (out.status === 'wrong_pin') return h.redirect(res, '/account?error=pin_wrong&left=' + Number(out.tries_left) + '#pin');
      if (out.status === 'weak_pin') return h.redirect(res, '/account?error=pin_weak#pin');
      if (out.status === 'locked') return h.redirect(res, '/account?error=pin_locked#pin');
      return h.redirect(res, '/account?error=pin_none#pin');
    },

    // 037: remove one of your browsers, so it no longer signs in with your PIN. A form on /account.
    async browserRemove(req, res) {
      if (!h.sameSite(req)) return h.redirect(res, '/account');
      const who = await current(req);
      if (!who) return h.redirect(res, '/join?error=signin');
      const body = (await h.form(req)) || {};
      const ok = await run(session.actorFor(who), (t) => store.browserKeyRemove(t, body.id));
      return h.redirect(res, ok ? '/account?saved=browser_removed#browsers' : '/account?error=browser#browsers');
    },

    async me(req, res) {
      const who = await current(req);
      // The confirming review, S2: a resident tag made with the previous IP key is reissued with the current one on use,
      // so the member keeps their confirmation across a rotation (db/jevs.js residentRetag).
      if (who && config.ipKey) {
        const retag = jevs.residentRetag(req, config.ipKey);
        if (retag) h.addCookie(res, h.cookie(RESIDENT, retag, { maxAge: SESSION_DAYS * 86400 }));
      }
      // How many of your notices are unread, for the menu's "Account (n)" (nav.js), so the menu needs one request per
      // page and not two (the people-wayfinding review, finding 1). A count only; null if it can't be read.
      let unread = null;
      if (who) {
        try { unread = await run(session.actorFor(who), (t) => notices.unread(t)); } catch { unread = null; }
      }
      res.statusCode = 200;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      // Your own member ID is shown to you (Aaron needs it once, to make himself the administrator).
      res.end(JSON.stringify(who ? { signed_in: true, member_id: who.memberId, display_name: who.displayName, trust_level: who.trustLevel, unread } : { signed_in: false }));
    },

    current
  };
}

function htmlPage(res, status, inner) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  // Same-origin: our own form posts carry an Origin header (sameSite() needs it); nothing goes to other sites.
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('X-Robots-Tag', 'noindex');
  res.end(page(inner));
}

// The pages sign-in draws itself; everything else is on /join.
function page(inner) {
  return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
    + '<meta name="robots" content="noindex"><title>Sign in · Day One Great</title><link rel="stylesheet" href="/styles.css"></head>'
    + '<body><main class="wrap signin">' + inner + '</main></body></html>';
}

module.exports = { make, SESSION, LIMITS, MIN_FILL_MS, FORM_TTL_MS };
