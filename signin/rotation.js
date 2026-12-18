// Key rotation with an overlap (Dec 18 audit; INCIDENT-RESPONSE.md 4.2): SESSION_SECRET and IP_HASH_KEY can each be
// replaced with no one locked out. During a rotation Vercel holds two settings for a key, the new one under its usual
// name and the old one under <NAME>_PREVIOUS, with KEY_ROTATION_ENDS (a date, YYYY-MM-DD, UTC) saying when the overlap
// is meant to be over. The site signs and seals only with the current key and accepts a value made with either.
//
// Under route B the three settings come from the key broker (Vault), put there by app.site_key_rotate (migration 106),
// which a reviewed migration calls: nobody handles a key. Vercel settings of the same names still work (CHARTER.md
// §2's fallback).
//
// The previous key's window (Dec 18 review, finding 4; Aaron's to reverse, RISKS.md RK175): it is accepted only until
// KEY_ROTATION_ENDS plus 2 hours. What SESSION_SECRET seals (a sign-in's state, a form's time, a region confirmation)
// lives at most 2 hours past its making, so nothing honest needs it longer: at worst a sign-in under way starts again.
// The one exception is IP_HASH_KEY's resident tag (__Host-dog_resident, db/jevs.js), which lasts a session's 30 days:
// a tag made with the previous IP key is accepted until KEY_ROTATION_ENDS plus SESSION_DAYS, and /auth/me (every page
// asks it) quietly reissues it with the current key on its first use (the confirming review, S2), so a resident keeps
// their confirmation across the rotation. An end date more than 30 days ahead, or none, or a bad one, is not a window at all: the previous key is
// refused and the state alerts ("too_long", "no_end_date"). Every use of a previous key is counted; a late one (past
// the end date) and every refused one alert: a warning line in the function's log (at most one an hour per key and
// instance) and a count in /api/ready's "key_rotation", which the uptime monitor reads (scripts/uptime.js). This
// refuses an old key, never a person: the current key always works.
//
// With no _PREVIOUS setting (the normal state) everything works exactly as before: one key, nothing extra accepted,
// nothing reported.
//
// FINGERPRINT_KEY_1 is rotated differently (109): a new key is added (FINGERPRINT_KEY_2, then 3, up to 5), never
// swapped in under the old name, because older fingerprint keys stay by design (signin/config.js; they recognise
// accounts made under them and move them over). FINGERPRINT_ROTATION_ENDS (YYYY-MM-DD, UTC) marks the overlap, during
// which the site also sends the username and key-file hashes under the previous key (fingerprintPrevious below), until
// the end date plus 2 hours, as for the keys above. The same states are reported (fingerprintState).
//
// After a suspected leak, skip the overlap (set no _PREVIOUS): an accepted old key would let whoever has it forge what
// it sealed. People then only restart a sign-in that was under way, and a resident confirms again.
'use strict';

const ROTATING = ['SESSION_SECRET', 'IP_HASH_KEY'];
const WARN_EVERY_MS = 3600 * 1000;
const GRACE_MS = 2 * 3600 * 1000; // what a previous SESSION_SECRET sealed lives at most this long
const RESIDENT_GRACE_MS = 30 * 24 * 3600 * 1000; // the resident tag: a session's days (signin/config.js SESSION_DAYS)
const MAX_WINDOW_MS = 30 * 24 * 3600 * 1000; // an end date further ahead than this is refused, not trusted

// A base64 key of at least 32 bytes, or null (as signin/config.js reads the current keys).
const strong = (b64) => (typeof b64 === 'string' && b64 && Buffer.from(b64, 'base64').length >= 32 ? b64 : null);

// The previous value of a rotating key: present, strong, and not the same as the current one; otherwise null.
function previous(env, name) {
  const p = strong(env[name + '_PREVIOUS']);
  return p && p !== env[name] ? p : null;
}

// KEY_ROTATION_ENDS as a time (the start of that day, UTC), or null when unset or not a real date.
function endsAt(env) {
  const s = String(env.KEY_ROTATION_ENDS || '').trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) return null;
  const t = Date.parse(s + 'T00:00:00Z');
  return Number.isNaN(t) || new Date(t).toISOString().slice(0, 10) !== s ? null : t;
}

// One key's state: none (no previous key), overlap (before the end date), overdue (past it: accepted for 2 more
// hours, then refused), no_end_date and too_long (refused).
function stateOf(env, name, now = Date.now()) {
  if (!previous(env, name)) return 'none';
  const end = endsAt(env);
  if (end === null) return 'no_end_date';
  if (end - now > MAX_WINDOW_MS) return 'too_long';
  return now < end ? 'overlap' : 'overdue';
}

// Whether a value made with the previous key may still be accepted now. graceMs: how long past the end date (2 hours;
// the resident tag passes RESIDENT_GRACE_MS).
function accepts(env, name, now = Date.now(), graceMs = GRACE_MS) {
  const s = stateOf(env, name, now);
  return s === 'overlap' || (s === 'overdue' && now < endsAt(env) + graceMs);
}

// This instance's uses of previous keys since it started: during the overlap, and late (past it, or with no end date).
const counts = Object.fromEntries(ROTATING.map((k) => [k, { overlap: 0, late: 0, refused: 0 }]));
const lastWarn = {};

// Called when a value checked out only under the previous key. Never throws. Counts the use, warns when it is late or
// refused, and returns whether the value may be accepted (the caller refuses the value, never the person, when not).
function used(name, env = process.env, { now = Date.now(), log = console.warn, graceMs = GRACE_MS } = {}) {
  if (!counts[name]) return false;
  const ok = accepts(env, name, now, graceMs);
  const state = stateOf(env, name, now);
  const late = !ok || state !== 'overlap';
  counts[name][!ok ? 'refused' : late ? 'late' : 'overlap']++;
  if (late && !(lastWarn[name] && now - lastWarn[name] < WARN_EVERY_MS)) {
    lastWarn[name] = now;
    try {
      log(JSON.stringify({ alert: 'key_rotation', key: name, state, accepted: ok,
        late_uses: counts[name].late, refused_uses: counts[name].refused,
        action: ok ? 'accepted until KEY_ROTATION_ENDS plus 2 hours' : 'refused: the value was made with a key past its window; the person starts again with the current key' }));
    } catch { /* logging never stops a request */ }
  }
  return ok;
}

// What /api/ready reports (a public answer): states and counts only, never a value or the end date.
function report(env = process.env, now = Date.now()) {
  const out = {};
  for (const k of ROTATING) out[k] = { state: stateOf(env, k, now), overlap_uses: counts[k].overlap, late_uses: counts[k].late, refused_uses: counts[k].refused };
  // 109: the fingerprint key's overlap, and the newest key's number (a number, never a value).
  const v = fingerprintVersions(env);
  out.FINGERPRINT_KEY = { state: fingerprintState(env, now), current_version: v.length ? v[0] : null, keys: v.length };
  return out;
}

// Whether a report needs a person's attention: a previous key left past its end date, one with no end date, or any
// late use. The uptime monitor alerts on it; nothing is switched off.
function needsAttention(r) {
  if (!r || typeof r !== 'object') return false;
  return ROTATING.some((k) => r[k] && (['overdue', 'no_end_date', 'too_long'].includes(r[k].state) || r[k].late_uses > 0 || r[k].refused_uses > 0))
    || Boolean(r.FINGERPRINT_KEY && ['overdue', 'no_end_date', 'too_long'].includes(r.FINGERPRINT_KEY.state));
}

// ---- The fingerprint key's overlap (109) ----
// The versions of the strong FINGERPRINT_KEY_<n> settings, newest first (as signin/config.js reads them).
function fingerprintVersions(env) {
  return Object.keys(env).map((k) => k.match(/^FINGERPRINT_KEY_(\d{1,3})$/)).filter(Boolean)
    .filter((m) => strong(env[m[0]])).map((m) => Number(m[1])).filter((n) => n >= 1).sort((a, b) => b - a);
}
// none (no rotation under way: one key, or older keys with no end date, which only recognise accounts), overlap,
// overdue (past the end date: still sent for 2 hours, then not), no_end_date (an end date that isn't a real date) and
// too_long (more than 30 days ahead): the last two never send the previous key's hashes.
function fingerprintState(env, now = Date.now()) {
  if (fingerprintVersions(env).length < 2 || env.FINGERPRINT_ROTATION_ENDS === undefined || env.FINGERPRINT_ROTATION_ENDS === null) return 'none';
  const end = endsAt({ KEY_ROTATION_ENDS: env.FINGERPRINT_ROTATION_ENDS });
  if (end === null) return 'no_end_date';
  if (end - now > MAX_WINDOW_MS) return 'too_long';
  return now < end ? 'overlap' : 'overdue';
}
// The previous fingerprint key's version while its hashes are still sent, or null.
function fingerprintPrevious(env, now = Date.now()) {
  const s = fingerprintState(env, now);
  const end = endsAt({ KEY_ROTATION_ENDS: env.FINGERPRINT_ROTATION_ENDS });
  if (!(s === 'overlap' || (s === 'overdue' && now < end + GRACE_MS))) return null;
  return fingerprintVersions(env)[1];
}

// For the tests: start this instance's counts again.
function _reset() { for (const k of ROTATING) counts[k] = { overlap: 0, late: 0, refused: 0 }; for (const k of Object.keys(lastWarn)) delete lastWarn[k]; }

module.exports = { ROTATING, GRACE_MS, RESIDENT_GRACE_MS, MAX_WINDOW_MS, previous, endsAt, stateOf, accepts, used, report, needsAttention,
  fingerprintVersions, fingerprintState, fingerprintPrevious, _reset };
