// Key rotation with an overlap (Dec 18 audit; INCIDENT-RESPONSE.md 4.2): SESSION_SECRET and IP_HASH_KEY can each be
// replaced with no one locked out. During a rotation Vercel holds two settings for a key, the new one under its usual
// name and the old one under <NAME>_PREVIOUS, with KEY_ROTATION_ENDS (a date, YYYY-MM-DD, UTC) saying when the overlap
// is meant to be over. The site signs and seals only with the current key and accepts a value made with either.
// Past the end date, or with no valid end date, every use of a previous key is still accepted and only alerts: a
// warning line in the function's log (at most one an hour per key and instance) and a count in /api/ready's
// "key_rotation", which the uptime monitor reads (scripts/uptime.js). Nothing here ever refuses anyone.
//
// The settings are Aaron's, set in Vercel. With no _PREVIOUS setting (the normal state, and the state on the day this
// ships) everything works exactly as before: one key, nothing extra accepted, nothing reported.
//
// FINGERPRINT_KEY_1 is not rotated this way: older fingerprint keys stay by design (FINGERPRINT_KEY_2, 3, ... are
// added, signin/config.js), and key 1 is also the code sign-in and JEVs gate key (RISKS.md RK88). /api/ready only
// reports how many fingerprint keys are configured. INCIDENT-RESPONSE.md 4.2 says what rotating key 1 still needs.
'use strict';

const ROTATING = ['SESSION_SECRET', 'IP_HASH_KEY'];
const WARN_EVERY_MS = 3600 * 1000;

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

// One key's state: none (no previous key), overlap (before the end date), overdue (past it), no_end_date.
function stateOf(env, name, now = Date.now()) {
  if (!previous(env, name)) return 'none';
  const end = endsAt(env);
  if (end === null) return 'no_end_date';
  return now < end ? 'overlap' : 'overdue';
}

// This instance's uses of previous keys since it started: during the overlap, and late (past it, or with no end date).
const counts = Object.fromEntries(ROTATING.map((k) => [k, { overlap: 0, late: 0 }]));
const lastWarn = {};

// Called when a value checked out only under the previous key. Never throws, never refuses: it counts, and warns
// past the end date. Returns whether the use was late.
function used(name, env = process.env, { now = Date.now(), log = console.warn } = {}) {
  if (!counts[name]) return false;
  const end = endsAt(env);
  const late = end === null || now >= end;
  counts[name][late ? 'late' : 'overlap']++;
  if (late && !(lastWarn[name] && now - lastWarn[name] < WARN_EVERY_MS)) {
    lastWarn[name] = now;
    try {
      log(JSON.stringify({ alert: 'key_rotation', key: name, why: end === null ? 'previous key used, and KEY_ROTATION_ENDS is not set' : 'previous key used after KEY_ROTATION_ENDS',
        late_uses: counts[name].late, action: 'accepted; remove ' + name + '_PREVIOUS in Vercel once nothing uses it' }));
    } catch { /* logging never stops a request */ }
  }
  return late;
}

// What /api/ready reports: states and counts, never a value.
function report(env = process.env, now = Date.now()) {
  const out = {};
  for (const k of ROTATING) out[k] = { state: stateOf(env, k, now), overlap_uses: counts[k].overlap, late_uses: counts[k].late };
  out.fingerprint_keys = Object.keys(env).filter((k) => /^FINGERPRINT_KEY_\d{1,3}$/.test(k) && env[k]).length;
  out.ends = endsAt(env) === null ? null : new Date(endsAt(env)).toISOString().slice(0, 10);
  return out;
}

// Whether a report needs a person's attention: a previous key left past its end date, one with no end date, or any
// late use. The uptime monitor alerts on it; nothing is switched off.
function needsAttention(r) {
  if (!r || typeof r !== 'object') return false;
  return ROTATING.some((k) => r[k] && (['overdue', 'no_end_date'].includes(r[k].state) || r[k].late_uses > 0));
}

// For the tests: start this instance's counts again.
function _reset() { for (const k of ROTATING) counts[k] = { overlap: 0, late: 0 }; for (const k of Object.keys(lastWarn)) delete lastWarn[k]; }

module.exports = { ROTATING, previous, endsAt, stateOf, used, report, needsAttention, _reset };
