// The site's outbound allowlist (guardrails round 2; Aaron, Oct 30: "lets build out your approach and run the loop on
// it"; the approach: hold one action, alert, never lock out). Every request the site's own functions send with fetch is
// checked against the hosts the site needs. A host on the list passes as before. A host off it is still sent (a check
// alerts, it never blocks: Aaron, Oct 23, "A denial of service against our selves is not the goal"), and is counted,
// written to the function's log as a warning (at most once an hour for each host and instance), and reported in
// /api/ready's "outbound", which the uptime monitor reads (scripts/uptime.js, "Outbound allowlist").
//
// The hosts, and why each is needed:
//   dayonegreat.com                    the site itself (the Wall's address list, workjobs' wall_edge)
//   api.github.com, github.com,        GitHub: the facts jobs, sign-in's token exchange, YARA Forge's releases
//   raw.githubusercontent.com
//   ai-gateway.vercel.sh               the model calls (Second and Third Look, the reviewers)
//   oidc.vercel.com                    Vercel's identity token keys (db/sitekeys.js, the identity token check)
//   nksagchwpyljvjiwolmp.supabase.co   our Supabase project: the key broker, the component functions, dog-pay
//   api.osv.dev                        the dependency check (db/workjobs.js osvFlags)
//   vercel.com                         Vercel's Blob API: the audit log's private copy (oversight/auditcopy.js, 108 AL13)
//   webrisk.googleapis.com             Google Web Risk's Lookup API, the links in posts and work (wiki/webrisk.js, 123)
//   api.abuseipdb.com                  AbuseIPDB's blacklist, once a day into the security wiki (wiki/sync.js, 123)
//   services.nvd.nist.gov, www.cisa.gov, feodotracker.abuse.ch, www.spamhaus.org, hole.cert.pl, data.phishtank.com,
//   rules.emergingthreats.net, cinsscore.com, urlhaus-api.abuse.ch, threatfox-api.abuse.ch, mb-api.abuse.ch
//                                      the security wiki's other sources (wiki/sync.js; 123: they raised off-list alerts
//                                      on every run; test/threat-services.test.js keeps this list in step with sync.js)
//   and the hosts of SIEM_URL and MODEL_BACKUP_URL, when Aaron sets them (https only).
// Left off on purpose: Amazon's email and notification hosts (email is off, Aaron Oct 30: the outbound allowlist leaves
// Amazon's email host off) and X's (X sign-in is off): used, they still work, and they alert.
//
// Not seen here, by design: a member's own link that Third Look reads (thirdlook/page.js), which goes out through its
// own connection to whatever public address the member gave (never a private one); it is the member's action, never
// blocked, and its host is the member's choice, so it isn't on any list.
'use strict';

const HOSTS = ['dayonegreat.com', 'api.github.com', 'github.com', 'raw.githubusercontent.com', 'ai-gateway.vercel.sh', 'oidc.vercel.com',
  'nksagchwpyljvjiwolmp.supabase.co', 'api.osv.dev', 'vercel.com', 'webrisk.googleapis.com', 'api.abuseipdb.com',
  'services.nvd.nist.gov', 'www.cisa.gov', 'feodotracker.abuse.ch', 'www.spamhaus.org', 'hole.cert.pl', 'data.phishtank.com', 'rules.emergingthreats.net',
  'cinsscore.com', 'urlhaus-api.abuse.ch', 'threatfox-api.abuse.ch', 'mb-api.abuse.ch'];
const SETTINGS = ['SIEM_URL', 'MODEL_BACKUP_URL'];
const WARN_EVERY_MS = 3600 * 1000;
const MAX_NAMES = 20;

const state = { on: 0, off: 0, hosts: new Map(), warned: new Map() };

// The host a fetch is sent to, lower case, or null when it isn't an http(s) address.
function hostOf(input) {
  try {
    const raw = typeof input === 'string' ? input : input && typeof input.href === 'string' ? input.href : input && typeof input.url === 'string' ? input.url : null;
    if (!raw) return null;
    const u = new URL(raw);
    return u.protocol === 'https:' || u.protocol === 'http:' ? u.hostname.toLowerCase() : null;
  } catch {
    return null;
  }
}

// The list, with the hosts of the two settings Aaron may set.
function allowed(env = process.env) {
  const out = new Set(HOSTS);
  for (const k of SETTINGS) {
    try { const u = new URL(String(env[k] || '')); if (u.protocol === 'https:') out.add(u.hostname.toLowerCase()); } catch { /* unset or not an address */ }
  }
  return out;
}

// Counts one request; never throws, never changes the request.
function note(input, { env = process.env, log = console.warn, now = Date.now() } = {}) {
  try {
    const host = hostOf(input);
    if (host === null) return true;
    if (allowed(env).has(host)) { state.on++; return true; }
    state.off++;
    if (state.hosts.has(host) || state.hosts.size < MAX_NAMES) state.hosts.set(host, (state.hosts.get(host) || 0) + 1);
    const last = state.warned.get(host);
    if (!last || now - last >= WARN_EVERY_MS) {
      state.warned.set(host, now);
      log(JSON.stringify({ alert: 'outbound_off_list', host, off_list_requests: state.off, action: 'sent anyway: the allowlist alerts and never blocks' }));
    }
    return false;
  } catch {
    return true;
  }
}

// Wraps the global fetch once per instance. Every caller that uses fetch, globalThis.fetch or a default of either goes
// through it, since those are read when each request is made.
function install(g = globalThis) {
  if (typeof g.fetch !== 'function' || g.fetch.dogOutbound) return;
  const orig = g.fetch;
  const wrapped = function fetch(input, init) {
    note(input);
    return orig.call(this, input, init);
  };
  wrapped.dogOutbound = true;
  g.fetch = wrapped;
}

// What /api/ready reports: counts and host names only, never a path, a query or a header.
function report() {
  return { on_list: state.on, off_list: state.off, off_list_hosts: [...state.hosts.keys()].sort() };
}

function _reset() { state.on = 0; state.off = 0; state.hosts.clear(); state.warned.clear(); }

install();

module.exports = { HOSTS, hostOf, allowed, note, install, report, _reset };
