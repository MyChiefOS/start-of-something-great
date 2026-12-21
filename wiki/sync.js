// The security wiki's twice-daily sync (074; Aaron, Nov 24). Called from the site's timer (/api/cron, every minute):
// asks the database whether a run is due (twice a day), and if so reads NVD's CVEs changed in the last 3 days (one
// request, no key, within NVD's public limit; CISA's KEV listing is marked on each CVE by NVD), adds the pinned
// reference lists (wiki/reference.json: MITRE CWE Top 25, OWASP API Security Top 10, OWASP ASVS 5.0), and records one
// new version. Option (a) only: from NVD it keeps structured fields, and the exact npm package versions a CVE names
// (a CPE whose target software is node.js and whose version is exact). Text from a feed is data, never instructions,
// and is never run or shown to a model here. Free: public feeds, no paid calls.
'use strict';

const REFERENCE = require('./reference.json');
const NVD = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const { KEV_URL: KEV } = require('../scripts/kev'); // pinned in one place (the KEV check's own test)
const DAY = 86400000;
// 082: threat feeds for the Wall. Feodo Tracker needs no account (CC0). URLhaus, ThreatFox and MalwareBazaar need an
// abuse.ch key and may need a paid license for commercial use, so they run only when the site has ABUSECH_AUTH_KEY
// (Aaron's call; the key is set in Vercel by him, never seen here).
const FEODO = 'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json';
// 083: Spamhaus DROP, hijacked and criminal ranges. Free for any use with credit to The Spamhaus Project (shown on
// /checks); its terms ask for at most one download a day, so it is read on the run before noon UTC and carried over
// from the active version on the other.
const SPAMHAUS = 'https://www.spamhaus.org/drop/drop_v4.json';
// 087: the IPv6 list, same source and terms (the simulation found IPv6 threat ranges never reached the firewall).
const SPAMHAUS6 = 'https://www.spamhaus.org/drop/drop_v6.json';
// 086 (Aaron, Nov 26: "Lets implement your recommendations"): free sources, no account, commercial use allowed.
const CERTPL = 'https://hole.cert.pl/domains/v2/domains.txt'; // CERT Polska: "may be used by any user for any purpose"
const PHISHTANK = 'https://data.phishtank.com/data/online-valid.csv.gz'; // Cisco Talos: commercial use OK (FAQ); once a day
// Proofpoint ET Open, BSD. Scores only (086 review: many are cloud addresses that get reassigned). Its emerging-Block-IPs
// file is not used: it carries DShield ranges under CC BY-NC-SA (non-commercial), and the rest is Spamhaus DROP.
const ET_COMPROMISED = 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt';
const CINS = 'https://cinsscore.com/list/ci-badguys.txt'; // CINS Army: "use in any way you see fit"; scores only (W28b)
const ESET_TREE = 'https://api.github.com/repos/eset/malware-ioc/git/trees/master?recursive=1'; // ESET: BSD-2-Clause; once a day
const ESET_RAW = 'https://raw.githubusercontent.com/eset/malware-ioc/master/';
const CIDR = /^((25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\/([89]|[12][0-9]|3[0-2])$/;
const URLHAUS = 'https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/';
const THREATFOX = 'https://threatfox-api.abuse.ch/api/v1/';
const MALWAREBAZAAR = 'https://mb-api.abuse.ch/api/v1/';
// 123 (Aaron, Dec 20: "Go set the free ones up: Google Web Risk, and AbuseIPDB"): AbuseIPDB's blacklist, read only when
// the site has ABUSEIPDB_API_KEY (Aaron sets it in Vercel; never seen, printed or logged here). Its free plan allows 5
// blacklist calls a day and 10,000 addresses, and ignores confidenceMinimum (the list is then the score-100 one; the
// parameter is still sent, and validated by AbuseIPDB). Read once a day like Spamhaus (before noon UTC, or on the first
// run whose active version holds none of it): at most 2 calls a day, under the 5. IPv4 only: the wiki's addresses are
// IPv4, and its IPv6 entries are ranges, which a single listed address isn't. Stored as ip indicators, scores only, like
// CINS Army and Emerging Threats (addresses get reassigned; nobody is locked out by one): W28b in text, W38b at the door.
const ABUSEIPDB = 'https://api.abuseipdb.com/api/v2/blacklist?confidenceMinimum=90&limit=10000&ipVersion=4';
const ABUSEIPDB_MAX = 10000;
// 087: an IPv6 range's shape (hex, colons, a prefix length); the database checks it's a real network and drops any
// it may never block.
const CIDR6 = /^[0-9a-f:]{2,39}\/(19|[2-5][0-9]|6[0-4])$/;
const IP = /^((25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])$/;
const DOMAIN = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
const URL_RE = /^https?:\/\/[^\s"'<>]+$/;
const SHA = /^[0-9a-f]{64}$/;
const INJECTION = /^[!-~]([ -~]*[!-~])?$/; // printable ASCII, matched as a literal phrase (never a pattern)
const REF = /^[A-Za-z0-9 ._:/-]*$/;

const SEVERITY = { LOW: 'low', MEDIUM: 'medium', HIGH: 'high', CRITICAL: 'critical' };
const CVE = /^CVE-[0-9]{4}-[0-9]{4,7}$/;
const CWE = /^CWE-[0-9]{1,5}$/;
const NAME = /^(@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/;
const VERSION = /^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$/;

// One CVE from NVD's answer to the wiki's fields, or null if it doesn't fit.
function entryOf(item) {
  const c = item && item.cve;
  if (!c || !CVE.test(String(c.id))) return null;
  const en = (c.descriptions || []).find((d) => d.lang === 'en');
  const m = c.metrics || {};
  const metric = [...(m.cvssMetricV40 || []), ...(m.cvssMetricV31 || []), ...(m.cvssMetricV30 || [])][0];
  const sev = metric && SEVERITY[String((metric.cvssData && metric.cvssData.baseSeverity) || metric.baseSeverity || '').toUpperCase()];
  const cwe = (c.weaknesses || []).flatMap((w) => (w.description || []).map((d) => d.value)).find((v) => CWE.test(String(v)));
  const published = /^[0-9]{4}-[0-9]{2}-[0-9]{2}/.exec(String(c.published || ''));
  return { source: 'nvd', ident: c.id, title: String(en ? en.value : c.id).replace(/\s+/g, ' ').slice(0, 300) || c.id,
    severity: sev || null, cwe: cwe || null, kev: Boolean(c.cisaExploitAdd), published: published ? published[0] : null };
}

// The exact npm package versions one CVE names (cpe:2.3:a:<vendor>:<product>:<version>:...:node.js:...).
function packagesOf(item) {
  const c = item && item.cve;
  if (!c || !CVE.test(String(c.id))) return [];
  const out = [];
  for (const conf of c.configurations || []) for (const node of conf.nodes || []) for (const m of node.cpeMatch || []) {
    if (!m.vulnerable) continue;
    const p = String(m.criteria || '').split(':');
    if (p.length < 13 || p[2] !== 'a' || p[10] !== 'node.js') continue;
    const name = p[4].toLowerCase().replace(/\\/g, '');
    const version = p[5];
    if (NAME.test(name) && name.length <= 214 && VERSION.test(version)) out.push({ ecosystem: 'npm', name, version, advisory: c.id });
  }
  return out;
}

// Hosts many people share: a phishing link there names the platform's page, not the attacker (086 review).
const SHARED = ['google.com', 'googleusercontent.com', 'goo.gl', 'g.page', 'live.com', 'microsoft.com', 'microsoftonline.com', 'office.com', 'office365.com',
  'outlook.com', 'sharepoint.com', 'onedrive.com', '1drv.ms', 'bing.com', 'dropbox.com', 'box.com', 'linkedin.com', 'lnkd.in', 'facebook.com', 'fb.me',
  'instagram.com', 'twitter.com', 'x.com', 't.co', 'apple.com', 'icloud.com', 'amazon.com', 'amazonaws.com', 'yahoo.com', 'booking.com', 'paypal.com',
  'github.com', 'githubusercontent.com', 'gitlab.com', 'bit.ly', 'tinyurl.com', 'is.gd', 'ow.ly', 'rb.gy', 'cutt.ly', 'wix.com', 'wixsite.com', 'weebly.com',
  'webflow.io', 'netlify.app', 'vercel.app', 'pages.dev', 'workers.dev', 'firebaseapp.com', 'web.app', 'blogspot.com', 'wordpress.com', 'square.site',
  'notion.site', 'canva.com', 'forms.gle', 'docs.google.com', 'sites.google.com', 'cloudfront.net', 'azurewebsites.net', 'herokuapp.com', 'glitch.me', 'repl.co'];
function sharedHost(url) {
  let h = String(url).toLowerCase();
  const p = h.indexOf('://'); if (p !== -1) h = h.slice(p + 3);
  for (const c of ['/', '?', '#', ':']) { const i = h.indexOf(c); if (i !== -1) h = h.slice(0, i); }
  const at = h.lastIndexOf('@'); if (at !== -1) h = h.slice(at + 1);
  return SHARED.some((d) => h === d || h.endsWith('.' + d));
}

function isNetwork(cidr) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(String(cidr));
  if (!m) return false;
  const n = Number(m[5]);
  if (n > 32 || m.slice(1, 5).some((x) => Number(x) > 255)) return false;
  const a = ((Number(m[1]) << 24) >>> 0) + (Number(m[2]) << 16) + (Number(m[3]) << 8) + Number(m[4]);
  const mask = n === 0 ? 0 : (~0 << (32 - n)) >>> 0;
  return ((a & mask) >>> 0) === a;
}

// One indicator to the wiki's fields, or null if it doesn't fit (a feed is data: anything odd is dropped).
function indicatorOf(kind, value, source, ref) {
  let v = String(value == null ? '' : value).trim();
  if (kind !== 'url') v = v.toLowerCase();
  if (kind === 'injection' || kind === 'injection_flag') v = v.replace(/\s+/g, ' ');
  const ok = { ip: IP, cidr: CIDR, cidr6: CIDR6, domain: DOMAIN, url: URL_RE, sha256: SHA, injection: INJECTION, injection_flag: INJECTION }[kind];
  if (!ok || v.length < 6 || v.length > (kind.startsWith('injection') ? 120 : kind === 'domain' ? 253 : 500) || !ok.test(v)) return null;
  const r = String(ref == null ? '' : ref).replace(/[^A-Za-z0-9 ._:/-]/g, '').slice(0, 60);
  return { kind, value: v, source, ref: REF.test(r) ? r : '' };
}

// The threat feeds. Each one that fails is skipped (and counted as 0); the others still record.
async function feeds({ fetchImpl = fetch, key = process.env.ABUSECH_AUTH_KEY, abuseipdbKey = process.env.ABUSEIPDB_API_KEY, now = Date.now, deadline: until, held = null } = {}) {
  // Nov 26 (Vercel's limit, checked): the timer's function may run 300 s at most, and the reviewers run after the wiki
  // in the same call. So the feeds share one deadline: each download's timeout is cut to the time left, and a feed with
  // no time left is carried over from the last version like any failed feed (never a half-written wiki).
  const deadline = until || now() + FEEDS_BUDGET_MS;
  const budget = (ms) => { const left = deadline - now(); if (left < 1000) throw new Error('out of time'); return AbortSignal.timeout(Math.min(ms, left)); };
  const out = [];
  const newest = {};
  const counts = { feodo: 0, spamhaus: 0, certpl: 0, phishtank: 0, et: 0, cins: 0, eset: 0, urlhaus: 0, threatfox: 0, malwarebazaar: 0, keyed_sources: key ? 'on' : 'off',
    abuseipdb: abuseipdbKey ? 0 : 'off' };
  const carry = [];
  const groups = {};
  // 082 review: each feed's answer is capped at 8 MB before it is parsed, and each feed at a fixed count, so the whole
  // run stays well under the database's 16 MB limit (an oversized feed is skipped; the CVEs still record).
  const get = async (url, init) => {
    const r = await fetchImpl(url, Object.assign({ signal: budget(20000) }, init));
    if (r.status !== 200) throw new Error(url + ' ' + r.status);
    const body = typeof r.text === 'function' ? await r.text() : JSON.stringify(await r.json());
    if (body.length > 8000000) throw new Error(url + ' too large');
    return JSON.parse(body);
  };
  const add = (name, x) => { if (x) { out.push(x); counts[name]++; } };
  // 086: large lists go in groups (kind, source, values), which keeps the run small.
  const group = (name, kind, value) => {
    const x = indicatorOf(kind, value, name, '');
    if (!x) return;
    const k = kind + '|' + name;
    (groups[k] = groups[k] || { kind, source: name, values: [] }).values.push(x.value);
    counts[name]++;
  };
  const text = async (url, max) => {
    const r = await fetchImpl(url, { signal: budget(30000), headers: { 'user-agent': 'dayonegreat-security-wiki' } });
    if (r.status !== 200) throw new Error(url + ' ' + r.status);
    const t = await r.text();
    if (t.length > max) throw new Error(url + ' too large');
    return t;
  };
  const lines = (t, n) => t.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#')).slice(0, n);
  // Once-a-day feeds (PhishTank, ESET, Spamhaus) are read before noon UTC; 093 (Agent C's finding, Nov 26): also on any
  // run when the active version holds none of that feed yet, so a new feed doesn't wait up to a day for its first read.
  const morning = new Date(now()).getUTCHours() < 12;
  const due = (name) => morning || (Array.isArray(held) && !held.includes(name));
  const daily = due('phishtank') || due('eset');
  // A list that can't be read this run keeps its last copy (carried over), so an outage never empties it (086 review).
  try { for (const d of lines(await text(CERTPL, 8000000), 160000)) group('certpl', 'domain', d); } catch { carry.push('certpl'); }
  try { for (const a of lines(await text(ET_COMPROMISED, 1000000), 10000)) group('et', 'ip', a); } catch { carry.push('et'); }
  try { for (const a of lines(await text(CINS, 2000000), 20000)) group('cins', 'ip', a); } catch { carry.push('cins'); }
  if (daily) {
    try {
      const r = await fetchImpl(PHISHTANK, { signal: budget(30000), headers: { 'user-agent': 'phishtank/dayonegreat' } });
      if (r.status !== 200) throw new Error('phishtank ' + r.status);
      const gz = Buffer.from(await r.arrayBuffer());
      if (gz.length > 8000000) throw new Error('phishtank too large');
      const csv = require('zlib').gunzipSync(gz, { maxOutputLength: 40000000 }).toString('utf8');
      // phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target: the URL is the second
      // field; a URL with a comma is quoted, and is skipped (rare).
      for (const line of csv.split('\n').slice(1, 80001)) {
        const a = line.indexOf(','); const b = line.indexOf(',', a + 1);
        if (a < 0 || b < 0 || line[a + 1] === '"') continue;
        const u = line.slice(a + 1, b);
        // 086 review: a phishing link on a big shared platform (Google's redirect page, Dropbox's login, a link
        // shortener) would collapse to that platform's ordinary page and block honest links: such links are left out.
        if (!sharedHost(u)) group('phishtank', 'url', u);
      }
    } catch { carry.push('phishtank'); }
    try {
      const r = await fetchImpl(ESET_TREE, { signal: budget(20000), headers: { accept: 'application/vnd.github+json', 'user-agent': 'dayonegreat-security-wiki' } });
      if (r.status !== 200) throw new Error('eset ' + r.status);
      const tree = await r.json();
      const paths = (tree && Array.isArray(tree.tree) ? tree.tree : []).map((x) => x && x.path).filter((x) => typeof x === 'string' && x.endsWith('.sha256') && !x.includes('..')).slice(0, 300);
      // Ten at a time (Nov 26): up to 300 small files, one after another, could take most of the function's 300 s.
      for (let i = 0; i < paths.length; i += 10) {
        const got = await Promise.all(paths.slice(i, i + 10).map((pth) => text(ESET_RAW + pth.split('/').map(encodeURIComponent).join('/'), 2000000).catch(() => null)));
        for (const t of got) if (t) for (const l of lines(t, 20000)) group('eset', 'sha256', l.split(/\s/)[0]);
      }
      if (!counts.eset) carry.push('eset');
    } catch { carry.push('eset'); }
  } else carry.push('phishtank', 'eset');
  try {
    const list = await get(FEODO, { headers: { accept: 'application/json' } });
    for (const it of (Array.isArray(list) ? list : []).slice(0, 5000)) {
      add('feodo', indicatorOf('ip', it && it.ip_address, 'feodo', it && it.malware));
      // 088: the feed's own newest date, so the wiki's health check sees a feed that stopped updating (Feodo's
      // newest entry has been March 4 since then) even when it still answers.
      const d = String((it && (it.last_online || it.first_seen)) || '').slice(0, 10);
      if (/^\d{4}-\d{2}-\d{2}$/.test(d) && (!newest.feodo || d > newest.feodo)) newest.feodo = d;
    }
  } catch { /* skipped this run */ }
  if (due('spamhaus')) {
    try {
      const r = await fetchImpl(SPAMHAUS, { headers: { accept: 'application/x-ndjson' }, signal: budget(20000) });
      if (r.status !== 200) throw new Error('spamhaus ' + r.status);
      const text = await r.text();
      if (text.length > 2000000) throw new Error('spamhaus too large');
      for (const line of text.split('\n').slice(0, 5000)) {
        let o; try { o = JSON.parse(line); } catch { continue; }
        // Only a true network (no host bits set): 1.2.3.4/8 would be refused by the database and lose the whole run.
        if (o && o.cidr && isNetwork(o.cidr)) add('spamhaus', indicatorOf('cidr', o.cidr, 'spamhaus', o.sblid));
      }
      const r6 = await fetchImpl(SPAMHAUS6, { headers: { accept: 'application/x-ndjson' }, signal: budget(20000) });
      if (r6.status !== 200) throw new Error('spamhaus v6 ' + r6.status);
      const text6 = await r6.text();
      if (text6.length > 2000000) throw new Error('spamhaus v6 too large');
      for (const line of text6.split('\n').slice(0, 5000)) {
        let o; try { o = JSON.parse(line); } catch { continue; }
        if (o && o.cidr) add('spamhaus', indicatorOf('cidr6', o.cidr, 'spamhaus', o.sblid));
      }
    } catch { carry.push('spamhaus'); }
  } else carry.push('spamhaus');
  // 123: AbuseIPDB, once a day, only with its key. Without the key it reports 'off' and nothing is read or carried (a
  // removed key empties it on the next version). A failure (an error, a 429 past the daily limit, a timeout) keeps the
  // last copy, like every other list. The key goes in AbuseIPDB's Key header, never in the address.
  if (abuseipdbKey) {
    if (due('abuseipdb')) {
      try {
        const r = await fetchImpl(ABUSEIPDB, { signal: budget(30000), headers: { Key: abuseipdbKey, accept: 'application/json', 'user-agent': 'dayonegreat-security-wiki' } });
        if (r.status !== 200) throw new Error('abuseipdb ' + r.status);
        const t = await r.text();
        if (t.length > 4000000) throw new Error('abuseipdb too large');
        const b = JSON.parse(t);
        const list = b && Array.isArray(b.data) ? b.data : null;
        if (!list) throw new Error('abuseipdb no data');
        for (const it of list.slice(0, ABUSEIPDB_MAX)) group('abuseipdb', 'ip', it && it.ipAddress);
        if (!counts.abuseipdb) carry.push('abuseipdb');
      } catch { counts.abuseipdb = 0; carry.push('abuseipdb'); }
    } else carry.push('abuseipdb');
  }
  if (key) {
    const headers = { 'Auth-Key': key, accept: 'application/json' };
    try {
      const b = await get(URLHAUS, { headers });
      for (const u of (b && Array.isArray(b.urls) ? b.urls : []).slice(0, 20000)) if (u && u.url_status !== 'offline') add('urlhaus', indicatorOf('url', u.url, 'urlhaus', u.threat));
    } catch { /* skipped */ }
    try {
      const b = await get(THREATFOX, { method: 'POST', headers: Object.assign({ 'content-type': 'application/json' }, headers), body: JSON.stringify({ query: 'get_iocs', days: 3 }) });
      for (const i of (b && Array.isArray(b.data) ? b.data : []).slice(0, 30000)) {
        const t = String(i && i.ioc_type);
        const kind = t === 'domain' ? 'domain' : t === 'url' ? 'url' : t === 'ip:port' ? 'ip' : t === 'sha256_hash' ? 'sha256' : null;
        const v = kind === 'ip' ? String(i.ioc).split(':')[0] : i && i.ioc;
        if (kind) add('threatfox', indicatorOf(kind, v, 'threatfox', i.malware_printable));
      }
    } catch { /* skipped */ }
    try {
      const b = await get(MALWAREBAZAAR, { method: 'POST', headers: Object.assign({ 'content-type': 'application/x-www-form-urlencoded' }, headers), body: 'query=get_recent&selector=time' });
      for (const m of (b && Array.isArray(b.data) ? b.data : []).slice(0, 10000)) add('malwarebazaar', indicatorOf('sha256', m && m.sha256_hash, 'malwarebazaar', m && m.signature));
    } catch { /* skipped */ }
  }
  return { indicators: out, groups: Object.values(groups), counts, carry, newest };
}

// Reads NVD and builds one run's payload. fetchImpl and now for tests.
async function gather({ fetchImpl = fetch, now = Date.now, key, abuseipdbKey, nvdKey: nvdKeyOpt, pause = (ms) => new Promise((ok) => setTimeout(ok, ms)), deadline = now() + GATHER_BUDGET_MS, held = null } = {}) {
  const budget = (ms) => { const left = deadline - now(); if (left < 1000) throw new Error('out of time'); return AbortSignal.timeout(Math.min(ms, left)); };
  const end = new Date(now());
  const start = new Date(end.getTime() - 3 * DAY);
  // The offset's plus sign must be encoded: a bare + in a query reads as a space, and NVD answers 404 (found Nov 25: the
  // live wiki had never recorded a version because of it).
  const iso = (d) => encodeURIComponent(d.toISOString().replace('Z', '+00:00'));
  // NVD's limits (developer docs, Nov 25): 2,000 results a page, paged by startIndex up to totalResults; 5 requests in 30
  // seconds without a key, 50 with one (header apiKey). A 3-day window held 5,307 CVEs on Nov 25, so one page missed most
  // of them: read every page, 6.5 s apart without a key (1 s with one), at most 4 pages (8,000 CVEs, about 20 seconds).
  const nvdKey = nvdKeyOpt === undefined ? process.env.NVD_API_KEY : nvdKeyOpt;
  const headers = Object.assign({ accept: 'application/json' }, nvdKey ? { apiKey: nvdKey } : {});
  const items = [];
  for (let page = 0, startIndex = 0; page < 4; page++) {
    if (page > 0) await pause(nvdKey ? 1000 : 6500);
    const url = NVD + '?lastModStartDate=' + iso(start) + '&lastModEndDate=' + iso(end) + '&resultsPerPage=2000&startIndex=' + startIndex;
    const r = await fetchImpl(url, { headers, signal: budget(20000) });
    if (r.status !== 200) { if (page === 0) throw new Error('nvd ' + r.status); break; }
    const body = await r.json();
    const got = Array.isArray(body && body.vulnerabilities) ? body.vulnerabilities.slice(0, 2000) : [];
    items.push(...got);
    startIndex += got.length;
    if (!got.length || startIndex >= Number(body.totalResults || 0)) break;
  }
  const entries = [];
  const packages = [];
  for (const it of items) {
    const e = entryOf(it);
    if (e) entries.push(e);
    packages.push(...packagesOf(it));
  }
  // CISA's full Known Exploited Vulnerabilities catalog (public, no key): every listed CVE is kept, not only those NVD
  // changed in the window. One failing read skips it this run.
  try {
    const r = await fetchImpl(KEV, { headers: { accept: 'application/json' }, signal: budget(20000) });
    if (r.status === 200) {
      const body = await r.json();
      const have = new Map(entries.map((e) => [e.ident, e]));
      for (const v of (body && Array.isArray(body.vulnerabilities) ? body.vulnerabilities : []).slice(0, 5000)) {
        const id = String(v && v.cveID);
        if (!CVE.test(id)) continue;
        if (have.has(id)) { have.get(id).kev = true; continue; }
        const cwe = (Array.isArray(v.cwes) ? v.cwes : []).find((c) => CWE.test(String(c)));
        const added = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.exec(String(v.dateAdded || ''));
        const e = { source: 'nvd', ident: id, title: String(v.vulnerabilityName || id).replace(/\s+/g, ' ').slice(0, 300) || id, severity: null, cwe: cwe || null, kev: true, published: added ? added[0] : null };
        entries.push(e); have.set(id, e);
      }
    }
  } catch { /* skipped this run */ }
  for (const e of REFERENCE.entries) entries.push({ source: e.source, ident: e.ident, title: e.title, severity: null, cwe: e.cwe || null, kev: false, published: null });
  const sources = { nvd: entries.filter((e) => e.source === 'nvd').length, kev: entries.filter((e) => e.kev).length, cwe: 0, owasp_api: 0, asvs: 0, npm_packages: packages.length };
  for (const e of REFERENCE.entries) sources[e.source]++;
  // 082: the threat feeds and the wiki's own injection patterns, for the Wall.
  const f = await feeds({ fetchImpl, key: key === undefined ? process.env.ABUSECH_AUTH_KEY : key, abuseipdbKey, now, held, deadline: Math.min(deadline - 10000, now() + FEEDS_BUDGET_MS) });
  const indicators = f.indicators;
  for (const p of REFERENCE.injection || []) { const x = indicatorOf('injection', p, 'reference', 'wiki'); if (x) indicators.push(x); }
  for (const p of REFERENCE.injection_flag || []) { const x = indicatorOf('injection_flag', p, 'reference', 'wiki'); if (x) indicators.push(x); }
  Object.assign(sources, f.counts, { injection: (REFERENCE.injection || []).length, injection_flag: (REFERENCE.injection_flag || []).length });
  if (f.newest && Object.keys(f.newest).length) sources.newest = f.newest;
  // 088 (Aaron's plan, Phase 1 item 1: YARA rules in the wiki sync): the YARA Forge release the Wall's file scanner
  // uses, pinned by its tag and SHA-256 with each wiki version; the facts workflow downloads exactly that release and
  // checks its digest. If GitHub doesn't say (rate limits), the pin is left out and the scanner reads the latest.
  const pin = deadline - now() > 2000 ? await yaraPin(fetchImpl, Math.min(10000, deadline - now())) : null;
  if (pin) sources.yara = pin;
  return { entries, packages, indicators, indicator_groups: f.groups, sources, carry: f.carry };
}

// The whole gather (CVEs, KEV, feeds, the YARA pin) has 200 s; the database write after it has 60 s (086): 260 s in
// all, under Vercel's 300 s. The feeds get what is left after the CVEs, up to 150 s.
const GATHER_BUDGET_MS = 200000;
const FEEDS_BUDGET_MS = 150000;
const YARA_RELEASE = 'https://api.github.com/repos/YARAHQ/yara-forge/releases/latest';
async function yaraPin(fetchImpl = fetch, ms = 10000) {
  try {
    const r = await fetchImpl(YARA_RELEASE, { headers: { accept: 'application/vnd.github+json', 'user-agent': 'dayonegreat-wiki' }, signal: AbortSignal.timeout(ms) });
    if (r.status !== 200) return null;
    const rel = await r.json();
    const tag = String((rel && rel.tag_name) || '');
    const asset = ((rel && rel.assets) || []).find((a) => a && a.name === 'yara-forge-rules-core.zip');
    const digest = String((asset && asset.digest) || '');
    if (!/^v?[0-9A-Za-z._-]{1,40}$/.test(tag) || !/^sha256:[0-9a-f]{64}$/.test(digest)) return null;
    return { tag, sha256: digest.slice(7) };
  } catch { return null; }
}

// The timer's step: at most one run each 12 hours; any failure records nothing and the next run is in 12 hours.
async function run(runTx, { fetchImpl, now } = {}) {
  let claim;
  try { [{ c: claim }] = await runTx({ actor: 'anon' }, (t) => t`select app.wiki_claim() as c`); } catch { return { ran: false }; }
  if (!claim) return { ran: false };
  let payload;
  // 093: which feeds the active version already holds, so a feed it has never held is read on this run.
  let held = null;
  try { [{ h: held }] = await runTx({ actor: 'anon' }, (t) => t`select app.wiki_held_sources() as h`); } catch { held = null; }
  try { payload = await gather({ fetchImpl, now, held }); } catch { return { ran: true, recorded: null }; }
  try {
    // 086 review: a full run (about 200,000 indicators) takes longer than the usual 5 s, so this one statement gets 60 s.
    const [{ r }] = await runTx({ actor: 'anon', timeout: 'wiki' }, (t) => t`select app.wiki_record(${claim}, ${JSON.stringify(payload)}::text::jsonb) as r`);
    return { ran: true, recorded: r };
  } catch {
    return { ran: true, recorded: null };
  }
}

module.exports = { ABUSEIPDB, ABUSEIPDB_MAX, GATHER_BUDGET_MS, FEEDS_BUDGET_MS, run, gather, entryOf, packagesOf, indicatorOf, feeds, sharedHost, SHARED, yaraPin, YARA_RELEASE };
