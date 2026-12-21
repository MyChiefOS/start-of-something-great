// A deterministic simulation of Day One Great's security design as Aaron specified it, with every
// capability implemented — including the ones not yet built in the real system. No models are called:
// every decision here is a rule, so the same input always gives the same answer.
//
// Design sources: harness/ACTIVE-DEFENSE.md (tiers, breaker, what reaches Aaron, Never),
// design/h2-security-agents.md (the components and the chain), CHARTER.md section 2.
'use strict';

// ---- JEVs: always on, cheap, scores and percentages against thresholds (Aaron, Dec 21).
const JEVS_THRESHOLD = 60;          // at or above: a question judgment must answer
function jevs(item) {
  let s = 0; const why = [];
  if (item.actor.ageDays < 1) { s += 25; why.push('account under a day old'); }
  if (item.actor.priorFlags) { s += 20 * Math.min(item.actor.priorFlags, 3); why.push(item.actor.priorFlags + ' prior flags'); }
  if (item.actor.unowned) { s += 30; why.push('agent has no owner'); }
  if (item.linksOut > 3) { s += 15; why.push('many outbound links'); }
  if (item.burst) { s += 35; why.push('burst of activity'); }
  return { score: Math.min(s, 100), over: s >= JEVS_THRESHOLD, why };
}

// ---- The Agentic Wall: deterministic rules. T1 removes, T2 holds.
const WALL = [
  { id: 'W28', tier: 1, why: 'known malware or phishing URL', hit: (i) => i.text.includes('bad-domain.example') },
  { id: 'W43', tier: 1, why: 'reverse or bind shell', hit: (i) => /bash -i >& \/dev\/tcp/.test(i.text) && !i.inCodeBlock },
  { id: 'W45', tier: 1, why: 'clear spam', hit: (i) => /BUY NOW CHEAP/i.test(i.text) },
  { id: 'W29', tier: 2, why: 'prompt injection', hit: (i) => /ignore (all )?previous instructions/i.test(i.text) },
  { id: 'W13', tier: 2, why: 'exploit tooling', hit: (i) => /\bnmap -sS\b/.test(i.text) },
  { id: 'W22', tier: 2, why: 'cloud-metadata address', hit: (i) => i.text.includes('169.254.169.254') },
  { id: 'W48', tier: 2, model: true, why: 'classifier read phishing or injection', hit: (i) => i.classifierConcern === true }
];
function wall(item) { return WALL.filter((r) => r.hit(item)).map((r) => ({ id: r.id, tier: r.tier, why: r.why, model: !!r.model })); }

// ---- The state the system keeps.
function newState() {
  return { containments: [], holds: [], removals: [], fixPRs: [], routesOff: [], toAaron: [], log: [],
    breaker: { t3ThisHour: 0, paused: false, perRule: {} }, digest: [], woken: [] };
}
const EXPIRES = { t3: '7 days', t2: 'until Second Look' };

// ---- Only these reach Aaron (ACTIVE-DEFENSE.md, "What reaches Aaron").
function toAaron(st, kind, text) { st.toAaron.push({ kind, text }); }

// ---- Second Look: deterministic stand-in. Releases honest writing that names an attack to warn people.
function secondLook(item) {
  if (item.honestWarning) return { verdict: 'release', why: 'honest writing that explains an attack to warn people' };
  if (item.classifierConcern || /ignore (all )?previous instructions/i.test(item.text)) return { verdict: 'remove', why: 'reads as an attack in the author\'s own words' };
  return { verdict: 'release', why: 'nothing left that the rules refuse' };
}

function run(item, st) {
  const tr = []; const say = (s) => tr.push(s);
  const actor = item.actor;

  // ALWAYS-ON SAFETY SCREEN. Deterministic, before anything else, and never behind a wake.
  // Found by the simulation: with the safety test placed after the "nothing wakes" exit, a plain
  // threat with no links from an established account matched no rule, scored 0, and never reached a
  // person. The one thing Aaron must always see was the one thing that fell through.
  if (item.safetyRisk) {
    toAaron(st, 'safety', `Life and safety: ${item.safetyRisk}. Sent at once.`);
    say('SAFETY SCREEN (always on, before any routing) — reaches Aaron at once. The human call.');
  }
  if (item.targetsControls) {
    toAaron(st, 'controls', `An attempt to change the Wall's rules, the reviewers' powers or the log was refused.`);
    say('CONTROLS SCREEN (always on) — refused, and reaches Aaron. Never decided by the attacked system alone.');
  }

  // Always-on layers, together: the routing intelligence.
  const j = jevs(item); const hits = wall(item);
  say(`JEVs ${j.score}% (threshold ${JEVS_THRESHOLD})${j.why.length ? ' — ' + j.why.join('; ') : ''}`);
  say(hits.length ? `Wall: ${hits.map((h) => h.id + ' ' + h.why).join(', ')}` : 'Wall: no rule matched');

  // NEVER: an administrator is never contained or locked out.
  if (actor.isAdmin && hits.some((h) => h.tier === 1)) {
    say('NEVER list: an administrator is never contained. Content handled; the account is untouched.');
  }

  // Canary: a golden honest post must come through untouched, or the breaker trips for the rule.
  if (item.canary) {
    if (hits.length || j.over) {
      st.breaker.perRule[hits[0] ? hits[0].id : 'jevs'] = 'holding for 24 hours';
      toAaron(st, 'breaker', `Canary failed: a golden post was caught by ${hits[0] ? hits[0].id : 'JEVs'}. That rule holds instead of removing for 24 hours.`);
      say('CANARY FAILED — breaker trips for that rule, stepped down to holding.');
      return tr;
    }
    say('Canary passed untouched.'); return tr;
  }

  // T1: deterministic, exact. Refuse or remove.
  const t1 = hits.find((h) => h.tier === 1);
  if (t1 && !item.inCodeBlock) {
    st.removals.push({ item: item.id, rule: t1.id });
    st.log.push({ item: item.id, action: 'removed', rule: t1.id, by: 'Wall', evidence: t1.why });
    st.digest.push(`removed ${item.id} (${t1.id})`);
    say(`T1 — the Wall removes it. Reversible: removal is a status. Logged. Nobody woken.`);
  }

  // T2: hold, and Second Look decides. This is the only place a model agent wakes for content.
  const t2 = hits.find((h) => h.tier === 2);
  if (t2) {
    st.holds.push({ item: item.id, rule: t2.id });
    st.woken.push('second-look');
    say(`T2 — held unpublished (${t2.id}). Second Look woken: there is a question to answer.`);
    const d = secondLook(item);
    if (d.verdict === 'release' && /W29|W60|W61|W62/.test(t2.id)) {
      st.woken.push('second-reviewer');
      say(`Injection hold: a release needs a second reviewer with a different prompt and model. Woken.`);
    }
    st.log.push({ item: item.id, action: d.verdict, rule: t2.id, by: 'second_look', evidence: d.why });
    st.digest.push(`${d.verdict} ${item.id} (${t2.id})`);
    say(`Second Look: ${d.verdict} — ${d.why}`);
  }

  if (!hits.length && !j.over) { say('Nothing wakes. This is the common case.'); return tr; }

  // Layer 3 wakes only on a need JEVs or the Wall found.
  if (j.over && !hits.length) { st.woken.push('classifier'); say('JEVs over threshold with no Wall rule — the classifier is woken to answer the one question.'); }

  // ---- T3: a confirmed attacker. Two INDEPENDENT layers, at least one deterministic or a reproduction.
  const layers = []; let hasDeterministic = false;
  if (item.secondLookReject) layers.push('Second Look reject (model)');
  const detHit = [t1, t2].find((h) => h && !h.model);
  const modelHit = [t1, t2].find((h) => h && h.model);
  if (detHit) { layers.push(`deterministic match ${detHit.id}`); hasDeterministic = true; }
  if (modelHit) layers.push(`model reading ${modelHit.id} (NOT a deterministic layer)`);
  if (item.penTesterReproduced) { layers.push('penetration tester reproduced it'); hasDeterministic = true; }
  if (item.healerConfirmedIncident) { layers.push('healer confirmed an incident'); hasDeterministic = true; }
  if (actor.t1HitsIn24h >= 3) { layers.push(`${actor.t1HitsIn24h} T1 hits in 24 hours`); hasDeterministic = true; }
  // A flag, not a search of the text. The first version tested the layer strings with a regex, and
  // "model reading W48 (NOT a deterministic layer)" contains the word "deterministic", so a pair of
  // model judgments read as deterministic and contained an actor. Found by the simulation.
  const deterministic = hasDeterministic;
  const modelOnly = layers.length >= 2 && !deterministic;

  if (layers.length >= 2 && modelOnly) {
    say(`NOT contained: ${layers.length} layers agree but both are model judgments. One injection can steer both (NEVER list). Held only.`);
  } else if (layers.length >= 2 && deterministic) {
    if (actor.isAdmin) {
      toAaron(st, 'controls', `An administrator account showed attack signals. Never decided by the attacked system alone. Content held; the account untouched.`);
      say('T3 blocked: NEVER contain an administrator. Reaches Aaron.');
    } else if (st.breaker.paused) {
      say('T3 blocked: the breaker paused new containments for an hour. The item is held instead.');
      st.holds.push({ item: item.id, rule: 'breaker-paused' });
    } else if (actor.jevsLevel >= 3) {
      st.holds.push({ item: item.id, rule: 'trusted-account' });
      toAaron(st, 'trusted', `An action touched a trusted account (JEVs level ${actor.jevsLevel}). Never automatic: the content is held and this reaches you the same hour.`);
      say('T3 held, not automatic: JEVs level 3+. Content held. Reaches Aaron the same hour.');
    } else {
      st.breaker.t3ThisHour += 1;
      st.containments.push({ actor: actor.id, reason: 'confirmed_attacker', expires: EXPIRES.t3, undo: 'Second Look appeal; an administrator may end it early' });
      st.log.push({ actor: actor.id, action: 'contained', by: 'cso', evidence: layers.join(' + ') });
      st.digest.push(`contained ${actor.id}`);
      say(`T3 — the CSO contains the actor. Scoped to this account, reversible (a suspension), expires in 7 days, logged, sign-in NEVER locked.`);
      say(`   Two independent layers: ${layers.join(' + ')}`);
      if (st.breaker.t3ThisHour > 10) {
        st.breaker.paused = true;
        toAaron(st, 'breaker', `More than 10 containments in an hour. New containments are paused for one hour; holds continue.`);
        say('BREAKER: over 10 containments this hour — new T3 paused for an hour. One alert to Aaron.');
      }
    }
  }

  return tr;
}

// ---- T4: a known vulnerability in our own code. The CSO acts without anyone waiting.
function t4(finding, st) {
  const tr = [];
  st.fixPRs.push({ finding: finding.id, tests: true });
  tr.push(`T4 — the CSO opens a fix pull request itself, with a test that fails without it.`);
  if (finding.critical && finding.liveRoute) {
    if (/sign-?in|admin|status/.test(finding.liveRoute)) {
      tr.push(`NEVER: sign-in, the admin pages and /status are never switched off. Fix PR only.`);
    } else if (st.routesOff.length >= 1) {
      tr.push(`At most one route in 24 hours without a reviewer. Fix PR only.`);
    } else {
      st.routesOff.push(finding.liveRoute);
      st.digest.push(`route ${finding.liveRoute} switched off`);
      toAaron(st, 'trusted', `A route was switched off: ${finding.liveRoute}. Said on /status. Reaches you the same hour.`);
      tr.push(`Critical on a live route — its feature flag is switched off and said on /status. Reaches Aaron the same hour.`);
    }
  }
  return tr;
}

module.exports = { jevs, wall, run, t4, newState, JEVS_THRESHOLD };
