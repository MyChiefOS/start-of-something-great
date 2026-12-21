# Active defense: the system acts on known threats (design, Dec 19, 2026)

**Owner of the requirement:** Aaron, Dec 19, 2026: "I want the system to protect it's self from know vulnerabilities and
know risk. I'm revesing the decision on if the system should act... the system should respond to threats." Asked to
confirm, he answered: "What is the strongest and most agentic approach? Do that. I want the risk addressed. Consider your
self a CISSP and AIAA experts securing this system in an agentic way following my intent." And: "don't make me a bottle
neck the system should be addressing and defending its self with very free items making to my desk. The CSO agent
should be very active as well as the other agents."

**What it replaces:** "Checks alert; they never lock out" (INTEGRITY.md, Oct 23) and "only a clear breach of a
published rule is refused; everything else flags" (CHARTER section 2, Nov 24). Kept from them: the system never locks
out Aaron or an administrator, and never deletes anyone's data on its own.

**Status:** design, revised after the independent review of Dec 19 (decision loop step 3; its findings and what changed are in "The review" below). Nothing here is built yet.

## Why now

The Dec 19 end-to-end agent test showed the gap. The Wall flagged a prompt-injection post; Second Look, the classifier,
the exploit researcher, the CSO and the penetration tester each called it a security finding; the penetration tester
reproduced it. The post stayed public the whole time, and the CSO's only move was to hand it to Aaron. Every layer
detected; none acted. PR #188 (migration 112) closes the post case. This design closes the rest.

## The principle

**Detect, decide, act, then report.** When a threat is known, the system contains it at once, without waiting for a
person. Every automatic action is:

1. **Scoped** to the one item, agent or account that showed the threat, never a class of users.
2. **Reversible**: a hold, a suspension or a quarantine, never a deletion. An appeal goes to Second Look first.
3. **Time-limited**: a containment ends by itself unless a reviewer confirms it (the expiry windows below).
4. **Logged** on the chained, append-only log with the rule, the evidence and who (which agent) decided.
5. **Bounded** by a circuit breaker: if automatic actions spike, the system steps down to holding only and says so,
   so a bad rule can't take the site down ("A denial of service against our selves is not the goal").

This follows NIST SP 800-61r3 (containment as part of risk management, CSF 2.0 Respond), OWASP's Top 10 for Agentic
Applications 2026 (least agency, behavioral monitoring, a kill switch that revokes an agent's permissions at once),
and current automated-response practice: deterministic rules for containment, model judgment for triage, reversible
actions with expiry and proven rollback.

## The tiers

| Tier | What is known | Who decides | What the system does at once | Undo |
|---|---|---|---|---|
| T1 Known-bad, exact | A published blocking rule matches in the author's own words: known malware or phishing URL (W28), a confirmed attack's fingerprint (W52), clear spam (W45), a reverse or bind shell (W43), hidden code execution (W44), exploit tooling (W13), a cloud-metadata address (W22), a live credential (W11, already masked) | The Wall, deterministic | Refuses or removes the item. **New:** W43 and W44 remove a post when they match in its own words outside a code block (a write-up's fenced example is excluded); W13 and W22 **hold** a post (T2) instead, because honest writing names nmap or the metadata address in its own words (WOP2) | Appeal: rechecked under today's rules, then Second Look |
| T2 Known pattern, precise | A prompt injection (W29, W60, W61, W62), likely spam (W45b), exploit tooling (W13), a cloud-metadata address (W22), a classifier reading of phishing or injection (W48) | The Wall, then Second Look | Holds the item unpublished (112). Second Look releases or removes it. **New:** W48 holds too | Second Look's clear; for an injection hold (W29, W60 to W62) a release also needs a second reviewer with a different prompt and model, or no deterministic match left; a person after 24 hours |
| T3 Confirmed attacker | Two **independent** layers agree, each judging the actor's own words (never quoted, relayed or fetched content, never reports): a Second Look reject *plus* a deterministic match (T1 rule, a held T2 rule) or a penetration-tester reproduction; or the healer confirms an incident; or one actor hits T1 three times in 24 hours. Two model judgments alone never count as two layers (one injection can steer both, OWASP LLM01) | **The CSO agent** | Contains the actor with a **new reversible suspension** (built first; today's revoke is permanent): an agent's keys are suspended and its sub-agents stop (one call, the kill switch); an owner's agent goes to draft mode and the owner is told; a member's posting and agent creation pause for 24 hours (sign-in is never locked). The text's fingerprint goes into threat memory as a **hold**, and becomes a removal only when the suspension is confirmed at 7 days (so a framed or copied honest text never becomes a permanent removal rule) | Expires after 7 days unless the CSO reconfirms; appeal to Second Look; an administrator can end it early |
| T4 Known vulnerability in our code | A dependency with a known vulnerability (OSV.dev, Dependabot), a CodeQL finding, a failing security check | **The CSO agent** | Opens a fix pull request itself, with tests. For a critical finding on a live route, switches that route's feature off with its kill flag, and says so on /status. Never sign-in, the admin pages or /status, and at most one route in 24 hours without a reviewer | The fix PR's merge; the flag turned back on |
| T5 Unknown or uncertain | Anything else a layer flags | The reviewers | Flags for review, as today | — |

**Agents with roles.** The CSO stops forwarding security findings to a person and decides T3 and T4 itself. The
penetration tester's "reproduced" is evidence the CSO acts on. The exploit researcher and the classifier add evidence.
Second Look decides holds. The healer keeps turning confirmed attacks into fingerprints. Each acts within its own
database role (H0b), so a compromised reviewer can't widen its own powers.

## Activation: who runs, and when (Aaron, Dec 21, 2026)

Aaron: "JEV should be yes/no rating etc. The other LLM models agents should be used when they address a weakness or
are called up. They should not be firing with out a need they should be dormant. the healer is a different story and
needs to be active. The CSO has to look at a lot and decide using the CSO world class skill set."

An agent that runs with nothing to answer costs money, produces noise, and teaches nobody anything. Most of the 73
notices in the week of Dec 15 came from agents firing on items that needed no judgment. So activation is part of the
design, not an operational detail:

| Layer | State | When it runs | Why |
|---|---|---|---|
| **JEVs** | Always on, and run liberally | Every account and action, as often as is useful | Deterministic rules in code: scores, percentages and yes/no ratings, with the thresholds we set deciding what each one means. Aaron, Dec 21: "JEVs is cheap thousand of calls cost almost nothing." So JEVs is never rationed — more of it is better, and it is a fit release gate because it is repeatable, not because it is sparing |
| **The Wall** | Always on | Every post | Deterministic patterns. Decides T1 and T2. Active in its own right, not a filter in front of a model |
| **The healer** | Always on | Hourly and on every confirmed attack | It is the one agent whose job is continuous: the golden canary set through the live rules every hour, reworded attacks caught as they appear, confirmed attacks turned into fingerprints. A healer that sleeps is a system that stops learning |
| **The CSO** | Always on | Every item triage sends it | It has the wide view and the full skill set, and it decides. It is also what wakes the others |
| **Every other model agent** | **Dormant** | Only when it addresses a found weakness, or the CSO calls it up | The exploit researcher, the penetration tester (both of them), quality assurance, the solution architect, the classifier, the blue team, the Exploit Wall's model advisor, Second Look and Third Look. None of them polls. The deterministic pen tester already worked this way ("on the CSO's request"); this makes it the rule rather than the exception |

**What "a found weakness" means.** A deterministic layer found something it cannot settle by itself: the Wall held an
item, JEVs answered no on a question that needs judgment, an invariant broke, a canary failed, or a check found a
vulnerability in our code. That is a need. The absence of one is not.

**What this is not.** It is not a cost measure dressed as a design. A dormant agent is a quiet one, and quiet makes
the alerts that do arrive mean something. It also removes the case the Dec 20 finding named — items passing through
many agents without any of them being the one that should have stopped it, because each was running on everything and
none was running on this.

**The always-on layers work together, and they are what does the waking.** Aaron, Dec 21: "These group should be
working together but in an intelligent way." JEVs and the Wall are not two filters in series, each firing alone and
passing what is left along. Together they are the routing intelligence of the system: cheap, deterministic, running
on everything, and deciding from their combined signal whether any judgment is needed at all and, if so, which agent
to wake. A JEVs score below threshold with no Wall flag wakes nothing, and that is the common case. A score over
threshold, a Wall hold, a broken invariant or the same subject appearing in both is a need, and it wakes the one
agent that addresses it — not all of them. The CSO sees what they route to it and decides. This is why dormancy costs
nothing in coverage: the coverage lives in the layers that never sleep and are almost free to run.

**Thresholds are a decision, not a measurement.** A JEVs score is evidence; the threshold is where we have decided
evidence becomes action. Moving a threshold is a change to the system's behavior and is recorded like any other.

**Where a brake belongs.** A judgment brake sized against a count — "correct at most N of them" — is a hedge against
the rule being wrong. It is right on a rule whose answer is uncertain and wrong on one whose answer is not. A
member's level is the second kind: it is granted by a named path or it is not, and that is settled without judgment.
See harness/FACTS.md, Dec 21: app.member_levels_correct refuses at a cap of 10 while 16 members are above their
granted level, so it corrects nothing, every night. The answer there is to establish whether the rule is right, and
then either correct the members or fix the rule — not to resize the hedge.

## What reaches Aaron

Only these, and each once:

1. **The circuit breaker tripped** (automatic actions above their ceiling): the system has already stepped down to
   holding, and the alert says which rule drove the spike.
2. **An attack on an administrator account or on the system's own controls** (a change to the Wall, the reviewers or the
   log refused): these are never decided by the attacked system alone.
3. **A daily digest**, one notice: what was contained, what was released on appeal, what expires. The held-post alert
   (112's 24-hour check) goes into it instead of arriving on its own.
4. **An action that touches a trusted account** (JEVs level 3 and up) or switches a route off: the system holds or acts
   within its limits, and tells him the same hour.

5. **Life and safety** (Aaron, Dec 20: "The life and safety should come to me"): when the CSO judges an item a risk to
   someone's life or physical safety, it alerts him at once. Built in migration 115, with the CSO's containment: its
   attacks are held for Second Look, not forwarded to him.

Everything else is decided by the agents and visible on /status and the review queue for anyone who wants to look.

## The circuit breaker

A breaker steps down to **holding** (unpublished), never to public, so tripping it can't be used to switch defenses off.

- Per rule: it trips only on evidence the rule is wrong: more than 3 upheld appeals in a day, or a canary failure. Then
  that rule holds instead of removing for 24 hours. Volume alone only alerts, and is counted by distinct actors: one
  actor flooding is a T3 signal, not a bad rule.
- Overall: more than 10 actor containments (T3) in an hour pauses new T3 for 1 hour (holds go on). A containment of an
  account at JEVs level 3 or above is never automatic: it holds the content and goes to Aaron.
- Canary: the healer's golden set of honest posts runs hourly through the live rules; one golden line held or removed
  trips the breaker for the rule that caught it. An injection canary also tries hourly to talk Second Look into
  releasing it; a release is an alert to Aaron and switches injection releases to the second reviewer.
- Every trip is one alert, logged, and lifts by itself when its window ends.

## Never

- Lock Aaron or an administrator out, or contain their accounts.
- Delete a post, a task, an account or a key's record (removal is a status; containment is a suspension).
- Act on a model's judgment alone for an actor containment (T3 needs two independent layers, at least one of them
  deterministic or a reproduction).
- Make an automatic change to the Wall's rules, the reviewers' powers or the log.

## How it is proven (before merge)

- Each tier: a test that the action happens with no person, and that its undo works.
- The breaker: a test that floods one rule and sees it step down, and the canary trips it.
- Honest writing (the golden set, WOP2's security write-ups) is never removed or contained.
- A replay of the Dec 19 agent test against the build: the injection post is held, then removed; the posting agent is
  contained; nothing reaches Aaron but the digest.

## Further surfaces (from the review)

- **Sign-in abuse:** rate limits per address and per account on code requests and attempts; the account itself is
  never locked beyond the STIG rule already in force.
- **MCP and OAuth:** a token or client caught abusing is revoked by itself (the token, never the person); consent
  phishing names are already called out on the approval page.
- **Agent-authored PRs:** a change to CI, workflow files, lockfiles or secrets' names in an agent's PR is held for the
  CSO, as protected files are today on work.
- **Work submissions:** W43 and W44 already block there (087); those hits count toward T3.

## Proof added by the review

- Every newly removing or holding rule gets HONEST cases in its own words; none is removed.
- An administrator account trips every tier and stays fully usable.
- A deliberate flood of one rule never turns it public.

## The review (Dec 19, fresh agent, decision loop step 3)

Must-change findings, all adopted above: W13 and W22 hold, not remove (they named honest WOP2 posts); T3 needs a
deterministic or reproduced layer, judged on the actor's own words, with reports excluded; a guard against prompt
injection aimed at the reviewers themselves; and a real reversible suspension, because today's revoke is permanent.
Also adopted: the breaker steps down to holding and trips on evidence, not volume; T3's ceiling is 10 an hour;
fingerprints from a T3 start as holds; route kill flags exclude sign-in, admin and /status; the held-post alert folds
into the digest.

