# H2: the security agents (102)

The coordinator's brief for PR H2 (relaying Aaron's plan of Nov 28 and 29): the JEV Exploit agent, a pen tester that
runs only in a sandbox against test data, a keyed Random Audit agent, a Blue team agent, the CSO's full role (triage,
escalate, route via H0), lead agents across owners, and image and file review. Each is a component in H0's route table
(design/h0-layer-passes.md) with its own role and key, push-down only, on at the merge, alerting and never locking out,
within its own daily cap.

## Before any of this: the safety screen (added Dec 22, 2026)

Everything below is layer 3 — model agents that judge security. None of them looks for harm to a person, and that is
correct: it is not their job. But until Dec 22 nothing else did either, so a threat of violence, self-harm, a medical
emergency or a child in danger had no path to Aaron at all. See harness/ACTIVE-DEFENSE.md, "Life and safety".

| Component | Where | What it does | Sends |
|---|---|---|---|
| safety screen | `app.safety_flags`, `app.safety_raise` (migration 124) | Deterministic patterns over four kinds — a threat of violence, self-harm, a medical or other emergency, a child in danger — on the author's own words, sentence by sentence, skipping instructional framing. No model, no key, no budget | Aaron, at once, one alert per post |

It runs **before** the Wall's mode check and **before** the administrator skip, on every post from everyone, whatever
mode the Wall is in. It **alerts and never acts**: nothing is held, removed or contained, because that judgment is
Aaron's and because hiding a call for help could isolate someone.

It is a floor, not a ceiling. The agents below remain the wider net; the screen exists so that when they are dormant,
switched off, out of budget or simply wrong, a person in danger still reaches a person.

## Components (layer 3, each a registry row, a nologin role and a 32-byte key)

| Component | Role | What it does | Sends |
|---|---|---|---|
| jev_exploit | dog_rt_jev_exploit | What the Wall flags or holds, against the published exploit patterns JX01 to JX12 (app.sec_patterns) | security finding: cso; nothing: noted |
| media_review | dog_rt_media_review | A pull request's files and work sent as a file: MR01 double extension, MR02 program, MR03 scripted SVG, MR04 image carrying code, MR05 archive, MR06 unreadable binary | high: cso; medium: second_look (hold); nothing: noted |
| random_auditor | dog_rt_random_auditor | One in 20 items that left by egress in the last day, chosen by an HMAC under its own key over (kind, item, day); re-read under today's Wall rules and patterns. Every candidate is drawn; the chosen are read in the order of their draws, and only those count against its cap | finding: cso; clean: noted |
| blue_team | dog_rt_blue_team | Forged or replayed passes; 5+ Wall blocks for one account in an hour; the watchtower's alerts; 3+ items with findings from one owner in a day | detection: cso |
| lead_agent | dog_rt_lead_agent | The same exploit signature (rule and a hash of the matched text) from 2+ different owners in a day: one campaign (critical from 3 owners) | campaign: cso |
| pen_tester | dog_rt_pen_tester | On the CSO's request, the payload and 5 variants (upper case, hidden characters, URL encoding, HTML entities, tabs) written to `app.sandbox_test_items` as test data, read by the Wall's rules, deleted in the same call. "Reproduced": a variant the patterns still read as an attack gets no Wall flag at all | reproduced / not reproduced: cso |

None of them sends anything to egress: they are side branches, so when they find nothing the item is "noted" on the chain (route_log, kind unrouted, why "noted: ...") and stays where it is. It leaves only by its main branch (the reviewers, Second Look, a person), and a member's notice held for it is released only then (review of 71bc98b, finding 1).

The random auditor, blue team and lead agent start their own items, so those enter at the edge (edge to agent to CSO),
as every item does. Each agent falls back to a person when the CSO is off or capped, as 097's reviewers do.

**That fallback does not cover life and safety, and cannot.** Checked Dec 22, 2026: every `insert into app.cso_items`
returns early when the CSO role is off or the monthly cap is zero, so an item that depends on reaching the CSO
disappears rather than falling back. For security findings that is a delay. For a person in danger it would be the
whole failure, which is why the safety screen above sits outside this path entirely.

## The CSO's full role

Triage, in `app.cso_triage` (inside `cso_claim`, before the model sees anything): a severity from the sender and the
findings (pen tester reproduced: critical; a case: its own severity; a lateral alert: high; an agent's finding: its top
finding), raised one step when two or more components found something on the same item this week. Then: a text item an
agent or a security reviewer found, not yet reproduced, goes to the pen tester (`reproduce`); high or critical goes to a
person at once (`escalate`, with an alert); everything else goes to the CSO's model as 097 built it (attack or exception
to a person, investigate to Third Look, closed out).

## Limits, stated plainly

- These agents are code in the database, not models: deterministic, free, and as good as their patterns. They find
  known forms; they don't reason about novel ones (the model reviewers and the CSO's model do that).
- The pen tester tests the Wall's rules against variants of a payload. It doesn't run code, open network connections or
  attack the live site; "sandbox" means one table its role is confined to by the database's own rights (it holds no right on any other).
- H0's limit applies (RISKS.md RK168): whoever fully controls the site's process can call the component functions.
- RISKS.md RK172.
