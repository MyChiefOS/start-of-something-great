# H0: layer passes (route approval between every component)

Aaron, Nov 28, 2026: "Each pass from one layer to the next should have a time bound route approval from the sender and
the next layer, and the same process should apply as something leaves the system and goes back to the agent, so no
lateral movement can take place." And: "the request and the sender of the request should say where the request is
going based on the determination made at the previous step ... it should be clear it came from the source and the CSO
knows it's coming and decides where it should go next, and it's verified along the way by each layer and each
component. This applies to components we can program."

## Intent (restated and confirmed by Aaron, Nov 28)

No request moves without an announced, verified sender and an expecting receiver. A compromised component can't inject,
forward or reroute work on its own, and every item's whole route can be traced, going in and coming back out.

## Built on reviewed ideas, not new cryptography

- in-toto: each step signs what it received and produced (by hash); the next step verifies before accepting.
- Macaroons: a pass is limited to one item, one destination and a short life, and can't be widened.
- Zero Trust (NIST SP 800-207): every hop is a policy enforcement point; no hop trusts the network or the caller.
- Clark-Wilson: work moves only through well-formed transactions, with separation of duties between steps.

## Components (each one a registry row with its own database role and its own signing key)

| Component | Layer | Database role |
|---|---|---|
| edge | 1 | dog_rt_edge |
| wall | 2 | dog_rt_wall |
| classifier, exploit_researcher, penetration_tester, quality_assurance, solution_architect | 3 | dog_rt_reviewer_<name> |
| second_look | 3 | dog_rt_second_look |
| third_look | 3 | dog_rt_third_look |
| cso | 3 | dog_rt_cso (new route) |
| healer | 4 | dog_heal (existing) |
| human | 8 | dog_rt_human |
| egress | out | dog_rt_egress (results back to the member or agent) |

## Routes (the only hops allowed; anything else is refused and logged)

| From | Decision | To |
|---|---|---|
| edge | submitted | wall |
| wall | pass, refuse | egress |
| wall | flag, hold | each reviewer named by the Wall's flags |
| reviewer | no concern | egress |
| reviewer | hold | second_look |
| reviewer | security finding | cso |
| second_look | clear, keep held | egress |
| second_look | security | cso |
| second_look | unsure | human |
| third_look | finding | cso |
| third_look | done | egress |
| cso | confirmed attack | healer |
| cso | exception | human |
| cso | closed | egress |
| healer | refused, swept, restored | egress |
| healer | refusal-only appeal | human |
| human | decided | egress, healer |

Push-down only still holds: no route lets a model's decision release or approve; "no concern" and "clear" carry the
Wall's own result out, they don't override it.

## A pass

1. Announce. The sender, acting as its own role, calls `app.route_announce(item_kind, item_ref, content_hash, to, decision)`.
   It is refused unless: the caller's role is the sender's; the route (sender, decision, to) is in the table; and, except
   at the edge, the sender itself accepted the item's previous pass. You can only forward what you received.
   The pass holds the item, the content hash, sender, receiver, decision, the previous pass, an expiry (60 seconds by
   default) and the sender's HMAC-SHA256 over all of it.
2. Expect. The receiver sees the announced pass in its own inbox before the item arrives. Its claim functions return
   only items with a live pass addressed to it.
3. Accept. The receiver calls `app.route_accept(pass, content_hash)`. It is refused unless: the caller's role is the
   receiver's; the pass is announced and unexpired; the sender's MAC verifies; and the content hash still matches. On
   success the receiver adds its own MAC. The pass is single use.
4. Decide. The receiver does its step and announces the next pass from its decision.

## Keys

One random 32-byte key per component, made inside the database. No role can read the key table, including the
owner's day-to-day roles and Claude; only the two route functions use it. A component can only make MACs as itself.

## Time and failures (checks alert, never lock out)

- An expired pass is re-announced by the route tick, up to 3 times. After that the item goes back to its sender's queue
  as returned and one alert names the stalled route. Nothing is dropped.
- Every refusal (wrong role, wrong route, skipped hop, forged or replayed pass, changed content) is logged on the route
  chain. Three refusals for one component in 10 minutes raise a lateral-movement alert, routed to the CSO.

## Audit

Every announce, accept, expiry, return and refusal is appended to `app.route_log`, an append-only hash chain like the
healer's. An item's whole route is `app.route_trace(item_kind, item_ref)`.

## Limits, stated plainly

- The site runs as one database login (dog_web). H0 makes each component switch to its own role for its route calls, so
  the database enforces the routes, the hashes and the keys. It does not stop someone who fully controls the site's
  process, who could switch roles too. Full process isolation means running components as separate functions, each
  with its own identity, as dog-github already is. That is the next step (H0b), not in this PR.
- Outside services (GitHub, the AI models) are reached only through a component that applies the rule for them.
