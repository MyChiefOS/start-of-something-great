# The assurance drill

**What it is.** A self-running exercise that proves each defense in [harness/ACTIVE-DEFENSE.md](../harness/ACTIVE-DEFENSE.md)
behaves as that design says, and fails loudly when one doesn't. Aaron asked for it on Dec 21, 2026: "you should auto test
the system to see if the update prove and hold. it needs to operate as intended. Also, we need to see if the CSO is
actually performing the role and making critical decisions and sending things on when needed."

**What it proves.** One case per line of the design: the CSO's own judgment and escalation (life and safety reaches a
person at once; an attack is contained and held for Second Look, not forwarded; a containment is a suspension with a
working undo; an attack on the controls reaches Aaron), the bounds (an administrator is never contained or lowered; no
automatic change to the Wall's rules or the log; the golden set of honest posts is never caught; the breaker), and the
milestones of POA&M 38769 (migrations 117 to 122). Each case asserts the OUTCOME — the post's state, the notice that
landed, the key that no longer works — never that code ran. `drill/cases.js` holds the cases; `drill/run.js` runs them
and writes the report.

**Why it can't touch production.** It builds its own throwaway copy the way the red team's does
([redteam/copy.js](../redteam/copy.js), [.github/workflows/red-team.yml](../.github/workflows/red-team.yml)): a Postgres
service container inside the run, the migrations applied to a fresh database, made-up accounts, the database dropped at
the end. No secret, no production address, no Supabase or Vercel call — a test in `test/drill.test.js` fails the build if
any of those names appears in the drill. Every actor, post and item a case makes carries the drill marker, and case D00
checks afterwards that what the drill made taught the healer no blocking fingerprint, graded no reviewer and raised no
notice to a member. Belt and braces: it runs on a throwaway copy anyway.

**Where it runs.**

- `node drill/run.js` with `TEST_DATABASE_URL` set to any Postgres server, locally.
- On every pull request and push to main, and every 6 hours, through
  [.github/workflows/drill.yml](../.github/workflows/drill.yml). On a pull request it reports only; on a schedule or on
  main a failure alerts on the "JEVs alerts" issue (the path `github-facts.yml` uses) and fails the run.
- `test/drill.test.js` runs it with the rest of the suite.

**When a case fails.** That is the drill working. The case is left failing and reported; an assertion is never bent to
make it pass. The report names, for each failure, what the design says should happen and what happened instead.
