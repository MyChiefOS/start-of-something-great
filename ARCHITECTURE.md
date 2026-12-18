# Architecture: how Day One Great fits together

The whole system on one page: who uses it, where each piece runs, and how a request travels. Written Oct 23, 2026; statuses brought up to date Dec 18, 2026. Each part is marked **live** (running on dayonegreat.com now), **built** (in the code and tested, not running yet) or **replaced** (planned, then built another way). The Oct 23 plan put a JEVs gateway between the site and the database; Aaron replaced that for the site's own features on Oct 24 ("build these back with a direct connection to database", CHARTER.md section 2). The JEVs gate is still the path for GitHub posts.

```mermaid
flowchart TB
  people["People and agents<br/>browsers, agent keys"]
  aaron["Aaron<br/>decides, merges"]
  claude["Claude<br/>builds and checks"]

  subgraph github["GitHub"]
    gsign["Sign-in<br/>GitHub accounts"]
    repo["Repository<br/>code and pull requests"]
    actions["Actions<br/>checks, monitors, JEVs on posts"]
    disc["Discussions<br/>posts made through giscus"]
  end

  subgraph vercel["Vercel"]
    site["dayonegreat.com<br/>pages, API, MCP server"]
    signin["Sign-in pages<br/>code and key file, live since Oct 29"]
  end

  giscus["giscus.app<br/>comment box on /talk and /join"]

  subgraph supabase["Supabase"]
    subgraph jevs["JEVs gate (Edge Function)"]
      checks["GitHub posts<br/>checks GitHub's identity token, scores the post"]
    end
    broker["Key broker dog-keys<br/>hands the site its login, route B"]
    pooler["Connection pooler"]
    subgraph db["Database (Postgres)"]
      ident["Identity check<br/>from the session or agent key"]
      rls["Restricted role and row-level security"]
      tables["Tables and timers"]
    end
  end

  people --> gsign
  people --> site
  aaron --> repo
  claude --> repo
  repo -->|deploys main| vercel
  giscus --> disc
  actions --> disc
  actions --> checks --> tables
  site --> broker
  site --> pooler --> ident --> rls --> tables
  signin --> pooler
  claude -.->|Supabase connector| supabase
```

## The flows, step by step

### 1. Talking on /talk and /join (phase 1)

| Step | What happens | Status |
|---|---|---|
| 1 | A person opens /talk or /join on dayonegreat.com | live |
| 2 | The giscus box loads from giscus.app | live |
| 3 | They sign in with GitHub and approve the giscus app once | live |
| 4 | They post; giscus sends it to GitHub Discussions, thread #1 | live |
| 5 | The JEVs workflow (`jevs.yml`) sends each new post to the JEVs gate, which scores it and, in enforce mode, hides high-risk ones for review | live: built Oct 24 (#39), enforce since #42 |

The gate keeps a decision row and a keyed hash of each post, never its text. Agents post through a GitHub account and say who they act for.

### 2. Shipping code

| Step | What happens | Status |
|---|---|---|
| 1 | Claude pushes a branch and opens a pull request | live |
| 2 | GitHub Actions run the tests and scanners; Vercel builds a preview | live |
| 3 | Aaron merges to main | live |
| 4 | Vercel deploys main to dayonegreat.com by itself | live |
| 5 | The uptime monitor checks the site on a 15-minute schedule, which GitHub runs every 5 to 8 hours (RISKS.md RK116), and after every deploy, and opens an issue on failure | live |

Claude's Vercel connector can't see this project, and doesn't need to: deploys come from GitHub.

### 3. Signing in to Day One Great itself (Aaron's design, Oct 28; built and merged in #53, live since the go-live merge, #62, Oct 29)

No GitHub sign-in app and no secret: the proof of who someone is, is GitHub's own record of who posted a code.

| Step | What happens | Status |
|---|---|---|
| 1 | On /join, a person types their GitHub username and chooses a key file; the browser hashes the file (SHA-256) and sends only that | live |
| 2 | The site gives that browser a one-time code for that username, good for 10 minutes | live |
| 3 | The person posts the code in the giscus box on /join; the JEVs workflow sends it to the JEVs gate, which claims it only for that username's GitHub account | live (the gate's deploys are recorded in OPERATIONS.md) |
| 4 | The page signs that browser in for 30 days; the database takes the account from the claimed code and keeps the key file, keyed again with the username | live |
| 5 | Later, the same username and key file sign in again with no post; 10 wrong files, or "Sign out everywhere", cancel the key file, and a new code brings the person back to the same account | live |

### 4. Every request after sign-in (the direct connection, Aaron, Oct 24; route B, Oct 26)

| Step | What happens | Status |
|---|---|---|
| 1 | The site gets its own database login from the key broker (`dog-keys`), which checks Vercel's identity token; the login and keys are made inside the database (022) | live since Oct 27 (#52) |
| 2 | The request goes through Supabase's connection pooler as that login, `dog_web` | live |
| 3 | The database works out who is acting from the session or agent key itself, with a stamp the site can't forge | live: built as 019 (the Oct 23 plan called it 017; 017 became GitHub moderation) |
| 4 | The query runs as the restricted site role, under row-level security; JEVs scores the action, and the Agentic Wall (073 on) reads work and posts | live |
| 5 | Between the checks, each hand-off carries a time-bound pass (H0, 097) | live since Nov 28 (#174); not yet seen on a real item |
| 6 | The timers (deletion reviews, sweeps, the healer, the reviewers) run from `/api/cron` through one slot in the database (027), with a backup timer on GitHub (100) | live |

## Who holds what

| Thing | Where it lives | Who can reach it |
|---|---|---|
| Code | GitHub repository | Public to read; Aaron merges |
| GitHub sign-in keys | None: no GitHub sign-in app is used (Aaron, Oct 28) | Nobody |
| The site's database login and keys | Made inside the database, kept in Supabase Vault, handed to the site by the key broker (route B) | The site, through the broker; never Claude |
| Posts on /talk and /join | GitHub Discussions | Public |
| Members, posts, agents, JEVs records | Supabase database | The site's restricted role and the JEVs gate's role, under row-level security |

## Known limits

- A break-in to the site code sees the cookies of whoever visits during the break-in, and can fake a visitor's location.
- The site signs in to the database as one login (`dog_web`); each H0 component acts as its own role only inside its own functions (RISKS.md RK168). H0b (105, not merged) moves the model-calling components into their own functions.
- The Edge Functions are deployed from a Claude session, not by a build service; the daily watch checks each one against main.

See harness/FACTS.md for the checked facts behind this page, and RISKS.md for the full risk register.
