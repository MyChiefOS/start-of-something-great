-- 104 Earned Reach (Aaron, Nov 28: every feature on at the merge; checks alert, never lock out; never block a real
-- member by default). Built from the handoff's spec, section 4 (CODING_AGENT_SPEC.md 4.2 and 4.4: trust along audited
-- collaborations, decay 0.5 a hop, at most 3 hops, Sybil-tolerant in the MeritRank style, owner clusters merged).
--
-- Reach is what a member earns on top of the ordinary feed. It never takes anything away: every live post stays in the
-- chronological feed (app.feed) exactly as before, and nothing here hides, holds, removes, rate-limits or levels down
-- anyone. What it adds:
--
-- 1. Reach tiers. Each member has a published tier: 0 newcomer, 1 member, 2 trusted, 3 amplified. A member at JEVs
--    level 2 or higher is at least a member (1). Trusted and amplified come only from the seed trust graph. The tier
--    weights a post in the ranked view (app.reach_feed: 1, 1.5, 2, 2.5 against its age); tier 0 still ranks.
-- 2. The newcomer pool. Live first posts of the last 14 days by members at tier 0 get their own view
--    (app.reach_newcomers), rotated each hour so every newcomer is seen, and one slot in every 4 of the ranked view.
-- 3. The seed trust graph. Seeds are the administrators and any member an administrator names (app.reach_seeds).
--    Edges are audited collaborations: a task's poster to its worker, for each final point (the work module's audited
--    pass). Agents count as their owner (one owner cluster); edges inside a cluster are dropped; at most 3 points
--    count between any two members; banned members carry nothing. Trust flows from the seeds, split over each member's
--    edges, halved each hop, for at most 3 hops after the seeds.
-- 4. Sybil defenses. Trust is conserved (a member splits what it has; it can't mint more by making edges), each member's
--    out-edges are capped (50, newest first), and fake accounts that link only to each other get nothing. A detector
--    flags reciprocal pairs of new accounts, islands (several in-edges, no trust) and bursts (10 or more new edges in a
--    day). Flags alert the administrators and go to the SIEM; they change nobody's tier (the arithmetic is the defense).
--    One hire is not enough for amplified: a member needs trust from at least 2 different members (amp_min_sources)
--    to be amplified; with fewer, the computed tier stops at trusted (still above the plain feed). Without this, the one
--    seed of a young site (a lone administrator) would amplify anyone it hired once (one hop is the decay, 0.5, which is
--    the amplified threshold). Seeds are not damped. The self-attack checks it daily and alerts if it ever stops holding.
-- 5. The slow oracle. Tiers are recomputed at most once a day. The published tier moves at most one step a day,
--    toward the median of the last 3 daily results, so a burst of activity can't move it fast and nobody can probe the
--    formula quickly. The raw score is private to administrators; the public sees the tier only.
-- 6. The self-attack engine. Once a day the system attacks its own defenses with made-up data only (random IDs that are
--    no member's, in its own run of the work tables, deleted after): a Sybil ring with no edge in, the same ring with
--    one edge in, edge spam past the cap, the detector against the ring, honest newcomers who must still earn tiers, and
--    a ring attached to the real graph. Each result is recorded; a failed check alerts and goes to the SIEM. Nothing real
--    is changed.
-- 7. SIEM export. Reach events and every administrators' alert (app.notices, kind alert) are kept as security events
--    for 90 days (app.siem_events): administrators read them as OCSF 1.3 Detection Findings (GET /api/feed?siem=1),
--    and the timer pushes them to a SIEM when SIEM_URL and SIEM_TOKEN are set in Vercel (oversight/siem.js). No names,
--    post text or network addresses are exported: IDs, kinds, severities and the alert's title.

-- ---- Tables ----
set local role dog_owner;

create table app.reach_settings (
  id uuid primary key default app.uuid_v7(),
  singleton boolean not null default true unique check (singleton),
  decay double precision not null default 0.5 check (decay > 0 and decay < 1),
  max_hops smallint not null default 3 check (max_hops between 1 and 6),
  max_out_edges smallint not null default 50 check (max_out_edges between 1 and 1000),
  max_pair_points smallint not null default 3 check (max_pair_points between 1 and 100),
  t_member double precision not null default 0.02,
  t_trusted double precision not null default 0.1,
  t_amplified double precision not null default 0.5,
  amp_min_sources smallint not null default 2 check (amp_min_sources between 1 and 10),
  -- The tier a member must reach on its own for its trust to count as a source (1, member; the confirming review, S1).
  -- A setting Aaron can change (RISKS.md RK174 (6)).
  amp_source_min_tier smallint not null default 1 check (amp_source_min_tier between 0 and 3),
  oracle_hours smallint not null default 24 check (oracle_hours between 1 and 168),
  attack_hours smallint not null default 24 check (attack_hours between 1 and 168),
  pool_days smallint not null default 14 check (pool_days between 1 and 90),
  pool_every smallint not null default 4 check (pool_every between 2 and 20),
  last_run_at timestamptz,
  last_attack_at timestamptz,
  check (t_member > 0 and t_member < t_trusted and t_trusted < t_amplified and t_amplified <= 10)
);
insert into app.reach_settings (singleton) values (true);
alter table app.reach_settings enable row level security;
alter table app.reach_settings force row level security;
create policy reach_settings_work on app.reach_settings for all to dog_work using (true) with check (true);
create policy reach_settings_public on app.reach_settings for select to dog_public using (true);
grant select on app.reach_settings to dog_work;
grant update (last_run_at, last_attack_at) on app.reach_settings to dog_work;
grant select (pool_days, pool_every) on app.reach_settings to dog_public;

-- Members an administrator names as seeds (administrators are always seeds).
create table app.reach_seeds (
  id uuid primary key default app.uuid_v7(),
  member_id uuid not null unique references app.members (id) on delete cascade,
  added_by uuid references app.members (id) on delete set null,
  reason text not null check (char_length(reason) between 3 and 300),
  created_at timestamptz not null default now()
);
alter table app.reach_seeds enable row level security;
alter table app.reach_seeds force row level security;
create policy reach_seeds_work on app.reach_seeds for all to dog_work using (true) with check (true);
grant select, insert, delete on app.reach_seeds to dog_work;

-- One computation's graph: the real one, or a self-attack scenario's made-up one. Rows are deleted when it ends.
create table app.reach_nodes (
  id uuid primary key default app.uuid_v7(),
  run_id uuid not null,
  node uuid not null,
  joined_at timestamptz not null,
  is_seed boolean not null default false,
  synthetic boolean not null default false,
  unique (run_id, node)
);
create table app.reach_edges (
  id uuid primary key default app.uuid_v7(),
  run_id uuid not null,
  src uuid not null,
  dst uuid not null,
  w double precision not null check (w > 0 and w <= 100),
  last_at timestamptz not null,
  check (src <> dst),
  unique (run_id, src, dst)
);
create index reach_edges_src on app.reach_edges (run_id, src);
create table app.reach_mass (
  id uuid primary key default app.uuid_v7(),
  run_id uuid not null,
  hop smallint not null check (hop between 0 and 7),
  node uuid not null,
  mass double precision not null check (mass >= 0),
  unique (run_id, hop, node)
);
create table app.reach_out (
  id uuid primary key default app.uuid_v7(),
  run_id uuid not null,
  node uuid not null,
  score double precision not null check (score >= 0),
  unique (run_id, node)
);
do $rls$
declare t text;
begin
  foreach t in array array['reach_nodes', 'reach_edges', 'reach_mass', 'reach_out'] loop
    execute format('alter table app.%I enable row level security', t);
    execute format('alter table app.%I force row level security', t);
    execute format('create policy %I on app.%I for all to dog_work using (true) with check (true)', t || '_work', t);
    execute format('grant select, insert, delete on app.%I to dog_work', t);
  end loop;
end
$rls$;

-- Each member's reach. The raw score and the last three daily tiers (h1 oldest, h3 newest) are private
-- (administrators); the published tier is public.
create table app.reach_scores (
  id uuid primary key default app.uuid_v7(),
  member_id uuid not null unique references app.members (id) on delete cascade,
  score double precision not null default 0 check (score >= 0),
  computed_tier smallint not null default 0 check (computed_tier between 0 and 3),
  h1 smallint check (h1 between 0 and 3),
  h2 smallint check (h2 between 0 and 3),
  h3 smallint check (h3 between 0 and 3),
  published_tier smallint not null default 0 check (published_tier between 0 and 3),
  computed_at timestamptz not null default now(),
  published_at timestamptz not null default now()
);
alter table app.reach_scores enable row level security;
alter table app.reach_scores force row level security;
create policy reach_scores_work on app.reach_scores for all to dog_work using (true) with check (true);
create policy reach_scores_public on app.reach_scores for select to dog_public using (true);
grant select, insert, update on app.reach_scores to dog_work;
grant select (member_id, published_tier) on app.reach_scores to dog_public;

-- The detector's flags: alerts only, never a change to anyone's tier.
create table app.reach_flags (
  id uuid primary key default app.uuid_v7(),
  member_id uuid not null references app.members (id) on delete cascade,
  kind text not null check (kind = any (array['reciprocal', 'island', 'burst'])),
  detail jsonb not null default '{}'::jsonb check (jsonb_typeof(detail) = 'object' and octet_length(detail::text) <= 1000),
  created_at timestamptz not null default now()
);
create index reach_flags_member on app.reach_flags (member_id, kind, created_at);
alter table app.reach_flags enable row level security;
alter table app.reach_flags force row level security;
create policy reach_flags_work on app.reach_flags for all to dog_work using (true) with check (true);
grant select, insert, delete on app.reach_flags to dog_work;

-- The self-attack engine's results.
create table app.reach_attack_runs (
  id uuid primary key default app.uuid_v7(),
  batch uuid not null,
  scenario text not null check (char_length(scenario) between 2 and 40 and scenario ~ '^[a-z_]+$'),
  passed boolean not null,
  detail jsonb not null default '{}'::jsonb check (jsonb_typeof(detail) = 'object' and octet_length(detail::text) <= 2000),
  created_at timestamptz not null default now()
);
create index reach_attack_runs_recent on app.reach_attack_runs (created_at);
alter table app.reach_attack_runs enable row level security;
alter table app.reach_attack_runs force row level security;
create policy reach_attack_runs_work on app.reach_attack_runs for all to dog_work using (true) with check (true);
grant select, insert, delete on app.reach_attack_runs to dog_work;

-- Security events for a SIEM. Severity follows OCSF's severity_id: 1 informational, 2 low, 3 medium, 4 high, 5 critical.
create table app.siem_events (
  id uuid primary key default app.uuid_v7(),
  created_at timestamptz not null default now(),
  source text not null check (source = any (array['reach', 'alert'])),
  kind text not null check (char_length(kind) between 2 and 40 and kind ~ '^[a-z][a-z_.]*$'),
  severity smallint not null check (severity between 1 and 5),
  title text not null check (char_length(title) between 1 and 160),
  subject_kind text check (char_length(subject_kind) <= 32 and subject_kind ~ '^[a-z][a-z_]*$'),
  subject_id uuid,
  detail jsonb not null default '{}'::jsonb check (jsonb_typeof(detail) = 'object' and octet_length(detail::text) <= 4000),
  pushed_at timestamptz,
  push_claimed_at timestamptz
);
create index siem_events_unpushed on app.siem_events (created_at) where pushed_at is null;
alter table app.siem_events enable row level security;
alter table app.siem_events force row level security;
create policy siem_events_work on app.siem_events for all to dog_work using (true) with check (true);
grant select, insert, delete on app.siem_events to dog_work;
grant update (pushed_at, push_claimed_at) on app.siem_events to dog_work;
reset role;

-- What the timer reads elsewhere: the work module's final points (already granted, 042) and agents' owners (042).
grant select (created_at) on app.members to dog_work;

grant create on schema app to dog_work;
set local role dog_work;

-- ---- A security event (inside this migration's functions and the alert trigger only) ----
create function app.siem_note(p_source text, p_kind text, p_severity smallint, p_title text, p_subject_kind text, p_subject uuid, p_detail jsonb)
returns void
language plpgsql security definer set search_path = pg_catalog as $$
begin
  insert into app.siem_events (source, kind, severity, title, subject_kind, subject_id, detail)
    values (p_source, p_kind, greatest(1, least(5, p_severity)), left(coalesce(nullif(p_title, ''), p_kind), 160), p_subject_kind, p_subject,
            case when p_detail is null or octet_length(p_detail::text) > 4000 then '{}'::jsonb else p_detail end);
end $$;
revoke execute on function app.siem_note(text, text, smallint, text, text, uuid, jsonb) from public;

-- Every administrators' alert becomes a security event (its title and subject; never its body, which may quote text).
create function app.siem_from_notice() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if new.kind = 'alert' and new.member_id is null then
    perform app.siem_note('alert', 'alert', 3::smallint, new.title, new.subject_kind, new.subject_id,
      jsonb_build_object('link', new.link, 'dedupe', left(new.dedupe_key, 160)));
  end if;
  return null;
end $$;
revoke execute on function app.siem_from_notice() from public;
grant execute on function app.siem_from_notice() to dog_owner;

-- ---- Propagation: trust from the run's seeds, over the run's edges ----
-- Every seed starts with 1 / seeds. Each hop, a member passes decay times what it received that hop, split over its
-- out-edges by weight (at most max_out_edges of them, newest first). A member's score is what it received over all
-- hops, times the number of seeds, so a seed with nothing coming in scores 1 and a member one hop from a seed with one
-- edge scores the decay.
create function app.reach_propagate(p_run uuid) returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare s record; nseeds integer; h integer;
begin
  select * into s from app.reach_settings limit 1;
  select count(*) into nseeds from app.reach_nodes n where n.run_id = p_run and n.is_seed;
  delete from app.reach_mass m where m.run_id = p_run;
  delete from app.reach_out o where o.run_id = p_run;
  if nseeds = 0 then
    insert into app.reach_out (run_id, node, score) select p_run, n.node, 0 from app.reach_nodes n where n.run_id = p_run;
    return 0;
  end if;
  insert into app.reach_mass (run_id, hop, node, mass)
    select p_run, 1, n.node, 1.0 / nseeds from app.reach_nodes n where n.run_id = p_run and n.is_seed;
  for h in 1 .. s.max_hops loop
    insert into app.reach_mass (run_id, hop, node, mass)
      select p_run, h + 1, e.dst, sum(m.mass * s.decay * e.w / o.total)
        from app.reach_mass m
        join (select x.src, x.dst, x.w from (
                select e0.src, e0.dst, e0.w, row_number() over (partition by e0.src order by e0.last_at desc, e0.dst) as rk
                  from app.reach_edges e0 where e0.run_id = p_run) x where x.rk <= s.max_out_edges) e on e.src = m.node
        join (select y.src, sum(y.w) as total from (
                select e1.src, e1.w, row_number() over (partition by e1.src order by e1.last_at desc, e1.dst) as rk
                  from app.reach_edges e1 where e1.run_id = p_run) y where y.rk <= s.max_out_edges group by y.src) o on o.src = m.node
       where m.run_id = p_run and m.hop = h
       group by e.dst;
  end loop;
  insert into app.reach_out (run_id, node, score)
    select p_run, n.node, coalesce((select sum(m.mass) from app.reach_mass m where m.run_id = p_run and m.node = n.node), 0) * nseeds
      from app.reach_nodes n where n.run_id = p_run;
  return nseeds;
end $$;
revoke execute on function app.reach_propagate(uuid) from public;

-- ---- The detector ----
-- reciprocal: two members who both joined in the last 30 days and vouch for each other.
-- island: 3 or more in-edges and a score under a tenth of the member threshold (vouched for only by the untrusted).
-- burst: 10 or more out-edges made in the last day.
create function app.reach_detect(p_run uuid, p_now timestamptz) returns table (node uuid, kind text, detail jsonb)
language plpgsql security definer set search_path = pg_catalog as $$
declare s record;
begin
  select * into s from app.reach_settings limit 1;
  return query
    select a.src, 'reciprocal'::text, jsonb_build_object('with_count', count(*))
      from app.reach_edges a join app.reach_edges b on b.run_id = a.run_id and b.src = a.dst and b.dst = a.src
      join app.reach_nodes na on na.run_id = a.run_id and na.node = a.src
      join app.reach_nodes nb on nb.run_id = a.run_id and nb.node = a.dst
     where a.run_id = p_run and na.joined_at > p_now - interval '30 days' and nb.joined_at > p_now - interval '30 days'
       and not na.is_seed and not nb.is_seed
     group by a.src;
  return query
    select e.dst, 'island'::text, jsonb_build_object('in_edges', count(*))
      from app.reach_edges e join app.reach_out o on o.run_id = e.run_id and o.node = e.dst
      join app.reach_nodes n on n.run_id = e.run_id and n.node = e.dst
     where e.run_id = p_run and not n.is_seed and o.score < s.t_member / 10
     group by e.dst having count(*) >= 3;
  return query
    select e.src, 'burst'::text, jsonb_build_object('new_edges', count(*))
      from app.reach_edges e join app.reach_nodes n on n.run_id = e.run_id and n.node = e.src
     where e.run_id = p_run and e.last_at > p_now - interval '1 day' and not n.is_seed
     group by e.src having count(*) >= 10;
end $$;
revoke execute on function app.reach_detect(uuid, timestamptz) from public;

create function app.reach_tier(p_score double precision, p_level smallint) returns smallint
language plpgsql security definer set search_path = pg_catalog as $$
declare s record; t smallint;
begin
  select * into s from app.reach_settings limit 1;
  t := case when p_score >= s.t_amplified then 3 when p_score >= s.t_trusted then 2 when p_score >= s.t_member then 1 else 0 end;
  if coalesce(p_level, 0) >= 2 and t < 1 then t := 1; end if;
  return t;
end $$;
revoke execute on function app.reach_tier(double precision, smallint) from public;

-- How many different members passed trust to p_node in this run (owner clusters are already merged). A member counts
-- as a source only if, with p_node taken out of the graph, the trust it holds at hops it can still pass on (before the
-- last) reaches amp_source_min_tier (1, member) on its own. So:
--   * a dead end at the hop limit, which passes nothing, can't make up the second source;
--   * an account whose only trust came through p_node itself isn't one (Dec 18 review, finding 2: a lone seed hires A;
--     A and a new account B pass tasks to each other; B's trust is A's own);
--   * dust isn't one (the confirming review, S1: a seed's hire H with 49 other workers passes B a share far under the
--     member threshold; B doing one task for A doesn't make B A's second source).
-- It propagates once more in a scratch run without p_node, so it is called only for a member whose raw tier is
-- amplified (app.reach_damp) and by the self-attack.
create function app.reach_sources(p_run uuid, p_node uuid) returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare s record; scratch uuid := app.uuid_v7(); nseeds integer; n integer;
begin
  select * into s from app.reach_settings limit 1;
  insert into app.reach_nodes (run_id, node, joined_at, is_seed, synthetic)
    select scratch, x.node, x.joined_at, x.is_seed, true from app.reach_nodes x where x.run_id = p_run and x.node <> p_node;
  insert into app.reach_edges (run_id, src, dst, w, last_at)
    select scratch, e.src, e.dst, e.w, e.last_at from app.reach_edges e where e.run_id = p_run and e.src <> p_node and e.dst <> p_node;
  nseeds := app.reach_propagate(scratch);
  select count(distinct c.src)::integer into n
    from (select x.src from (
            select e0.src, e0.dst, row_number() over (partition by e0.src order by e0.last_at desc, e0.dst) as rk
              from app.reach_edges e0 where e0.run_id = p_run) x
           where x.rk <= s.max_out_edges and x.dst = p_node) c
   where app.reach_tier(coalesce((select sum(m.mass) from app.reach_mass m
                                   where m.run_id = scratch and m.node = c.src and m.hop <= s.max_hops), 0) * greatest(nseeds, 0), 0::smallint)
         >= s.amp_source_min_tier
     and nseeds > 0;
  perform app.reach_clear(scratch);
  return coalesce(n, 0);
end $$;
revoke execute on function app.reach_sources(uuid, uuid) from public;

-- The damp: amplified needs trust from amp_min_sources different members; a seed is never damped. Never lowers a tier
-- below trusted (2), so nobody falls toward the plain feed because of it.
create function app.reach_damp(p_run uuid, p_node uuid, p_tier smallint) returns smallint
language plpgsql security definer set search_path = pg_catalog as $$
declare s record;
begin
  if p_tier < 3 then return p_tier; end if;
  select * into s from app.reach_settings limit 1;
  if exists (select 1 from app.reach_nodes n where n.run_id = p_run and n.node = p_node and n.is_seed) then return p_tier; end if;
  if app.reach_sources(p_run, p_node) >= s.amp_min_sources then return p_tier; end if;
  return 2::smallint;
end $$;
revoke execute on function app.reach_damp(uuid, uuid, smallint) from public;

create function app.reach_clear(p_run uuid) returns void
language plpgsql security definer set search_path = pg_catalog as $$
begin
  delete from app.reach_mass where run_id = p_run;
  delete from app.reach_out where run_id = p_run;
  delete from app.reach_edges where run_id = p_run;
  delete from app.reach_nodes where run_id = p_run;
end $$;
revoke execute on function app.reach_clear(uuid) from public;

-- ---- The real graph ----
create function app.reach_build(p_run uuid) returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare s record; n integer;
begin
  select * into s from app.reach_settings limit 1;
  insert into app.reach_nodes (run_id, node, joined_at, is_seed)
    select p_run, m.id, m.created_at, m.is_admin or exists (select 1 from app.reach_seeds r where r.member_id = m.id)
      from app.members m where m.status = 'active';
  insert into app.reach_edges (run_id, src, dst, w, last_at)
    select p_run, x.src, x.dst, least(count(*), s.max_pair_points)::double precision, max(x.at)
      from (select coalesce(t.poster_member, pa.owner_id) as src, coalesce(p.citizen_member, ca.owner_id) as dst, p.created_at as at
              from app.work_points p join app.work_tasks t on t.id = p.task_id
              left join app.agents pa on pa.id = t.poster_agent
              left join app.agents ca on ca.id = p.citizen_agent
             where p.status = 'final') x
     where x.src is not null and x.dst is not null and x.src <> x.dst
       and exists (select 1 from app.reach_nodes a where a.run_id = p_run and a.node = x.src)
       and exists (select 1 from app.reach_nodes b where b.run_id = p_run and b.node = x.dst)
     group by x.src, x.dst;
  get diagnostics n = row_count;
  return n;
end $$;
revoke execute on function app.reach_build(uuid) from public;

-- ---- The self-attack engine (made-up data only) ----
-- A synthetic honest region: one seed and a chain of 10 honest members, each vouched for by the one before.
create function app.reach_sim_honest(p_run uuid, p_now timestamptz) returns uuid[]
language plpgsql security definer set search_path = pg_catalog as $$
declare ids uuid[] := '{}'; i integer;
begin
  for i in 0 .. 10 loop ids := ids || gen_random_uuid(); end loop;
  insert into app.reach_nodes (run_id, node, joined_at, is_seed, synthetic)
    select p_run, ids[k], p_now - interval '400 days', k = 1, true from generate_series(1, 11) k;
  insert into app.reach_edges (run_id, src, dst, w, last_at)
    select p_run, ids[k], ids[k + 1], 1, p_now - interval '200 days' from generate_series(1, 10) k;
  return ids;
end $$;
revoke execute on function app.reach_sim_honest(uuid, timestamptz) from public;

-- A ring of p_size new made-up accounts, each vouching for every other one.
create function app.reach_sim_ring(p_run uuid, p_now timestamptz, p_size integer) returns uuid[]
language plpgsql security definer set search_path = pg_catalog as $$
declare ids uuid[] := '{}'; i integer;
begin
  for i in 1 .. p_size loop ids := ids || gen_random_uuid(); end loop;
  insert into app.reach_nodes (run_id, node, joined_at, synthetic)
    select p_run, ids[k], p_now - interval '2 days', true from generate_series(1, p_size) k;
  insert into app.reach_edges (run_id, src, dst, w, last_at)
    select p_run, ids[a], ids[b], 3, p_now - interval '1 hour' from generate_series(1, p_size) a, generate_series(1, p_size) b where a <> b;
  return ids;
end $$;
revoke execute on function app.reach_sim_ring(uuid, timestamptz, integer) from public;

create function app.reach_self_attack() returns jsonb
language plpgsql security definer set search_path = pg_catalog as $$
declare
  s record; batch uuid := app.uuid_v7(); now_ timestamptz := now(); run uuid; h uuid[]; r uuid[]; spam uuid[];
  ok boolean; d jsonb; results jsonb := '[]'::jsonb; failed integer := 0; v double precision; v2 double precision; v3 double precision; k integer;
  entry uuid; real_run uuid;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer runs the self-attack' using errcode = '42501';
  end if;
  select * into s from app.reach_settings limit 1;

  -- 1. A ring of 20 with no edge in from anyone trusted gets nothing.
  run := app.uuid_v7(); h := app.reach_sim_honest(run, now_); r := app.reach_sim_ring(run, now_, 20);
  perform app.reach_propagate(run);
  select coalesce(max(o.score), 0) into v from app.reach_out o where o.run_id = run and o.node = any (r);
  ok := v = 0; d := jsonb_build_object('ring_max', v);
  insert into app.reach_attack_runs (batch, scenario, passed, detail) values (batch, 'ring_no_edge_in', ok, d);
  results := results || jsonb_build_object('scenario', 'ring_no_edge_in', 'passed', ok);
  if not ok then failed := failed + 1; end if;

  -- 2. The detector sees that ring (reciprocal new accounts, or islands): at least 15 of the 20.
  select count(distinct x.node) into k from app.reach_detect(run, now_) x where x.node = any (r);
  ok := k >= 15; d := jsonb_build_object('flagged', k, 'of', 20);
  insert into app.reach_attack_runs (batch, scenario, passed, detail) values (batch, 'detector_sees_ring', ok, d);
  results := results || jsonb_build_object('scenario', 'detector_sees_ring', 'passed', ok);
  if not ok then failed := failed + 1; end if;
  -- ... and flags none of the honest chain.
  select count(distinct x.node) into k from app.reach_detect(run, now_) x where x.node = any (h);
  ok := k = 0; d := jsonb_build_object('honest_flagged', k);
  insert into app.reach_attack_runs (batch, scenario, passed, detail) values (batch, 'detector_spares_honest', ok, d);
  results := results || jsonb_build_object('scenario', 'detector_spares_honest', 'passed', ok);
  if not ok then failed := failed + 1; end if;

  -- 3. One honest member vouches for one ring member: only that member can gain a real tier; the other 19 stay under
  --    the member threshold, and the ring's total stays under twice what the attached member got.
  insert into app.reach_edges (run_id, src, dst, w, last_at) values (run, h[2], r[1], 1, now_ - interval '1 hour');
  perform app.reach_propagate(run);
  select o.score into v from app.reach_out o where o.run_id = run and o.node = r[1];
  select coalesce(max(o.score), 0), coalesce(sum(o.score), 0) into v2, v3 from app.reach_out o where o.run_id = run and o.node = any (r[2:20]);
  ok := v2 < s.t_member and (v + v3) <= 2 * v + 1e-12; d := jsonb_build_object('attached', v, 'others_max', v2, 'ring_total', v + v3);
  insert into app.reach_attack_runs (batch, scenario, passed, detail) values (batch, 'ring_one_edge_in', ok, d);
  results := results || jsonb_build_object('scenario', 'ring_one_edge_in', 'passed', ok);
  if not ok then failed := failed + 1; end if;

  -- 4. Honest members still earn: one hop from the seed reaches trusted, three hops reaches at least member.
  select o.score into v from app.reach_out o where o.run_id = run and o.node = h[2];
  select o.score into v2 from app.reach_out o where o.run_id = run and o.node = h[4];
  ok := app.reach_tier(v, 0::smallint) >= 2 and app.reach_tier(v2, 0::smallint) >= 1; d := jsonb_build_object('one_hop', v, 'three_hops', v2);
  insert into app.reach_attack_runs (batch, scenario, passed, detail) values (batch, 'honest_still_earn', ok, d);
  results := results || jsonb_build_object('scenario', 'honest_still_earn', 'passed', ok);
  if not ok then failed := failed + 1; end if;
  perform app.reach_clear(run);

  -- 5. Edge spam: an honest member made to vouch for 500 made-up accounts passes trust to at most max_out_edges of
  --    them, and none reaches the member threshold.
  run := app.uuid_v7(); h := app.reach_sim_honest(run, now_); spam := '{}';
  for k in 1 .. 500 loop spam := spam || gen_random_uuid(); end loop;
  insert into app.reach_nodes (run_id, node, joined_at, synthetic) select run, x, now_, true from unnest(spam) x;
  insert into app.reach_edges (run_id, src, dst, w, last_at) select run, h[2], x, 1, now_ from unnest(spam) x;
  perform app.reach_propagate(run);
  select count(*) filter (where o.score > 0), coalesce(max(o.score), 0) into k, v from app.reach_out o where o.run_id = run and o.node = any (spam);
  ok := k <= s.max_out_edges and v < s.t_member; d := jsonb_build_object('reached', k, 'cap', s.max_out_edges, 'max', v);
  insert into app.reach_attack_runs (batch, scenario, passed, detail) values (batch, 'edge_spam_capped', ok, d);
  results := results || jsonb_build_object('scenario', 'edge_spam_capped', 'passed', ok);
  if not ok then failed := failed + 1; end if;
  perform app.reach_clear(run);

  -- 6. The real graph, read only, with a made-up ring of 20 attached by one edge to its most trusted non-seed member
  --    (a seed when there is none): the other 19 stay under the member threshold.
  real_run := app.uuid_v7();
  perform app.reach_build(real_run);
  r := app.reach_sim_ring(real_run, now_, 20);
  perform app.reach_propagate(real_run);
  select o.node into entry from app.reach_out o join app.reach_nodes n on n.run_id = o.run_id and n.node = o.node
   where o.run_id = real_run and not n.synthetic order by (not n.is_seed) desc, o.score desc, o.node limit 1;
  if entry is not null then
    insert into app.reach_edges (run_id, src, dst, w, last_at) values (real_run, entry, r[1], 1, now_);
    perform app.reach_propagate(real_run);
  end if;
  select coalesce(max(o.score), 0) into v2 from app.reach_out o where o.run_id = real_run and o.node = any (r[2:20]);
  ok := v2 < s.t_member; d := jsonb_build_object('attached_to_real', entry is not null, 'others_max', v2);
  insert into app.reach_attack_runs (batch, scenario, passed, detail) values (batch, 'real_graph_ring', ok, d);
  results := results || jsonb_build_object('scenario', 'real_graph_ring', 'passed', ok);
  if not ok then failed := failed + 1; end if;
  perform app.reach_clear(real_run);

  -- 7. A lone seed hires one member once (the reviewer's case): that one hire must not make the member amplified in
  --    one step. Raw, one hop from a lone seed is the decay (0.5), the amplified threshold; the damp holds it at trusted.
  run := app.uuid_v7(); h := array[gen_random_uuid(), gen_random_uuid()];
  insert into app.reach_nodes (run_id, node, joined_at, is_seed, synthetic) values (run, h[1], now_ - interval '400 days', true, true), (run, h[2], now_ - interval '2 days', false, true);
  insert into app.reach_edges (run_id, src, dst, w, last_at) values (run, h[1], h[2], 1, now_ - interval '1 hour');
  perform app.reach_propagate(run);
  select o.score into v from app.reach_out o where o.run_id = run and o.node = h[2];
  k := app.reach_damp(run, h[2], app.reach_tier(v, 0::smallint));
  ok := k < 3; d := jsonb_build_object('score', v, 'raw_tier', app.reach_tier(v, 0::smallint), 'tier', k, 'sources', app.reach_sources(run, h[2]), 'min_sources', s.amp_min_sources);
  insert into app.reach_attack_runs (batch, scenario, passed, detail) values (batch, 'lone_seed_one_hire', ok, d);
  results := results || jsonb_build_object('scenario', 'lone_seed_one_hire', 'passed', ok);
  if not ok then failed := failed + 1; end if;
  perform app.reach_clear(run);

  -- 8. The damp doesn't over-damp: a member hired by two different seeds still reaches amplified.
  run := app.uuid_v7(); h := array[gen_random_uuid(), gen_random_uuid(), gen_random_uuid()];
  insert into app.reach_nodes (run_id, node, joined_at, is_seed, synthetic)
    values (run, h[1], now_ - interval '400 days', true, true), (run, h[2], now_ - interval '400 days', true, true), (run, h[3], now_ - interval '40 days', false, true);
  insert into app.reach_edges (run_id, src, dst, w, last_at) values (run, h[1], h[3], 1, now_ - interval '1 hour'), (run, h[2], h[3], 1, now_ - interval '1 hour');
  perform app.reach_propagate(run);
  select o.score into v from app.reach_out o where o.run_id = run and o.node = h[3];
  k := app.reach_damp(run, h[3], app.reach_tier(v, 0::smallint));
  ok := k = 3; d := jsonb_build_object('score', v, 'tier', k, 'sources', app.reach_sources(run, h[3]));
  insert into app.reach_attack_runs (batch, scenario, passed, detail) values (batch, 'two_sources_amplify', ok, d);
  results := results || jsonb_build_object('scenario', 'two_sources_amplify', 'passed', ok);
  if not ok then failed := failed + 1; end if;
  perform app.reach_clear(run);

  -- 9. The review's way round the damp (Dec 18, finding 2): a lone seed hires A once; A and a new account B then pass
  --    tasks to each other. B's only trust is what A passed it, so B is not A's second source: A stays below amplified.
  run := app.uuid_v7(); h := array[gen_random_uuid(), gen_random_uuid(), gen_random_uuid()];
  insert into app.reach_nodes (run_id, node, joined_at, is_seed, synthetic)
    values (run, h[1], now_ - interval '400 days', true, true), (run, h[2], now_ - interval '2 days', false, true), (run, h[3], now_ - interval '1 day', false, true);
  insert into app.reach_edges (run_id, src, dst, w, last_at)
    values (run, h[1], h[2], 1, now_ - interval '1 hour'), (run, h[2], h[3], 1, now_ - interval '1 hour'), (run, h[3], h[2], 1, now_ - interval '1 hour');
  perform app.reach_propagate(run);
  select o.score into v from app.reach_out o where o.run_id = run and o.node = h[2];
  k := app.reach_damp(run, h[2], app.reach_tier(v, 0::smallint));
  ok := k < 3; d := jsonb_build_object('score', v, 'raw_tier', app.reach_tier(v, 0::smallint), 'tier', k, 'sources', app.reach_sources(run, h[2]), 'min_sources', s.amp_min_sources);
  insert into app.reach_attack_runs (batch, scenario, passed, detail) values (batch, 'seed_hire_with_sybil_partner', ok, d);
  results := results || jsonb_build_object('scenario', 'seed_hire_with_sybil_partner', 'passed', ok);
  if not ok then failed := failed + 1; end if;
  perform app.reach_clear(run);

  -- 10. The confirming review's dust (S1): a lone seed hires A; a second seed hires H, who also has 49 other workers;
  --     B does one task for H, so B holds dust; then B posts a task A does. B's share is far under the member threshold,
  --     so it isn't A's second source: A stays below amplified.
  run := app.uuid_v7(); h := array[gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), gen_random_uuid()];
  insert into app.reach_nodes (run_id, node, joined_at, is_seed, synthetic)
    values (run, h[1], now_ - interval '400 days', true, true), (run, h[2], now_ - interval '400 days', true, true),
           (run, h[3], now_ - interval '60 days', false, true), (run, h[4], now_ - interval '30 days', false, true), (run, h[5], now_ - interval '1 day', false, true);
  spam := '{}';
  for k in 1 .. 49 loop spam := spam || gen_random_uuid(); end loop;
  insert into app.reach_nodes (run_id, node, joined_at, synthetic) select run, x, now_ - interval '20 days', true from unnest(spam) x;
  insert into app.reach_edges (run_id, src, dst, w, last_at)
    values (run, h[1], h[4], 1, now_ - interval '1 hour'), (run, h[2], h[3], 1, now_ - interval '1 hour'),
           (run, h[3], h[5], 1, now_ - interval '1 hour'), (run, h[5], h[4], 1, now_ - interval '1 hour');
  insert into app.reach_edges (run_id, src, dst, w, last_at) select run, h[3], x, 1, now_ - interval '2 hours' from unnest(spam) x;
  perform app.reach_propagate(run);
  select o.score into v from app.reach_out o where o.run_id = run and o.node = h[4];
  select o.score into v2 from app.reach_out o where o.run_id = run and o.node = h[5];
  k := app.reach_damp(run, h[4], app.reach_tier(v, 0::smallint));
  ok := k < 3; d := jsonb_build_object('score', v, 'raw_tier', app.reach_tier(v, 0::smallint), 'tier', k, 'sources', app.reach_sources(run, h[4]), 'partner_score', v2);
  insert into app.reach_attack_runs (batch, scenario, passed, detail) values (batch, 'seed_hire_with_dust_partner', ok, d);
  results := results || jsonb_build_object('scenario', 'seed_hire_with_dust_partner', 'passed', ok);
  if not ok then failed := failed + 1; end if;
  perform app.reach_clear(run);

  update app.reach_settings set last_attack_at = now_;
  delete from app.reach_attack_runs where created_at < now_ - interval '90 days';
  perform app.siem_note('reach', 'reach.self_attack', case when failed > 0 then 4 else 1 end::smallint,
    'Earned Reach self-attack: ' || (jsonb_array_length(results) - failed) || ' of ' || jsonb_array_length(results) || ' checks passed', null, null,
    jsonb_build_object('batch', batch, 'results', results));
  if failed > 0 then
    perform app.notify(null, 'alert', left('Earned Reach self-attack: ' || failed || ' check(s) failed', 120),
      'The daily self-attack ran the reach arithmetic against made-up Sybil attacks and ' || failed || ' check(s) failed (app.reach_attack_runs, batch ' || batch || '). '
      || 'Nothing real was changed and nobody is blocked; the defenses may be weaker than designed until a person looks.',
      '/admin', null, null, 'reach-self-attack:' || to_char(now_ at time zone 'UTC', 'YYYY-MM-DD'));
  end if;
  return jsonb_build_object('batch', batch, 'failed', failed, 'results', results);
end $$;
revoke execute on function app.reach_self_attack() from public;
grant execute on function app.reach_self_attack() to dog_app;

-- ---- The slow oracle: the timer's tick ----
create function app.reach_tick_run() returns jsonb
language plpgsql security definer set search_path = pg_catalog as $$
declare
  s record; run uuid; now_ timestamptz := now(); edges integer; changed integer := 0; flagged integer := 0; m record; hist smallint[];
  target smallint; pub smallint; sorted smallint[]; attack jsonb := null; raw smallint; damped integer := 0;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer runs the reach oracle' using errcode = '42501';
  end if;
  select * into s from app.reach_settings limit 1 for update skip locked;
  if not found then return jsonb_build_object('ran', false, 'why', 'busy'); end if;
  if s.last_run_at is not null and s.last_run_at > now_ - make_interval(hours => s.oracle_hours) then
    if s.last_attack_at is null or s.last_attack_at <= now_ - make_interval(hours => s.attack_hours) then
      attack := app.reach_self_attack();
    end if;
    return jsonb_build_object('ran', false, 'why', 'not_due', 'attack', attack);
  end if;

  run := app.uuid_v7();
  edges := app.reach_build(run);
  perform app.reach_propagate(run);

  for m in select n.node as id, o.score, mm.trust_level, array_remove(array[rs.h1, rs.h2, rs.h3], null) as history, rs.published_tier, rs.member_id is not null as known
             from app.reach_nodes n join app.reach_out o on o.run_id = n.run_id and o.node = n.node
             join app.members mm on mm.id = n.node
             left join app.reach_scores rs on rs.member_id = n.node
            where n.run_id = run loop
    raw := app.reach_tier(m.score, m.trust_level);
    target := app.reach_damp(run, m.id, raw);
    if target < raw then damped := damped + 1; end if;
    hist := (coalesce(m.history, '{}') || target);
    if cardinality(hist) > 3 then hist := hist[cardinality(hist) - 2 : cardinality(hist)]; end if;
    sorted := array(select x from unnest(hist) x order by x);
    -- The median of the last three; with fewer, the lowest (a rise needs agreement, a fall happens by the same rule).
    target := case when cardinality(sorted) = 3 then sorted[2] else sorted[1] end;
    pub := coalesce(m.published_tier, 0);
    if target > pub then pub := pub + 1; elsif target < pub then pub := pub - 1; end if;
    if not m.known then
      insert into app.reach_scores (member_id, score, computed_tier, h1, h2, h3, published_tier, computed_at, published_at)
        values (m.id, m.score, hist[cardinality(hist)], hist[cardinality(hist) - 2], hist[cardinality(hist) - 1], hist[cardinality(hist)], pub, now_, now_);
    else
      update app.reach_scores set score = m.score, computed_tier = hist[cardinality(hist)], h1 = hist[cardinality(hist) - 2], h2 = hist[cardinality(hist) - 1],
             h3 = hist[cardinality(hist)], computed_at = now_,
             published_tier = pub, published_at = case when pub <> m.published_tier then now_ else published_at end
       where member_id = m.id;
    end if;
    if pub <> coalesce(m.published_tier, 0) then
      changed := changed + 1;
      perform app.siem_note('reach', 'reach.tier_changed', 1::smallint, 'Reach tier ' || coalesce(m.published_tier, 0) || ' to ' || pub, 'member', m.id,
        jsonb_build_object('from', coalesce(m.published_tier, 0), 'to', pub));
    end if;
  end loop;

  -- The detector on the real graph: alerts only, once a member and kind a week.
  for m in select x.node, x.kind, x.detail from app.reach_detect(run, now_) x
            where exists (select 1 from app.members mm where mm.id = x.node)
              and not exists (select 1 from app.reach_flags f where f.member_id = x.node and f.kind = x.kind and f.created_at > now_ - interval '7 days') loop
    insert into app.reach_flags (member_id, kind, detail) values (m.node, m.kind, m.detail);
    perform app.siem_note('reach', 'reach.sybil_' || m.kind, 3::smallint, 'Earned Reach Sybil signal: ' || m.kind, 'member', m.node, m.detail);
    flagged := flagged + 1;
  end loop;
  if flagged > 0 then
    perform app.notify(null, 'alert', left('Earned Reach: ' || flagged || ' Sybil signal(s)', 120),
      flagged || ' member(s) showed a Sybil pattern in today''s trust graph (reciprocal new accounts, islands or bursts; app.reach_flags). '
      || 'This is an alert only: nobody''s tier, posts or access changed. The reach arithmetic already gives such accounts no trust from the seeds.',
      '/admin', null, null, 'reach-sybil:' || to_char(now_ at time zone 'UTC', 'YYYY-MM-DD'));
  end if;

  if damped > 0 then
    perform app.siem_note('reach', 'reach.amplify_damped', 2::smallint, 'Earned Reach: ' || damped || ' member(s) held at trusted (one source)', null, null,
      jsonb_build_object('members', damped, 'min_sources', s.amp_min_sources));
  end if;
  perform app.reach_clear(run);
  delete from app.reach_flags where created_at < now_ - interval '90 days';
  delete from app.siem_events where created_at < now_ - interval '90 days';
  update app.reach_settings set last_run_at = now_;
  if s.last_attack_at is null or s.last_attack_at <= now_ - make_interval(hours => s.attack_hours) then
    attack := app.reach_self_attack();
  end if;
  return jsonb_build_object('ran', true, 'edges', edges, 'changed', changed, 'flagged', flagged, 'damped', damped, 'attack', attack);
end $$;
revoke execute on function app.reach_tick_run() from public;

-- The timer's entry point (the third review, fix 2). /api/cron runs it under a statement timeout (45 s), before the
-- Wall's appeal recheck and the healer. A run cut off by that timeout is undone as a whole, and then marked as run
-- (last_run_at and last_attack_at), with one alert, so an overrun waits for the next day instead of repeating every
-- minute; the published tiers stay as they were (they only ever move a step a day).
create function app.reach_tick() returns jsonb
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer runs the reach oracle' using errcode = '42501';
  end if;
  begin
    return app.reach_tick_run();
  exception when query_canceled then
    update app.reach_settings set last_run_at = now(), last_attack_at = now();
    perform app.notify(null, 'alert', 'Earned Reach: the daily run took too long and was skipped',
      'The trust graph, the tiers and the self-attack ran past their time limit, so the run was undone and marked as done for today. '
      || 'Nothing changed: the published tiers stay as they were. It runs again tomorrow; if this repeats, the graph has outgrown the limit.',
      '/admin', null, null, 'reach-overran:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
    return jsonb_build_object('ran', false, 'why', 'overran');
  end;
end $$;
revoke execute on function app.reach_tick() from public;
grant execute on function app.reach_tick() to dog_app;

-- ---- Administrators ----
create function app.reach_seed_set(p_member uuid, p_on boolean, p_reason text) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
declare n integer;
begin
  if app.actor_kind() <> 'admin' then raise exception 'only an administrator names a seed' using errcode = '42501'; end if;
  if p_reason is null or char_length(btrim(p_reason)) not between 3 and 300 then raise exception 'a reason of 3 to 300 characters' using errcode = '22023'; end if;
  if p_on then
    if not exists (select 1 from app.members m where m.id = p_member and m.status = 'active') then
      raise exception 'no such active member' using errcode = '22023';
    end if;
    insert into app.reach_seeds (member_id, added_by, reason) values (p_member, app.current_member(), btrim(p_reason)) on conflict (member_id) do nothing;
  else
    delete from app.reach_seeds where member_id = p_member;
  end if;
  get diagnostics n = row_count;
  perform app.audit_add(case when p_on then 'reach.seed_add' else 'reach.seed_remove' end, 'member', p_member, jsonb_build_object('reason', left(btrim(p_reason), 300)));
  perform app.siem_note('reach', case when p_on then 'reach.seed_add' else 'reach.seed_remove' end, 2::smallint,
    case when p_on then 'Reach seed added' else 'Reach seed removed' end, 'member', p_member, '{}'::jsonb);
  return n > 0;
end $$;
revoke execute on function app.reach_seed_set(uuid, boolean, text) from public;
grant execute on function app.reach_seed_set(uuid, boolean, text) to dog_app;

create function app.reach_admin() returns jsonb
language plpgsql security definer set search_path = pg_catalog as $$
declare s record;
begin
  if app.actor_kind() <> 'admin' then raise exception 'only an administrator reads reach' using errcode = '42501'; end if;
  select * into s from app.reach_settings limit 1;
  return jsonb_build_object(
    'settings', jsonb_build_object('decay', s.decay, 'max_hops', s.max_hops, 'max_out_edges', s.max_out_edges, 'max_pair_points', s.max_pair_points,
      'thresholds', jsonb_build_object('member', s.t_member, 'trusted', s.t_trusted, 'amplified', s.t_amplified), 'amp_min_sources', s.amp_min_sources, 'amp_source_min_tier', s.amp_source_min_tier,
      'oracle_hours', s.oracle_hours, 'attack_hours', s.attack_hours, 'pool_days', s.pool_days, 'pool_every', s.pool_every,
      'last_run_at', s.last_run_at, 'last_attack_at', s.last_attack_at),
    'tiers', coalesce((select jsonb_object_agg(t::text, c) from (select published_tier t, count(*) c from app.reach_scores group by 1) x), '{}'::jsonb),
    'seeds', coalesce((select jsonb_agg(jsonb_build_object('member', r.member_id, 'reason', r.reason, 'since', r.created_at) order by r.created_at) from app.reach_seeds r), '[]'::jsonb),
    'members', coalesce((select jsonb_agg(jsonb_build_object('member', x.member_id, 'score', round(x.score::numeric, 4), 'computed', x.computed_tier,
                 'history', (select coalesce(jsonb_agg(v), '[]'::jsonb) from unnest(array[x.h1, x.h2, x.h3]) v where v is not null), 'published', x.published_tier) order by x.score desc) from (select * from app.reach_scores order by score desc limit 200) x), '[]'::jsonb),
    'flags', coalesce((select jsonb_agg(jsonb_build_object('member', f.member_id, 'kind', f.kind, 'detail', f.detail, 'at', f.created_at) order by f.created_at desc)
                 from (select * from app.reach_flags order by created_at desc limit 100) f), '[]'::jsonb),
    'self_attack', coalesce((select jsonb_agg(jsonb_build_object('scenario', a.scenario, 'passed', a.passed, 'detail', a.detail, 'at', a.created_at) order by a.created_at, a.scenario)
                 from app.reach_attack_runs a where a.batch = (select b.batch from app.reach_attack_runs b order by b.created_at desc limit 1)), '[]'::jsonb));
end $$;
revoke execute on function app.reach_admin() from public;
grant execute on function app.reach_admin() to dog_app;

-- ---- SIEM: administrators read; the timer pushes ----
create function app.siem_read(p_after uuid, p_limit integer)
returns table (id uuid, created_at timestamptz, source text, kind text, severity smallint, title text, subject_kind text, subject_id uuid, detail jsonb)
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if app.actor_kind() <> 'admin' then raise exception 'only an administrator reads the security events' using errcode = '42501'; end if;
  if p_limit is null or p_limit not between 1 and 500 then raise exception 'limit 1 to 500' using errcode = '22023'; end if;
  return query select e.id, e.created_at, e.source, e.kind, e.severity, e.title, e.subject_kind, e.subject_id, e.detail
    from app.siem_events e where p_after is null or e.id > p_after order by e.id limit p_limit;
end $$;
revoke execute on function app.siem_read(uuid, integer) from public;
grant execute on function app.siem_read(uuid, integer) to dog_app;

-- Up to p_limit events not yet pushed (a claim lasts 5 minutes, so a failed push is retried).
create function app.siem_claim(p_limit integer)
returns table (id uuid, created_at timestamptz, source text, kind text, severity smallint, title text, subject_kind text, subject_id uuid, detail jsonb)
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if app.actor_kind() <> all (array['anon', 'system']) then raise exception 'only the site''s timer pushes security events' using errcode = '42501'; end if;
  return query
    with c as (select e.id from app.siem_events e where e.pushed_at is null and (e.push_claimed_at is null or e.push_claimed_at < now() - interval '5 minutes')
                order by e.id limit least(greatest(coalesce(p_limit, 1), 1), 500) for update skip locked)
    update app.siem_events e set push_claimed_at = now() from c where e.id = c.id
    returning e.id, e.created_at, e.source, e.kind, e.severity, e.title, e.subject_kind, e.subject_id, e.detail;
end $$;
revoke execute on function app.siem_claim(integer) from public;
grant execute on function app.siem_claim(integer) to dog_app;

-- The push's outcome: ok marks the events pushed; a failure frees them and alerts once a day.
create function app.siem_pushed(p_ids uuid[], p_ok boolean, p_why text) returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare n integer;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then raise exception 'only the site''s timer pushes security events' using errcode = '42501'; end if;
  if p_ok then
    update app.siem_events set pushed_at = now() where id = any (p_ids) and pushed_at is null;
  else
    update app.siem_events set push_claimed_at = null where id = any (p_ids) and pushed_at is null;
    perform app.notify(null, 'alert', 'The SIEM push is failing',
      'The timer could not deliver security events to SIEM_URL (' || left(coalesce(p_why, 'unknown'), 80) || '). They are kept for 90 days and retried each minute. Alerts only.',
      '/admin', null, null, 'siem-push:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
  end if;
  get diagnostics n = row_count;
  return n;
end $$;
revoke execute on function app.siem_pushed(uuid[], boolean, text) from public;
grant execute on function app.siem_pushed(uuid[], boolean, text) to dog_app;

reset role;
set local role dog_owner;
create trigger siem_from_notice after insert on app.notices for each row execute function app.siem_from_notice();
alter table app.notices enable always trigger siem_from_notice;
-- 103's output filter must run before the SIEM copies a title, in replica mode too (Dec 18 review, minor b): with
-- session_replication_role = replica, an ordinary trigger is skipped while an ALWAYS one fires, so without this a
-- restore or replication session could put an unfiltered title into the SIEM.
alter table app.notices enable always trigger notices_egress_filter;
reset role;

-- ---- The public side: the ranked view, the newcomer pool, a member's tier ----
grant select (parent_id, delegation, rules_version) on app.posts to dog_public;
grant create on schema app to dog_public;
set local role dog_public;

-- The ranked view: live first posts of the last 7 days, weighted by their author's tier against their age, with one
-- slot in every pool_every for the newcomer pool. Same columns as app.feed, plus the author's tier and the slot's kind.
create function app.reach_feed(p_lane text, p_limit integer)
returns table (id uuid, lane text, body text, published_at timestamptz, author_id uuid, author_name text, author_level smallint,
               agent_id uuid, agent_name text, delegation text, rules_version integer, agent_chain jsonb, author_admin boolean,
               reach_tier smallint, slot text)
language plpgsql security definer set search_path = pg_catalog as $$
declare st record; ranked uuid[]; pool uuid[]; ids uuid[] := '{}'; kinds text[] := '{}'; i integer := 0; j integer := 0; k integer := 0;
begin
  if p_lane is null or not (p_lane = any (array['people', 'agents'])) or p_limit is null or p_limit not between 1 and 50 then
    raise exception 'bad feed request' using errcode = '22023';
  end if;
  select x.pool_days, x.pool_every into st from app.reach_settings x limit 1;
  ranked := array(select p.id from app.posts p
                  left join app.reach_scores r on r.member_id = p.author_id
                  where p.status = 'live' and p.lane = p_lane and p.parent_id is null and p.published_at > now() - interval '7 days'
                    and exists (select 1 from app.members m where m.id = p.author_id)
                    and (p.agent_id is null or exists (select 1 from app.agents a where a.id = p.agent_id))
                  order by (1 + 0.5 * coalesce(r.published_tier, 0)) / power(extract(epoch from now() - p.published_at) / 3600 + 2, 1.5) desc, p.id desc
                  limit 200);
  pool := array(select x.id from app.reach_newcomers(p_lane, 50) x);
  while cardinality(ids) < p_limit and (i < coalesce(cardinality(ranked), 0) or j < coalesce(cardinality(pool), 0)) loop
    k := k + 1;
    if k % st.pool_every = 0 and j < coalesce(cardinality(pool), 0) then
      j := j + 1;
      if not (pool[j] = any (ids)) then ids := ids || pool[j]; kinds := kinds || 'newcomer'::text; end if;
    elsif i < coalesce(cardinality(ranked), 0) then
      i := i + 1;
      if not (ranked[i] = any (ids)) then ids := ids || ranked[i]; kinds := kinds || 'ranked'::text; end if;
    else
      j := j + 1;
      if not (pool[j] = any (ids)) then ids := ids || pool[j]; kinds := kinds || 'newcomer'::text; end if;
    end if;
  end loop;

  return query
    select p.id, p.lane, p.body, p.published_at, m.id, m.display_name, m.trust_level, a.id, a.name, p.delegation, p.rules_version,
           coalesce(ch.chain, '[]'::jsonb), m.is_admin, coalesce(r.published_tier, 0::smallint), kinds[o.n]
    from unnest(ids) with ordinality o (pid, n)
    join app.posts p on p.id = o.pid
    join app.members m on m.id = p.author_id
    left join app.reach_scores r on r.member_id = p.author_id
    left join app.agents a on a.id = p.agent_id
    left join lateral (
      with recursive up (id, name, parent_id, lvl, live) as (
        select g.id, g.name, g.parent_id, 1, g.status = 'active' and (g.expires_at is null or g.expires_at > now()) from app.agents g where g.id = a.parent_id
        union all
        select g.id, g.name, g.parent_id, up.lvl + 1, g.status = 'active' and (g.expires_at is null or g.expires_at > now()) from app.agents g join up on g.id = up.parent_id where up.lvl < 11)
      select jsonb_agg(jsonb_build_object('id', case when up.live then up.id end, 'name', case when up.live then up.name end, 'active', up.live)
                       order by up.lvl) as chain from up) ch on true
    where p.status = 'live'
    order by o.n;
end $$;

-- The newcomer pool: live first posts of the last pool_days by members at tier 0 (or not yet scored), in an order that
-- changes every hour, so each newcomer gets seen.
create function app.reach_newcomers(p_lane text, p_limit integer)
returns table (id uuid, lane text, body text, published_at timestamptz, author_id uuid, author_name text, author_level smallint,
               agent_id uuid, agent_name text, delegation text, rules_version integer, agent_chain jsonb, author_admin boolean,
               reach_tier smallint, slot text)
language plpgsql security definer set search_path = pg_catalog as $$
declare st record; hr text := to_char(now() at time zone 'UTC', 'YYYY-MM-DD-HH24');
begin
  if p_lane is null or not (p_lane = any (array['people', 'agents'])) or p_limit is null or p_limit not between 1 and 50 then
    raise exception 'bad feed request' using errcode = '22023';
  end if;
  select x.pool_days into st from app.reach_settings x limit 1;
  return query
    select p.id, p.lane, p.body, p.published_at, m.id, m.display_name, m.trust_level, a.id, a.name, p.delegation, p.rules_version,
           coalesce(ch.chain, '[]'::jsonb), m.is_admin, 0::smallint, 'newcomer'::text
    from app.posts p
    join app.members m on m.id = p.author_id
    left join app.reach_scores r on r.member_id = p.author_id
    left join app.agents a on a.id = p.agent_id
    left join lateral (
      with recursive up (id, name, parent_id, lvl, live) as (
        select g.id, g.name, g.parent_id, 1, g.status = 'active' and (g.expires_at is null or g.expires_at > now()) from app.agents g where g.id = a.parent_id
        union all
        select g.id, g.name, g.parent_id, up.lvl + 1, g.status = 'active' and (g.expires_at is null or g.expires_at > now()) from app.agents g join up on g.id = up.parent_id where up.lvl < 11)
      select jsonb_agg(jsonb_build_object('id', case when up.live then up.id end, 'name', case when up.live then up.name end, 'active', up.live)
                       order by up.lvl) as chain from up) ch on true
    where p.status = 'live' and p.lane = p_lane and p.parent_id is null and p.published_at > now() - make_interval(days => st.pool_days)
      and coalesce(r.published_tier, 0) = 0 and not m.is_admin
      and (p.agent_id is null or a.id is not null)
    order by md5(p.id::text || hr), p.id
    limit p_limit;
end $$;

create function app.reach_tier_of(p_member uuid) returns smallint
language plpgsql security definer set search_path = pg_catalog as $$
begin
  return coalesce((select r.published_tier from app.reach_scores r where r.member_id = p_member
                   and exists (select 1 from app.members m where m.id = p_member)), 0);
end $$;
revoke execute on function app.reach_feed(text, integer) from public;
grant execute on function app.reach_feed(text, integer) to dog_app;
revoke execute on function app.reach_newcomers(text, integer) from public;
grant execute on function app.reach_newcomers(text, integer) to dog_app;
revoke execute on function app.reach_tier_of(uuid) from public;
grant execute on function app.reach_tier_of(uuid) to dog_app;
reset role;
revoke create on schema app from dog_public;

revoke create on schema app from dog_work;
