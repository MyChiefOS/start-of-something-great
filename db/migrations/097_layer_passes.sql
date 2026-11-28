-- 097 H0: layer passes (Aaron, Nov 28, 2026: "Each pass from one layer to the next should have a time bound route
-- approval from the sender and the next layer, and the same process should apply as something leaves the system and
-- goes back to the agent, so no lateral movement can take place"). The design: design/h0-layer-passes.md.
--
--   Components: a registry row each (app.route_components), with its own database role (no sign-in) and its own random
--   32-byte key (app.route_keys, made here; no role holds a grant on it and row-level security is forced, so only the
--   route functions, run as the owner, read it).
--   Routes: the only hops allowed (app.route_routes), seeded from the design's table; anything else is refused and logged.
--   A pass: the sender announces it (item, content hash, sender, receiver, decision, the previous pass, an expiry and the
--   sender's HMAC-SHA256 over all of it); the receiver sees it in its inbox, accepts it (its role, the route, unexpired,
--   the sender's MAC, the same content hash; single use) and adds its own MAC; then it announces the next pass from its
--   decision. You can only forward what you received.
--   Time: the route tick re-announces an expired pass up to 3 times, then returns it to its sender with one alert.
--   Refusals: every one is logged; 3 for one component in 10 minutes raise a lateral-movement alert addressed to the CSO.
--   Audit: every announce, accept, expiry, return and refusal is on app.route_log, an append-only hash chain like the
--   healer's; app.route_trace gives an item's whole route.
--
-- Who is calling. A function that runs with its owner's rights can't see its caller, and SET ROLE is not allowed inside
-- one; the site's login (dog_web) may belong to dog_app alone (the runner's catalog checks, fix 4). So, as 096 does for
-- the healer: code runs as a component only inside functions that component's role owns (app.rt_<component>), which
-- the site's role or the work role call. Those call app.route_call (it runs with the caller's rights, so current_user
-- is the component's role), which hands the call to app.route_as_<component>: only that component's role may run it,
-- and it fixes the component's name. So a component can announce and accept only as itself, and that is enforced by
-- the database's own rights, not by code review. The limit (RISKS.md RK168): the site still signs in as one login, and
-- whoever fully controls its process can call any component's functions.
--
-- HMAC-SHA256 is built here over sha256() (RFC 2104), since pgcrypto isn't in the test database; the test checks it
-- against Node's crypto. Keys: two v4 UUIDs (122 random bits each, from the server's strong random source) per key.

reset role;
do $rt_roles$
declare r text;
begin
  foreach r in array array['dog_rt_edge', 'dog_rt_wall', 'dog_rt_reviewer_classifier', 'dog_rt_reviewer_exploit_researcher',
    'dog_rt_reviewer_penetration_tester', 'dog_rt_reviewer_quality_assurance', 'dog_rt_reviewer_solution_architect',
    'dog_rt_second_look', 'dog_rt_third_look', 'dog_rt_cso', 'dog_rt_human', 'dog_rt_egress'] loop
    if not exists (select 1 from pg_roles where rolname = r) then
      execute format('create role %I nologin noinherit nobypassrls', r);
    end if;
    execute format('grant %I to dog_owner', r);
  end loop;
end
$rt_roles$;

set local role dog_owner;
grant usage on schema app to dog_rt_edge, dog_rt_wall, dog_rt_reviewer_classifier, dog_rt_reviewer_exploit_researcher,
  dog_rt_reviewer_penetration_tester, dog_rt_reviewer_quality_assurance, dog_rt_reviewer_solution_architect,
  dog_rt_second_look, dog_rt_third_look, dog_rt_cso, dog_rt_human, dog_rt_egress;

-- ================= The tables =================
create table app.route_settings (
  id uuid primary key default app.uuid_v7(),
  singleton boolean not null default true unique check (singleton),
  -- A pass's life when its receiver names none (the design: 60 seconds).
  pass_seconds integer not null default 60 check (pass_seconds between 5 and 86400),
  max_reannounce integer not null default 3 check (max_reannounce between 0 and 10),
  lateral_refusals integer not null default 3 check (lateral_refusals between 1 and 100),
  lateral_minutes integer not null default 10 check (lateral_minutes between 1 and 1440),
  -- The live handoffs go through passes (on). Off, the site works as before 097 and nothing is announced.
  wired boolean not null default true,
  -- Before 097 the model reviewers and Second Look read every recent item, not only what the Wall sent them, and since
  -- 094 the reviewers' readings settle held work. On (the default) keeps that: they still read unrouted items, as
  -- advice, and only items that came by a pass are forwarded. Off, they read only what a live pass brought them.
  unrouted_reads boolean not null default true
);
insert into app.route_settings (singleton) values (true);

create table app.route_components (
  id uuid primary key default app.uuid_v7(),
  name text not null unique check (char_length(name) between 2 and 40 and name ~ '^[a-z][a-z_]*$'),
  -- 1 edge, 2 wall, 3 reviewers and looks and the CSO, 4 healer, 8 human, 9 egress (the way out).
  layer integer not null check (layer between 1 and 9),
  db_role text not null unique check (char_length(db_role) between 3 and 63 and db_role ~ '^dog_[a-z_]+$'),
  -- The receiver's own window for a pass (a person needs longer than a machine); null: route_settings.pass_seconds.
  pass_seconds integer check (pass_seconds between 5 and 604800)
);
insert into app.route_components (name, layer, db_role, pass_seconds) values
  ('edge', 1, 'dog_rt_edge', null),
  ('wall', 2, 'dog_rt_wall', null),
  ('classifier', 3, 'dog_rt_reviewer_classifier', null),
  ('exploit_researcher', 3, 'dog_rt_reviewer_exploit_researcher', null),
  ('penetration_tester', 3, 'dog_rt_reviewer_penetration_tester', null),
  ('quality_assurance', 3, 'dog_rt_reviewer_quality_assurance', null),
  ('solution_architect', 3, 'dog_rt_reviewer_solution_architect', null),
  ('second_look', 3, 'dog_rt_second_look', null),
  ('third_look', 3, 'dog_rt_third_look', null),
  ('cso', 3, 'dog_rt_cso', null),
  ('healer', 4, 'dog_heal', null),
  ('human', 8, 'dog_rt_human', 86400),
  ('egress', 9, 'dog_rt_egress', null);

create table app.route_routes (
  id uuid primary key default app.uuid_v7(),
  from_component text not null check (char_length(from_component) between 2 and 40 and from_component ~ '^[a-z][a-z_]*$'),
  decision text not null check (char_length(decision) between 2 and 40 and decision ~ '^[a-z][a-z -]*$'),
  to_component text not null check (char_length(to_component) between 2 and 40 and to_component ~ '^[a-z][a-z_]*$'),
  unique (from_component, decision, to_component)
);
-- The design's table, with "each reviewer" written out. Push-down only: no route lets a model's decision release or
-- approve; "no concern" and "clear" carry the Wall's own result out.
insert into app.route_routes (from_component, decision, to_component)
  select f, d, t from (values
    ('edge', 'submitted', 'wall'),
    ('wall', 'pass', 'egress'), ('wall', 'refuse', 'egress'),
    ('second_look', 'clear', 'egress'), ('second_look', 'keep held', 'egress'), ('second_look', 'security', 'cso'),
    ('second_look', 'unsure', 'human'),
    ('third_look', 'finding', 'cso'), ('third_look', 'done', 'egress'),
    -- 3e: a confirmed attack goes to a person first; the person's decision sends it to the healer (096: the healer acts
    -- only on a person's confirmation).
    ('cso', 'confirmed attack', 'human'), ('cso', 'exception', 'human'), ('cso', 'closed', 'egress'),
    -- 3e: the routes the first build lacked. Third Look reads a pull request's files; an appeal comes back in through the
    -- edge to the healer, which sends it to Second Look or (a refusal only) a person; flagged work no reviewer reads,
    -- or whose reviewers are off or over their cap, goes to Second Look, and to a person when Second Look is off.
    ('wall', 'read files', 'third_look'),
    ('healer', 'appeal', 'second_look'),
    -- 3g: an appeal passes the Wall (its text rules) on its way to the healer; a post's edit and a post JEVs holds
    -- re-enter at the edge; every healer incident enters as an anchor (its sweeps, refusals and restores chain to it);
    -- Third Look reads links and can be asked by the CSO; a person can retract a confirmed attack.
    ('edge', 'appeal', 'wall'), ('wall', 'appeal', 'healer'), ('wall', 'appeal flagged', 'healer'),
    ('edge', 'edited', 'wall'), ('edge', 'held', 'wall'),
    ('edge', 'confirmed', 'wall'), ('wall', 'confirmed', 'healer'),
    ('wall', 'read link', 'third_look'), ('cso', 'investigate', 'third_look'),
    ('human', 'retract', 'healer'),
    -- 3j: when the CSO's model is off or over its cap, a security finding goes to a person instead of waiting.
    ('second_look', 'security', 'human'), ('third_look', 'finding', 'human'),
    ('wall', 'flag', 'second_look'), ('wall', 'hold', 'second_look'), ('wall', 'flag', 'human'), ('wall', 'hold', 'human'),
    ('healer', 'refused', 'egress'), ('healer', 'swept', 'egress'), ('healer', 'restored', 'egress'),
    ('healer', 'refusal-only appeal', 'human'),
    ('human', 'decided', 'egress'), ('human', 'decided', 'healer')) v (f, d, t)
  union all
  select 'wall', d, r from unnest(array['flag', 'hold']) d,
    unnest(array['classifier', 'exploit_researcher', 'penetration_tester', 'quality_assurance', 'solution_architect']) r
  union all
  select r, d, t from unnest(array['classifier', 'exploit_researcher', 'penetration_tester', 'quality_assurance', 'solution_architect']) r,
    (values ('no concern', 'egress'), ('hold', 'second_look'), ('hold', 'human'), ('security finding', 'cso'), ('security finding', 'human')) v (d, t);

-- Component names are text, checked against the registry by the route functions (the catalog checks keep foreign keys
-- to uuids; the names are what the rights and the MACs are bound to).
-- One key per component. Row-level security forced, one policy for the owner role the route functions run as, and no
-- grant to any role: the site, the components, the work role and the healer can't read it.
create table app.route_keys (
  id uuid primary key default app.uuid_v7(),
  component text not null unique check (char_length(component) between 2 and 40 and component ~ '^[a-z][a-z_]*$'),
  mac_key bytea not null check (octet_length(mac_key) = 32),
  created_at timestamptz not null default now()
);
insert into app.route_keys (component, mac_key)
  select c.name, decode(replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', ''), 'hex') from app.route_components c;

create table app.route_passes (
  id uuid primary key default app.uuid_v7(),
  item_kind text not null check (char_length(item_kind) between 2 and 40 and item_kind ~ '^[a-z][a-z_]*$'),
  item_ref uuid not null,
  content_hash text not null check (char_length(content_hash) = 64 and content_hash ~ '^[0-9a-f]+$'),
  sender text not null check (char_length(sender) between 2 and 40 and sender ~ '^[a-z][a-z_]*$'),
  receiver text not null check (char_length(receiver) between 2 and 40 and receiver ~ '^[a-z][a-z_]*$'),
  decision text not null check (char_length(decision) between 2 and 40),
  prev_pass uuid references app.route_passes (id),
  -- 0 for the first announce; the tick's re-announces count up (the design: up to 3).
  attempt integer not null default 0 check (attempt between 0 and 10),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  sender_mac text not null check (char_length(sender_mac) = 64 and sender_mac ~ '^[0-9a-f]+$'),
  -- failed: the receiver accepted it and its step failed (a model call); the tick sends it again once, then onward.
  status text not null default 'announced' check (status = any (array['announced', 'accepted', 'expired', 'returned', 'failed', 'retried'])),
  accepted_at timestamptz,
  receiver_mac text check (char_length(receiver_mac) = 64 and receiver_mac ~ '^[0-9a-f]+$')
);
create index route_passes_item on app.route_passes (item_kind, item_ref, created_at);
create index route_passes_inbox on app.route_passes (receiver, status, expires_at);
create index route_passes_prev on app.route_passes (prev_pass);

create table app.route_refusals (
  id uuid primary key default app.uuid_v7(),
  -- The component that tried (null: a caller that is no component, such as the site's own role).
  component text check (char_length(component) between 2 and 40 and component ~ '^[a-z][a-z_]*$'),
  caller text not null check (char_length(caller) between 1 and 63),
  op text not null check (op = any (array['announce', 'accept', 'inbox', 'held', 'note', 'fail', 'other'])),
  reason text not null check (char_length(reason) between 2 and 40),
  pass_id uuid,
  item_kind text check (char_length(item_kind) <= 40),
  item_ref uuid,
  created_at timestamptz not null default now()
);
create index route_refusals_at on app.route_refusals (component, created_at);

create table app.route_alerts (
  id uuid primary key default app.uuid_v7(),
  addressed_to text not null check (char_length(addressed_to) between 2 and 40 and addressed_to ~ '^[a-z][a-z_]*$'),
  kind text not null check (kind = any (array['lateral', 'stalled', 'receiver_off'])),
  -- lateral: the component refused; stalled: the receiver that never accepted.
  about text not null check (char_length(about) between 2 and 63),
  pass_id uuid,
  detail jsonb not null default '{}'::jsonb check (jsonb_typeof(detail) = 'object' and octet_length(detail::text) <= 2000),
  seen_at timestamptz,
  created_at timestamptz not null default now()
);
create index route_alerts_to on app.route_alerts (addressed_to, created_at);

-- 3h (review 3): what couldn't go on (returned after its announcements, or no receiver ready and no next route),
-- tried again once a day by the route tick; each try alerts at most once a day per receiver.
create table app.route_parked (
  id uuid primary key default app.uuid_v7(),
  item_kind text not null check (char_length(item_kind) between 2 and 40 and item_kind ~ '^[a-z][a-z_]*$'),
  item_ref uuid not null,
  content_hash text not null check (char_length(content_hash) = 64 and content_hash ~ '^[0-9a-f]+$'),
  sender text not null check (char_length(sender) between 2 and 40 and sender ~ '^[a-z][a-z_]*$'),
  receiver text not null check (char_length(receiver) between 2 and 40 and receiver ~ '^[a-z][a-z_]*$'),
  decision text not null check (char_length(decision) between 2 and 40),
  prev_pass uuid,
  why text not null check (why = any (array['returned', 'receiver_off'])),
  created_at timestamptz not null default now(),
  tried_at timestamptz not null default now()
);
create index route_parked_tried on app.route_parked (tried_at);

create table app.route_log (
  id uuid primary key default app.uuid_v7(),
  -- The entry's place on the chain (1 for the first), so entries made in one transaction keep their order.
  chain_pos bigint not null check (chain_pos >= 1) unique,
  kind text not null check (kind = any (array['announce', 'accept', 'expire', 'reannounce', 'return', 'refusal', 'lateral_alert', 'unrouted',
                                              'fail', 'retry', 'rerouted', 'deliver'])),
  pass_id uuid,
  item_kind text check (char_length(item_kind) <= 40),
  item_ref uuid,
  component text check (char_length(component) <= 63),
  detail jsonb not null default '{}'::jsonb check (jsonb_typeof(detail) = 'object' and octet_length(detail::text) <= 4000),
  prev_hash text not null unique check (char_length(prev_hash) = 64 and prev_hash ~ '^[0-9a-f]+$'),
  hash text not null unique check (char_length(hash) = 64 and hash ~ '^[0-9a-f]+$'),
  created_at timestamptz not null default now()
);
create index route_log_item on app.route_log (item_kind, item_ref, chain_pos);

do $route_rls$
declare t text;
begin
  foreach t in array array['route_settings', 'route_components', 'route_routes', 'route_keys', 'route_passes', 'route_refusals',
                           'route_alerts', 'route_log', 'route_parked'] loop
    execute format('alter table app.%I enable row level security', t);
    execute format('alter table app.%I force row level security', t);
  end loop;
end
$route_rls$;
create policy route_settings_owner on app.route_settings for all to dog_owner using (true) with check (true);
create policy route_components_owner on app.route_components for select to dog_owner using (true);
create policy route_routes_owner on app.route_routes for select to dog_owner using (true);
create policy route_keys_owner on app.route_keys for select to dog_owner using (true);
create policy route_passes_owner on app.route_passes for all to dog_owner using (true) with check (true);
create policy route_refusals_owner on app.route_refusals for all to dog_owner using (true) with check (true);
create policy route_alerts_owner on app.route_alerts for all to dog_owner using (true) with check (true);
create policy route_parked_owner on app.route_parked for all to dog_owner using (true) with check (true);
create policy route_log_owner_read on app.route_log for select to dog_owner using (true);
create policy route_log_owner_add on app.route_log for insert to dog_owner with check (true);
-- The work role reads the two switches, for its claim functions.
create policy route_settings_work on app.route_settings for select to dog_work using (true);
grant select (singleton, wired, unrouted_reads) on app.route_settings to dog_work;

create function app.route_log_append_only() returns trigger
language plpgsql set search_path = pg_catalog as $$
begin
  raise exception 'app.route_log is append-only' using errcode = '42501';
end $$;
revoke execute on function app.route_log_append_only() from public;
create trigger route_log_no_change before update or delete on app.route_log for each row execute function app.route_log_append_only();
create trigger route_log_no_truncate before truncate on app.route_log for each statement execute function app.route_log_append_only();
alter table app.route_log enable always trigger route_log_no_change;
alter table app.route_log enable always trigger route_log_no_truncate;

-- The content hash reads what each item is; the owner role reads these for it (the Wall's gate already reads tasks and
-- submissions as the owner, 073 and 081).
create policy work_disputes_route_read on app.work_disputes for select to dog_owner using (true);
create policy work_dispute_evidence_route_read on app.work_dispute_evidence for select to dog_owner using (true);
create policy tl_files_route_read on app.tl_files for select to dog_owner using (true);

-- ================= The core (owned by dog_owner; nobody else may run it) =================

-- HMAC-SHA256 (RFC 2104) over sha256(). Hex out.
create function app.route_hmac(p_key bytea, p_msg text) returns text
language plpgsql immutable strict set search_path = pg_catalog as $$
declare k bytea := p_key; ip bytea; op bytea; i integer;
begin
  if octet_length(k) > 64 then k := sha256(k); end if;
  k := k || decode(repeat('00', 64 - octet_length(k)), 'hex');
  ip := k; op := k;
  for i in 0..63 loop
    ip := set_byte(ip, i, get_byte(k, i) # 54);   -- 0x36
    op := set_byte(op, i, get_byte(k, i) # 92);   -- 0x5c
  end loop;
  return encode(sha256(op || sha256(ip || convert_to(p_msg, 'UTF8'))), 'hex');
end $$;

-- What the sender signs: every field of the pass, in a fixed order.
create function app.route_payload(p_id uuid, p_kind text, p_ref uuid, p_hash text, p_from text, p_to text, p_decision text,
                                  p_prev uuid, p_attempt integer, p_expires timestamptz) returns text
language sql immutable set search_path = pg_catalog as $$
  select concat_ws('|', 'pass.v1', p_id::text, p_kind, p_ref::text, p_hash, p_from, p_to, p_decision, coalesce(p_prev::text, '-'),
                   p_attempt::text, to_char(p_expires at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US'))
$$;

create function app.route_mac(p_component text, p_msg text) returns text
language sql stable set search_path = pg_catalog as $$
  select app.route_hmac(k.mac_key, p_msg) from app.route_keys k where k.component = p_component
$$;

create function app.route_log_add(p_kind text, p_pass uuid, p_item_kind text, p_item_ref uuid, p_component text, p_detail jsonb) returns void
language plpgsql set search_path = pg_catalog as $$
declare prev text; pos bigint; h text; d jsonb := coalesce(p_detail, '{}'::jsonb); t0 timestamptz := clock_timestamp();
begin
  perform pg_advisory_xact_lock(7309701);
  -- 3h (review 4): the one lock every route event takes; a wait over 200 ms is the trigger level for RK168's next step.
  if clock_timestamp() - t0 > interval '200 milliseconds' then
    perform app.notify(null, 'alert', 'The route log''s lock waited over 200 ms',
      'A route event waited ' || round(extract(epoch from clock_timestamp() - t0) * 1000) || ' ms to join the chain (RISKS.md RK168). Alerts only.',
      '/admin/review', 'route', null, 'route:lock_wait:' || to_char(now() at time zone 'UTC', 'YYYYMMDD'));
  end if;
  select l.hash, l.chain_pos into prev, pos from app.route_log l order by l.chain_pos desc limit 1;
  prev := coalesce(prev, repeat('0', 64));
  pos := coalesce(pos, 0) + 1;
  h := encode(sha256(convert_to(concat_ws('|', prev, p_kind, coalesce(p_pass::text, ''), coalesce(p_item_kind, ''),
         coalesce(p_item_ref::text, ''), coalesce(p_component, ''), d::text), 'UTF8')), 'hex');
  insert into app.route_log (kind, pass_id, item_kind, item_ref, component, detail, chain_pos, prev_hash, hash)
    values (p_kind, p_pass, p_item_kind, p_item_ref, p_component, d, pos, prev, h);
end $$;

-- A refusal: logged on the chain, counted, and at the third for one component in 10 minutes, one lateral-movement
-- alert addressed to the CSO (and the administrators' alert). Alerts only: nothing is blocked beyond the refused call.
create function app.route_refuse(p_me text, p_caller text, p_op text, p_reason text, p_pass uuid, p_kind text, p_ref uuid) returns jsonb
language plpgsql set search_path = pg_catalog as $$
declare s record; n integer; who text := coalesce(p_me, 'outsider:' || left(p_caller, 50));
begin
  insert into app.route_refusals (component, caller, op, reason, pass_id, item_kind, item_ref)
    values (p_me, left(p_caller, 63), case when p_op = any (array['announce', 'accept', 'inbox', 'held', 'note', 'fail']) then p_op else 'other' end,
            left(p_reason, 40), p_pass, left(p_kind, 40), p_ref);
  perform app.route_log_add('refusal', p_pass, left(p_kind, 40), p_ref, who, jsonb_build_object('op', p_op, 'reason', p_reason));
  select * into s from app.route_settings x where x.singleton;
  select count(*) into n from app.route_refusals r
   where coalesce(r.component, 'outsider:' || left(r.caller, 50)) = who and r.created_at > now() - make_interval(mins => s.lateral_minutes);
  if n >= s.lateral_refusals and not exists (select 1 from app.route_alerts a where a.kind = 'lateral' and a.about = who
                                              and a.created_at > now() - make_interval(mins => s.lateral_minutes)) then
    -- 3j: to the CSO while its model can decide; otherwise to a person.
    insert into app.route_alerts (addressed_to, kind, about, detail)
      values (case when app.route_ready('cso') then 'cso' else 'human' end, 'lateral', who,
              jsonb_build_object('refusals', n, 'minutes', s.lateral_minutes, 'last_reason', p_reason));
    perform app.route_log_add('lateral_alert', p_pass, left(p_kind, 40), p_ref, who, jsonb_build_object('refusals', n));
    perform app.notify(null, 'alert', 'Possible lateral movement: ' || left(who, 60),
      n || ' route refusals for ' || who || ' in ' || s.lateral_minutes || ' minutes (last: ' || p_reason || '). Addressed to the CSO, or to the person''s inbox while the CSO is off; nothing was blocked beyond the refused calls.',
      '/admin/review', 'route', p_pass, 'route:lateral:' || who || ':' || to_char(now() at time zone 'UTC', 'YYYYMMDDHH24MI'));
  end if;
  return jsonb_build_object('ok', false, 'reason', p_reason);
end $$;

-- 3e: whether a receiver can take work now. A model reviewer that is off, at its day's cap or under a $0 month, Second
-- Look off or at its 200 a day, Third Look off or at its cap: not ready. Everything else (queues and people) is.
create function app.route_ready(p_c text) returns boolean
language plpgsql stable set search_path = pg_catalog as $$
declare r record; s record; n integer; day timestamptz := date_trunc('day', now() at time zone 'UTC') at time zone 'UTC';
begin
  -- 3j: the CSO is ready only while its model role is on and under its caps, so nothing waits for a decision it can't make.
  if p_c = any (array['classifier', 'exploit_researcher', 'penetration_tester', 'quality_assurance', 'solution_architect', 'cso']) then
    select * into r from app.oversight_roles x where x.role = p_c;
    select * into s from app.oversight_settings x where x.singleton;
    if r.id is null or r.mode <> 'on' or s.monthly_cap_cents = 0 then return false; end if;
    select count(*) into n from app.oversight_calls c where c.role = p_c and c.created_at >= day;
    return n < r.daily_call_cap;
  elsif p_c = 'second_look' then
    if not coalesce((select x.mode <> 'off' from app.sl_settings x where x.singleton), false) then return false; end if;
    return app.route_looks_today('second_look') < 200;
  elsif p_c = 'third_look' then
    select * into s from app.tl_settings x where x.singleton;
    if s.mode is null or s.mode = 'off' then return false; end if;
    return app.route_looks_today('third_look') < s.daily_call_cap;
  end if;
  return true;
end $$;

-- 3e: a receiver off or over its cap gets one alert a day, not one per item.
create function app.route_off_alert(p_from text, p_to text) returns void
language plpgsql set search_path = pg_catalog as $$
begin
  if not exists (select 1 from app.route_alerts a where a.kind = 'receiver_off' and a.about = p_to
                  and a.created_at >= date_trunc('day', now() at time zone 'UTC') at time zone 'UTC') then
    insert into app.route_alerts (addressed_to, kind, about, detail) values (p_from, 'receiver_off', p_to, jsonb_build_object('from', p_from));
    perform app.notify(null, 'alert', 'A route receiver is off or over its cap: ' || p_to,
      'Work for the ' || p_to || ' went to the next route for its decision (Second Look, or a person) because it is switched off or over its daily cap. One alert a day.',
      '/admin/review', 'route', null, 'route:off:' || p_to || ':' || to_char(now() at time zone 'UTC', 'YYYYMMDD'));
  end if;
end $$;

-- Announce, accept, inbox, held and note, for the component p_me (null: not a component). Never raises for a refusal:
-- a refusal is a logged answer, so the log survives the caller's transaction.
create function app.route_core(p_me text, p_caller text, p_op text, p_args jsonb) returns jsonb
language plpgsql set search_path = pg_catalog as $$
declare
  a jsonb := coalesce(p_args, '{}'::jsonb);
  k text := a ->> 'kind';
  ref uuid;
  h text := a ->> 'hash';
  dest text := a ->> 'to';
  dec text := a ->> 'decision';
  s record;
  me record;
  them record;
  prev_id uuid;
  prev_h text;
  p record;
  pid uuid;
  exp timestamptz;
  mac text;
  lim integer := least(greatest(coalesce((a ->> 'max')::integer, 200), 1), 500);
  alt text;
  dup uuid;
  via_branch boolean := false;
begin
  begin ref := (a ->> 'ref')::uuid; exception when others then ref := null; end;
  if p_me is null then return app.route_refuse(null, p_caller, p_op, 'not_a_component', null, k, ref); end if;
  select * into me from app.route_components c where c.name = p_me;
  select * into s from app.route_settings x where x.singleton;

  if p_op = 'announce' then
    if k is null or k !~ '^[a-z][a-z_]{1,39}$' or ref is null or dec is null or char_length(dec) not between 2 and 40 then
      return app.route_refuse(p_me, p_caller, p_op, 'bad_request', null, k, ref);
    end if;
    if h is null or h !~ '^[0-9a-f]{64}$' then return app.route_refuse(p_me, p_caller, p_op, 'no_content', null, k, ref); end if;
    select * into them from app.route_components c where c.name = dest;
    if them.id is null then return app.route_refuse(p_me, p_caller, p_op, 'no_route', null, k, ref); end if;
    if not exists (select 1 from app.route_routes r where r.from_component = p_me and r.decision = dec and r.to_component = dest) then
      return app.route_refuse(p_me, p_caller, p_op,
        case when them.layer > me.layer + 1 and not exists (select 1 from app.route_routes r where r.from_component = p_me and r.to_component = dest) then 'skipped_hop'
             when them.layer = me.layer and not exists (select 1 from app.route_routes r where r.from_component = p_me and r.to_component = dest) then 'sideways'
             else 'no_route' end, null, k, ref);
    end if;
    -- You can only forward what you received (except at the edge, where items enter): the newest pass for this item that
    -- this component accepted, with the same content.
    if p_me = 'healer' and dest = 'egress' and dec = any (array['refused', 'swept', 'restored']) and a ? 'via' then
      -- 3g: the healer's action on other content a fingerprint matched: that item's pass chains to the pass the healer
      -- accepted for the fingerprint's incident (or a person's retraction), not to one of its own.
      -- 3i (review 3): the pass must be an incident's anchor (the Wall's "confirmed") or a person's retraction of it, and
      -- the item must be a sweep, refusal or restore of that incident (or, for a retraction, the incident's own item).
      select x.id into prev_id from app.route_passes x
       where x.id = (a ->> 'via')::uuid and x.receiver = 'healer' and x.status = 'accepted' and x.item_kind = 'heal_incident'
         and ((x.sender = 'wall' and x.decision = 'confirmed') or (x.sender = 'human' and x.decision = 'retract'))
         and app.heal_action_of(x.item_ref, k, ref, x.sender = 'human');
      if prev_id is null then return app.route_refuse(p_me, p_caller, p_op, 'not_received', null, k, ref); end if;
      via_branch := true;
    elsif p_me = 'human' and dec = 'retract' and dest = 'healer' then
      -- 3g: a person's retraction is a new decision entering the system, as at the edge.
      prev_id := null;
    elsif p_me <> 'edge' then
      select x.id, x.content_hash into prev_id, prev_h from app.route_passes x
       where x.item_kind = k and x.item_ref = ref and x.receiver = p_me and x.status = 'accepted'
       order by x.accepted_at desc, x.id desc limit 1;
      if prev_id is null then return app.route_refuse(p_me, p_caller, p_op, 'not_received', null, k, ref); end if;
      if prev_h <> h then return app.route_refuse(p_me, p_caller, p_op, 'content_changed', prev_id, k, ref); end if;
    end if;
    -- 3h (review 1): one item goes down one branch. A component sends on what it accepted once (one outgoing pass per
    -- accepted pass); only the Wall spreads an item to several receivers (the reviewers, Third Look). The healer's
    -- actions on matching content (via) are each their own item.
    -- 3i (review 2): the exemption follows the healer's branch above, never a caller's argument.
    if prev_id is not null and p_me <> 'wall' and not via_branch
       and exists (select 1 from app.route_passes x where x.prev_pass = prev_id and x.status = any (array['announced', 'accepted', 'failed'])) then
      return app.route_refuse(p_me, p_caller, p_op, 'already_sent', prev_id, k, ref);
    end if;
    -- 3e: a receiver that is off or over its cap: the next route for the same decision (Second Look, then a person).
    -- 3h (review 2): only after the checks above, so a reroute never skips "you can only forward what you accepted".
    if not app.route_ready(dest) then
      perform app.route_off_alert(p_me, dest);
      select r.to_component into alt from app.route_routes r
       where r.from_component = p_me and r.decision = dec and r.to_component = any (array['second_look', 'human']) and r.to_component <> dest
         and app.route_ready(r.to_component)
       order by case r.to_component when 'second_look' then 1 else 2 end limit 1;
      if alt is null then
        -- 3h (review 3): parked, and tried again once a day by the tick; nothing waits on a person to notice.
        insert into app.route_parked (item_kind, item_ref, content_hash, sender, receiver, decision, prev_pass, why)
          select k, ref, h, p_me, dest, dec, prev_id, 'receiver_off'
           where not exists (select 1 from app.route_parked y where y.item_kind = k and y.item_ref = ref and y.sender = p_me and y.receiver = dest and y.decision = dec);
        perform app.route_log_add('unrouted', null, k, ref, p_me, jsonb_build_object('why', dest || ' is off or over its cap; parked for the daily retry', 'decision', dec));
        return jsonb_build_object('ok', false, 'reason', 'receiver_off');
      end if;
      perform app.route_log_add('rerouted', null, k, ref, p_me, jsonb_build_object('from_receiver', dest, 'to', alt, 'decision', dec));
      dest := alt;
      select * into them from app.route_components c where c.name = dest;
      -- Several receivers rerouted to the same one from the same accepted pass: one pass, not a refusal.
      select x.id into dup from app.route_passes x
       where x.item_kind = k and x.item_ref = ref and x.sender = p_me and x.receiver = dest and x.status <> 'returned'
         and x.prev_pass is not distinct from prev_id limit 1;
      if dup is not null then return jsonb_build_object('ok', true, 'pass', dup, 'rerouted', true); end if;
    end if;
    -- Sent already: the same item, from the same pass, to the same receiver, with the same decision.
    if prev_id is not null
       and exists (select 1 from app.route_passes x where x.prev_pass = prev_id and x.receiver = dest and x.item_kind = k and x.item_ref = ref
                     and x.decision = dec and x.status <> 'returned') then
      return app.route_refuse(p_me, p_caller, p_op, 'already_sent', prev_id, k, ref);
    end if;
    pid := app.uuid_v7();
    exp := date_trunc('milliseconds', now()) + make_interval(secs => coalesce(them.pass_seconds, s.pass_seconds));
    mac := app.route_mac(p_me, app.route_payload(pid, k, ref, h, p_me, dest, dec, prev_id, 0, exp));
    insert into app.route_passes (id, item_kind, item_ref, content_hash, sender, receiver, decision, prev_pass, attempt, expires_at, sender_mac)
      values (pid, k, ref, h, p_me, dest, dec, prev_id, 0, exp, mac);
    perform app.route_log_add('announce', pid, k, ref, p_me, jsonb_build_object('to', dest, 'decision', dec, 'prev', prev_id, 'expires_at', exp));
    if dest = 'human' then
      perform app.notify(null, 'alert', 'An item needs a person (' || k || ')',
        'The ' || p_me || ' sent a ' || k || ' to a person (' || dec || '). It waits in the route inbox for 24 hours, then is re-announced.',
        '/admin/review', 'route', pid, 'route:human:' || pid);
    end if;
    return jsonb_build_object('ok', true, 'pass', pid, 'expires_at', exp);

  elsif p_op = 'accept' then
    begin pid := (a ->> 'pass')::uuid; exception when others then pid := null; end;
    select * into p from app.route_passes x where x.id = pid for update;
    if p.id is null then return app.route_refuse(p_me, p_caller, p_op, 'no_such_pass', pid, k, ref); end if;
    if p.receiver <> p_me then return app.route_refuse(p_me, p_caller, p_op, 'wrong_receiver', p.id, p.item_kind, p.item_ref); end if;
    if p.status = 'accepted' then return app.route_refuse(p_me, p_caller, p_op, 'replayed', p.id, p.item_kind, p.item_ref); end if;
    if p.status <> 'announced' or p.expires_at <= now() then return app.route_refuse(p_me, p_caller, p_op, 'expired', p.id, p.item_kind, p.item_ref); end if;
    if app.route_mac(p.sender, app.route_payload(p.id, p.item_kind, p.item_ref, p.content_hash, p.sender, p.receiver, p.decision,
                                                  p.prev_pass, p.attempt, p.expires_at)) is distinct from p.sender_mac then
      return app.route_refuse(p_me, p_caller, p_op, 'forged', p.id, p.item_kind, p.item_ref);
    end if;
    if h is null or h <> p.content_hash then return app.route_refuse(p_me, p_caller, p_op, 'content_changed', p.id, p.item_kind, p.item_ref); end if;
    update app.route_passes x set status = 'accepted', accepted_at = now(),
           receiver_mac = app.route_mac(p_me, concat_ws('|', 'accept.v1', p.sender_mac, p_me, to_char(now() at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US')))
     where x.id = p.id;
    perform app.route_log_add('accept', p.id, p.item_kind, p.item_ref, p_me, jsonb_build_object('from', p.sender, 'decision', p.decision));
    return jsonb_build_object('ok', true, 'pass', p.id, 'kind', p.item_kind, 'ref', p.item_ref, 'from', p.sender, 'decision', p.decision);

  elsif p_op = 'inbox' then
    return jsonb_build_object('ok', true, 'component', p_me,
      'passes', coalesce((select jsonb_agg(jsonb_build_object('pass', x.id, 'kind', x.item_kind, 'ref', x.item_ref, 'from', x.sender,
                    'decision', x.decision, 'hash', x.content_hash, 'expires_at', x.expires_at, 'at', x.created_at) order by x.created_at, x.id)
                  from (select * from app.route_passes y where y.receiver = p_me and y.status = 'announced' and y.expires_at > now()
                          and (k is null or y.item_kind = k) order by y.created_at, y.id limit lim) x), '[]'::jsonb),
      'returned', coalesce((select jsonb_agg(jsonb_build_object('pass', x.id, 'kind', x.item_kind, 'ref', x.item_ref, 'to', x.receiver,
                    'decision', x.decision) order by x.created_at)
                  from (select * from app.route_passes y where y.sender = p_me and y.status = 'returned' and y.created_at > now() - interval '7 days'
                        order by y.created_at desc limit lim) x), '[]'::jsonb),
      'alerts', coalesce((select jsonb_agg(jsonb_build_object('id', x.id, 'kind', x.kind, 'about', x.about, 'detail', x.detail, 'at', x.created_at) order by x.created_at)
                  from (select * from app.route_alerts y where y.addressed_to = p_me and y.created_at > now() - interval '7 days'
                        order by y.created_at desc limit lim) x), '[]'::jsonb));

  elsif p_op = 'held' then
    -- Whether this component holds the item: it accepted a pass for it and hasn't sent it on.
    return jsonb_build_object('ok', true, 'held', exists (
      select 1 from app.route_passes x where x.item_kind = k and x.item_ref = ref and x.receiver = p_me and x.status = 'accepted'
         and not exists (select 1 from app.route_passes y where y.prev_pass = x.id)));

  elsif p_op = 'fail' then
    -- 3e: the component's step failed on an item it holds (a model call): the tick sends it again once, then onward.
    update app.route_passes x set status = 'failed'
     where x.id = (select y.id from app.route_passes y where y.item_kind = k and y.item_ref = ref and y.receiver = p_me and y.status = 'accepted'
                     and not exists (select 1 from app.route_passes z where z.prev_pass = y.id) order by y.accepted_at desc limit 1)
     returning x.id into pid;
    if pid is null then return jsonb_build_object('ok', false, 'reason', 'not_held'); end if;
    perform app.route_log_add('fail', pid, k, ref, p_me, jsonb_build_object('why', left(coalesce(a ->> 'why', ''), 40)));
    return jsonb_build_object('ok', true, 'pass', pid);

  elsif p_op = 'note' then
    -- An item the component couldn't route on (no receiver is on, or no route exists for its kind): on the chain.
    perform app.route_log_add('unrouted', null, left(k, 40), ref, p_me, jsonb_build_object('why', left(coalesce(a ->> 'why', ''), 200)));
    return jsonb_build_object('ok', true);
  end if;
  return app.route_refuse(p_me, p_caller, 'other', 'bad_request', null, k, ref);
end $$;

revoke execute on function app.route_ready(text), app.route_off_alert(text, text) from public;
revoke execute on function app.route_hmac(bytea, text), app.route_payload(uuid, text, uuid, text, text, text, text, uuid, integer, timestamptz),
  app.route_mac(text, text), app.route_log_add(text, uuid, text, uuid, text, jsonb), app.route_refuse(text, text, text, text, uuid, text, uuid),
  app.route_core(text, text, text, jsonb) from public;

-- A caller that is no component (the site's own role, or any other): refused and logged.
create function app.route_as_outsider(p_op text, p_args jsonb) returns jsonb
language plpgsql security definer set search_path = pg_catalog as $$
begin
  return app.route_core(null, 'dog_app', p_op, p_args);
end $$;
revoke execute on function app.route_as_outsider(text, jsonb) from public;
grant execute on function app.route_as_outsider(text, jsonb) to dog_app;

-- One entry point per component, which only its own role may run: the component's name is fixed here.
do $route_as$
declare c record;
begin
  for c in select x.name, x.db_role from app.route_components x order by x.name loop
    execute format($f$
      create function app.route_as_%1$s(p_op text, p_args jsonb) returns jsonb
      language plpgsql security definer set search_path = pg_catalog as $b$
      begin
        return app.route_core(%2$L, %3$L, p_op, p_args);
      end $b$$f$, c.name, c.name, c.db_role);
    execute format('revoke execute on function app.route_as_%s(text, jsonb) from public', c.name);
    execute format('grant execute on function app.route_as_%s(text, jsonb) to %I', c.name, c.db_role);
  end loop;
end
$route_as$;

-- The dispatcher: runs with the caller's rights, so current_user is the role whose function called it.
create function app.route_call(p_op text, p_args jsonb) returns jsonb
language plpgsql set search_path = pg_catalog as $$
declare c text := current_user; f text; r jsonb;
begin
  f := case when c = 'dog_heal' then 'healer'
            when c like 'dog\_rt\_reviewer\_%' then substr(c, 17)
            when c like 'dog\_rt\_%' then substr(c, 8) end;
  if f is null or f !~ '^[a-z][a-z_]*$' or to_regprocedure('app.route_as_' || f || '(text,jsonb)') is null then
    return app.route_as_outsider(p_op, p_args);
  end if;
  execute format('select app.route_as_%s($1, $2)', f) into r using p_op, p_args;
  return r;
end $$;

-- The design's three calls, as the caller's own component.
create function app.route_announce(p_item_kind text, p_item_ref uuid, p_content_hash text, p_to text, p_decision text) returns jsonb
language sql set search_path = pg_catalog as $$
  select app.route_call('announce', jsonb_build_object('kind', p_item_kind, 'ref', p_item_ref, 'hash', p_content_hash, 'to', p_to, 'decision', p_decision))
$$;
create function app.route_accept(p_pass uuid, p_content_hash text) returns jsonb
language sql set search_path = pg_catalog as $$
  select app.route_call('accept', jsonb_build_object('pass', p_pass, 'hash', p_content_hash))
$$;
create function app.route_inbox() returns jsonb
language sql set search_path = pg_catalog as $$
  select app.route_call('inbox', '{}'::jsonb)
$$;

-- What an item is, as a hash, so a receiver checks it is what the sender announced. The fields that make the item,
-- never its status. Null for a kind it doesn't know (then nothing can be announced for it).
create function app.route_content_hash(p_kind text, p_ref uuid) returns text
language plpgsql stable security definer set search_path = pg_catalog as $$
declare j jsonb;
begin
  j := case p_kind
    when 'submission' then (select jsonb_build_object('task', x.task_id, 'kind', x.artifact_kind, 'url', x.artifact_url, 'sha', x.artifact_sha256,
                                                      'pr', x.pr_number, 'note', x.note) from app.work_submissions x where x.id = p_ref)
    when 'task' then (select jsonb_build_object('title', x.title, 'description', x.description) from app.work_tasks x where x.id = p_ref)
    when 'dispute' then (select jsonb_build_object('submission', x.submission_id, 'member', x.member_id, 'reason', x.reason) from app.work_disputes x where x.id = p_ref)
    when 'evidence' then (select jsonb_build_object('dispute', x.dispute_id, 'member', x.member_id, 'note', x.note) from app.work_dispute_evidence x where x.id = p_ref)
    -- The Wall records a pull request's files against the submission (081), so ref is the submission.
    when 'pr_files' then (select jsonb_build_object('submission', x.id, 'number', f.number, 'files', f.files)
                            from app.work_submissions x join app.tl_files f on f.number = x.pr_number where x.id = p_ref)
    -- 3e: a post (its words and who wrote it), and an appeal (its fingerprint, appellant and reason).
    -- (read by the roles that already read them: the owner role can't read members' words)
    when 'post' then app.route_post_facts(p_ref)
    when 'heal_appeal' then app.heal_appeal_facts(p_ref)
    when 'heal_incident' then app.heal_incident_facts(p_ref)
    when 'heal_refusal' then app.heal_refusal_facts(p_ref)
    else null end;
  if j is null then return null; end if;
  return encode(sha256(convert_to(p_kind || '|' || j::text, 'UTF8')), 'hex');
end $$;
revoke execute on function app.route_content_hash(text, uuid), app.route_call(text, jsonb), app.route_announce(text, uuid, text, text, text),
  app.route_accept(uuid, text), app.route_inbox() from public;
grant execute on function app.route_content_hash(text, uuid), app.route_call(text, jsonb), app.route_announce(text, uuid, text, text, text),
  app.route_accept(uuid, text), app.route_inbox()
  to dog_rt_edge, dog_rt_wall, dog_rt_reviewer_classifier, dog_rt_reviewer_exploit_researcher, dog_rt_reviewer_penetration_tester,
     dog_rt_reviewer_quality_assurance, dog_rt_reviewer_solution_architect, dog_rt_second_look, dog_rt_third_look, dog_rt_cso,
     dog_rt_human, dog_rt_egress, dog_heal;
-- The site's role may call the dispatcher, and is refused and logged as no component (the route_as_outsider path).
grant execute on function app.route_call(text, jsonb), app.route_announce(text, uuid, text, text, text), app.route_accept(uuid, text),
  app.route_inbox() to dog_app;
reset role;

-- ================= Each component's own functions (owned by its role) =================
-- app.rt_<component>(op, args): send (announce the next pass, with the content hash taken now), take (accept the live
-- pass for one item), take_all (accept every live pass in the inbox, up to max, of one kind if given), held, note, inbox.
-- The work role and the owner's triggers and tick call these to act as the component.
do $rt_fns$
declare c record;
begin
  for c in select x.name, x.db_role from app.route_components x order by x.name loop
    execute format('grant create on schema app to %I', c.db_role);
    execute format('set local role %I', c.db_role);
    execute format($f$
      create function app.rt_%s(p_op text, p_args jsonb) returns jsonb
      language plpgsql security definer set search_path = pg_catalog as $b$
      declare a jsonb := coalesce(p_args, '{}'::jsonb); box jsonb; p jsonb; r jsonb; out jsonb := '[]'::jsonb; h text;
      begin
        if p_op = 'send' then
          h := app.route_content_hash(a ->> 'kind', (a ->> 'ref')::uuid);
          return app.route_call('announce', a || jsonb_build_object('hash', h));
        elsif p_op in ('held', 'note', 'inbox', 'fail') then
          return app.route_call(p_op, a);
        elsif p_op in ('take', 'take_all') then
          box := app.route_call('inbox', jsonb_build_object('kind', a ->> 'kind', 'max', coalesce(a ->> 'max', '200')));
          for p in select * from jsonb_array_elements(coalesce(box -> 'passes', '[]'::jsonb)) loop
            if p_op = 'take' and (p ->> 'ref') is distinct from (a ->> 'ref') then continue; end if;
            -- 3g: a queue can leave passes meant for another queue of the same component (skip_kind:skip_decision).
            if a ? 'skip' and (p ->> 'kind') || ':' || (p ->> 'decision') = a ->> 'skip' then continue; end if;
            h := app.route_content_hash(p ->> 'kind', (p ->> 'ref')::uuid);
            r := app.route_accept((p ->> 'pass')::uuid, h);
            if coalesce((r ->> 'ok')::boolean, false) then out := out || jsonb_build_array(r); end if;
          end loop;
          return jsonb_build_object('ok', true, 'taken', out);
        end if;
        raise exception 'bad route operation' using errcode = '22023';
      end $b$$f$, c.name);
    execute format('revoke execute on function app.rt_%s(text, jsonb) from public', c.name);
    execute format('grant execute on function app.rt_%s(text, jsonb) to dog_owner, dog_work', c.name);
    reset role;
    execute format('revoke create on schema app from %I', c.db_role);
  end loop;
end
$rt_fns$;

-- ================= The tick and the trace (owned by dog_owner) =================
set local role dog_owner;

-- Every minute, from the site's timer: the way out (egress) and the healer take what was sent to them; an expired pass
-- is re-announced (a new pass, its sender's MAC) up to max_reannounce times, then returned to its sender with one
-- alert naming the stalled route. Nothing is dropped.
create function app.route_tick() returns jsonb
language plpgsql security definer set search_path = pg_catalog as $$
declare
  s record;
  p record;
  t jsonb;
  x jsonb;
  pid uuid;
  exp timestamptz;
  them record;
  n_out integer := 0;
  n_heal integer := 0;
  n_re integer := 0;
  n_ret integer := 0;
  n_retry integer := 0;
  n_note integer := 0;
  n_park integer := 0;
  n_cso integer := 0;
  pk record;
  dest text;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer runs the route tick' using errcode = '42501';
  end if;
  select * into s from app.route_settings r where r.singleton;
  if s.wired then
    t := app.rt_egress('take_all', jsonb_build_object('max', 500));
    n_out := jsonb_array_length(coalesce(t -> 'taken', '[]'::jsonb));
    -- 3e: the healer takes what a person sent it (096: it acts only on a person's confirmation); a person's
    -- confirmation becomes an incident, and the incident's outcome is the healer's pass out.
    n_heal := app.heal_route_take();
    -- 3k: the CSO's model off or over its cap: what waits in its queue goes to the person's inbox, every minute.
    if not app.route_ready('cso') then n_cso := app.cso_drain(); end if;
  end if;
  -- 3e: a step that failed (a model call): sent again once to the same receiver, then to the next route for its decision.
  for p in select * from app.route_passes r where r.status = 'failed' order by r.created_at limit 200 for update skip locked loop
    update app.route_passes r set status = 'retried' where r.id = p.id;
    if not exists (select 1 from app.route_passes r where r.item_kind = p.item_kind and r.item_ref = p.item_ref and r.receiver = p.receiver
                     and r.status = 'retried' and r.id <> p.id) then
      dest := p.receiver;
    else
      select r.to_component into dest from app.route_routes r
       where r.from_component = p.sender and r.decision = p.decision and r.to_component = any (array['second_look', 'human'])
         and r.to_component <> p.receiver and app.route_ready(r.to_component)
       order by case r.to_component when 'second_look' then 1 else 2 end limit 1;
    end if;
    if dest is null then
      perform app.route_log_add('unrouted', p.id, p.item_kind, p.item_ref, p.sender, jsonb_build_object('why', 'failed twice; no next route'));
      perform app.notify(null, 'alert', 'A route step failed twice: ' || p.receiver,
        'A ' || p.item_kind || ' failed twice at the ' || p.receiver || ' and has no next route. It is kept; nothing was dropped.', '/admin/review', 'route', p.id,
        'route:failed:' || p.receiver || ':' || to_char(now() at time zone 'UTC', 'YYYYMMDD'));
      continue;
    end if;
    select * into them from app.route_components c where c.name = dest;
    pid := app.uuid_v7();
    exp := date_trunc('milliseconds', now()) + make_interval(secs => coalesce(them.pass_seconds, s.pass_seconds));
    insert into app.route_passes (id, item_kind, item_ref, content_hash, sender, receiver, decision, prev_pass, attempt, expires_at, sender_mac)
      values (pid, p.item_kind, p.item_ref, p.content_hash, p.sender, dest, p.decision, p.prev_pass, 0, exp,
              app.route_mac(p.sender, app.route_payload(pid, p.item_kind, p.item_ref, p.content_hash, p.sender, dest, p.decision, p.prev_pass, 0, exp)));
    perform app.route_log_add('retry', pid, p.item_kind, p.item_ref, p.sender, jsonb_build_object('to', dest, 'failed', p.id));
    n_retry := n_retry + 1;
  end loop;
  -- 3h (review 3): parked items, once a day: to the receiver if it is ready now, else the next route for the decision.
  for pk in select * from app.route_parked r where r.tried_at <= now() - interval '1 day' order by r.tried_at limit 200 for update skip locked loop
    dest := case when app.route_ready(pk.receiver) then pk.receiver end;
    if dest is null then
      select r.to_component into dest from app.route_routes r
       where r.from_component = pk.sender and r.decision = pk.decision and r.to_component = any (array['second_look', 'human'])
         and r.to_component <> pk.receiver and app.route_ready(r.to_component)
       order by case r.to_component when 'second_look' then 1 else 2 end limit 1;
    end if;
    if dest is null then
      update app.route_parked r set tried_at = now() where r.id = pk.id;
      perform app.route_off_alert(pk.sender, pk.receiver);
      continue;
    end if;
    -- 3i (review 5): the same one-branch rule as an announce: if the item has gone on since it was parked (or, from the
    -- Wall, already went to this receiver), the parked copy is dropped, never sent a second way.
    if pk.prev_pass is not null and exists (select 1 from app.route_passes x where x.prev_pass = pk.prev_pass
         and x.status = any (array['announced', 'accepted', 'failed'])
         and (pk.sender <> 'wall' or (x.receiver = dest and x.item_kind = pk.item_kind and x.item_ref = pk.item_ref and x.decision = pk.decision))) then
      delete from app.route_parked r where r.id = pk.id;
      perform app.route_log_add('unrouted', null, pk.item_kind, pk.item_ref, pk.sender, jsonb_build_object('why', 'parked copy dropped: the item already went on'));
      continue;
    end if;
    select * into them from app.route_components c where c.name = dest;
    pid := app.uuid_v7();
    exp := date_trunc('milliseconds', now()) + make_interval(secs => coalesce(them.pass_seconds, s.pass_seconds));
    insert into app.route_passes (id, item_kind, item_ref, content_hash, sender, receiver, decision, prev_pass, attempt, expires_at, sender_mac)
      values (pid, pk.item_kind, pk.item_ref, pk.content_hash, pk.sender, dest, pk.decision, pk.prev_pass, 0, exp,
              app.route_mac(pk.sender, app.route_payload(pid, pk.item_kind, pk.item_ref, pk.content_hash, pk.sender, dest, pk.decision, pk.prev_pass, 0, exp)));
    perform app.route_log_add('reannounce', pid, pk.item_kind, pk.item_ref, pk.sender, jsonb_build_object('to', dest, 'parked', pk.why, 'since', pk.created_at));
    delete from app.route_parked r where r.id = pk.id;
    n_park := n_park + 1;
  end loop;
  -- 3j: one notice a day while the person's inbox has anything in it.
  if exists (select 1 from app.route_passes r where r.receiver = 'human' and r.status = 'announced' and r.expires_at > now())
     or exists (select 1 from app.route_alerts a where a.addressed_to = 'human' and a.created_at > now() - interval '1 day') then
    perform app.notify(null, 'alert', 'Items wait in the person''s inbox',
      'Routed items wait for a person''s decision on /admin/review (the person''s inbox). One notice a day while any wait.',
      '/admin/review#person', 'route', null, 'route:person:' || to_char(now() at time zone 'UTC', 'YYYYMMDD'));
  end if;
  -- 3h (review 4): the route log's size, against its trigger level (1,000,000 entries), once a day.
  if (select c.reltuples from pg_class c where c.oid = 'app.route_log'::regclass) > 1000000 then
    perform app.notify(null, 'alert', 'The route log passed 1,000,000 entries',
      'Every route event takes one lock to join the chain (RISKS.md RK168). Past this size, plan the next step: a chain per component, or periodic checkpoints.',
      '/admin/review', 'route', null, 'route:log_size:' || to_char(now() at time zone 'UTC', 'YYYYMMDD'));
  end if;
  -- 3e: notices to members and agents leave through egress: one held for an item still on its route is released once
  -- egress has accepted that item's final pass (or after 24 hours, so none is lost).
  for x in select jsonb_build_object('id', o.id, 'kind', o.subject_kind, 'ref', o.subject_id, 'late', o.created_at < now() - interval '24 hours') from app.notices o
            where o.released_at is null and (o.created_at < now() - interval '24 hours'
              or exists (select 1 from app.route_passes r where r.item_kind = o.subject_kind and r.item_ref = o.subject_id and r.receiver = 'egress' and r.status = 'accepted'))
            order by o.created_at limit 500 loop
    update app.notices o set released_at = now() where o.id = (x ->> 'id')::uuid;
    perform app.route_log_add('deliver', null, x ->> 'kind', (x ->> 'ref')::uuid, 'egress', jsonb_build_object('notice', x ->> 'id', 'late', (x ->> 'late')::boolean));
    n_note := n_note + 1;
  end loop;
  for p in select * from app.route_passes r where r.status = 'announced' and r.expires_at <= now()
           order by r.expires_at limit 500 for update skip locked loop
    select * into them from app.route_components c where c.name = p.receiver;
    if p.attempt < s.max_reannounce then
      update app.route_passes r set status = 'expired' where r.id = p.id;
      perform app.route_log_add('expire', p.id, p.item_kind, p.item_ref, p.receiver, jsonb_build_object('attempt', p.attempt));
      pid := app.uuid_v7();
      exp := date_trunc('milliseconds', now()) + make_interval(secs => coalesce(them.pass_seconds, s.pass_seconds));
      insert into app.route_passes (id, item_kind, item_ref, content_hash, sender, receiver, decision, prev_pass, attempt, expires_at, sender_mac)
        values (pid, p.item_kind, p.item_ref, p.content_hash, p.sender, p.receiver, p.decision, p.prev_pass, p.attempt + 1, exp,
                app.route_mac(p.sender, app.route_payload(pid, p.item_kind, p.item_ref, p.content_hash, p.sender, p.receiver, p.decision,
                                                           p.prev_pass, p.attempt + 1, exp)));
      perform app.route_log_add('reannounce', pid, p.item_kind, p.item_ref, p.sender,
        jsonb_build_object('to', p.receiver, 'replaces', p.id, 'attempt', p.attempt + 1));
      n_re := n_re + 1;
    else
      update app.route_passes r set status = 'returned' where r.id = p.id;
      insert into app.route_parked (item_kind, item_ref, content_hash, sender, receiver, decision, prev_pass, why)
        values (p.item_kind, p.item_ref, p.content_hash, p.sender, p.receiver, p.decision, p.prev_pass, 'returned');
      perform app.route_log_add('return', p.id, p.item_kind, p.item_ref, p.sender, jsonb_build_object('to', p.receiver, 'attempts', p.attempt + 1));
      insert into app.route_alerts (addressed_to, kind, about, pass_id, detail)
        values (p.sender, 'stalled', p.receiver, p.id, jsonb_build_object('from', p.sender, 'to', p.receiver, 'decision', p.decision, 'kind', p.item_kind));
      perform app.notify(null, 'alert', 'A route stalled: ' || p.sender || ' to ' || p.receiver,
        'A ' || p.item_kind || ' sent from the ' || p.sender || ' to the ' || p.receiver || ' (' || p.decision || ') was not accepted after '
          || (p.attempt + 1) || ' announcements. It is back in the ' || p.sender || '''s queue as returned; nothing was dropped.',
        '/admin/review', 'route', p.id, 'route:stalled:' || p.receiver || ':' || to_char(now() at time zone 'UTC', 'YYYYMMDD'));
      n_ret := n_ret + 1;
    end if;
  end loop;
  return jsonb_build_object('out', n_out, 'healer', n_heal, 'reannounced', n_re, 'returned', n_ret, 'retried', n_retry, 'notices', n_note, 'parked_retried', n_park, 'cso_to_person', n_cso);
end $$;

-- An item's whole route, going in and coming back out: every pass and every event on the chain, oldest first.
create function app.route_trace(p_item_kind text, p_item_ref uuid) returns jsonb
language plpgsql stable security definer set search_path = pg_catalog as $$
begin
  if app.actor_kind() <> all (array['admin', 'system']) then
    raise exception 'only an administrator reads an item''s route' using errcode = '42501';
  end if;
  return jsonb_build_object(
    'passes', coalesce((select jsonb_agg(jsonb_build_object('pass', x.id, 'from', x.sender, 'to', x.receiver, 'decision', x.decision,
                 'attempt', x.attempt, 'status', x.status, 'prev', x.prev_pass, 'at', x.created_at, 'accepted_at', x.accepted_at) order by x.created_at, x.id)
               from app.route_passes x where x.item_kind = p_item_kind and x.item_ref = p_item_ref), '[]'::jsonb),
    'events', coalesce((select jsonb_agg(jsonb_build_object('kind', l.kind, 'component', l.component, 'pass', l.pass_id, 'detail', l.detail,
                 'at', l.created_at) order by l.chain_pos)
               from app.route_log l where l.item_kind = p_item_kind and l.item_ref = p_item_ref), '[]'::jsonb),
    'out', exists (select 1 from app.route_passes x where x.item_kind = p_item_kind and x.item_ref = p_item_ref
                   and x.receiver = 'egress' and x.status = 'accepted'));
end $$;

-- The chain is unbroken: each entry's hash is over the one before it.
create function app.route_chain_ok() returns boolean
language plpgsql stable security definer set search_path = pg_catalog as $$
declare l record; prev text := repeat('0', 64); n integer := 0; total integer;
begin
  select count(*) into total from app.route_log;
  for l in select r.* from app.route_log r order by r.chain_pos loop
    if l.prev_hash <> prev or l.hash <> encode(sha256(convert_to(concat_ws('|', l.prev_hash, l.kind, coalesce(l.pass_id::text, ''),
         coalesce(l.item_kind, ''), coalesce(l.item_ref::text, ''), coalesce(l.component, ''), l.detail::text), 'UTF8')), 'hex') then
      return false;
    end if;
    n := n + 1;
    if l.chain_pos <> n then return false; end if;
    prev := l.hash;
  end loop;
  return n = total;
end $$;

revoke execute on function app.route_tick(), app.route_trace(text, uuid), app.route_chain_ok() from public;
grant execute on function app.route_tick(), app.route_trace(text, uuid), app.route_chain_ok() to dog_app;
reset role;

-- ================= The live handoffs, through passes (H0 step 3b) =================
-- Wired (route_settings.wired, on):
--   edge -> wall           every item the Wall decides (tasks, submissions, disputes, evidence, a PR's files);
--   wall -> egress         pass (allowed, no flags) and refuse (blocked);
--   wall -> reviewers      flag and hold, for a submission: each model reviewer that is on (none on: noted on the chain);
--   reviewer -> next       "ok" -> egress (no concern); "concern" from the exploit researcher or penetration tester ->
--                          the CSO (security finding); from quality assurance or the solution architect -> Second Look (hold);
--   second_look -> next    clear -> egress (clear); leave -> egress (keep held); reject -> the CSO (security);
--   cso -> next            the CSO's model: attack -> healer (confirmed attack), exception -> human, closed -> egress;
--   human -> next          an administrator's decision -> egress or the healer (decided);
--   egress and healer      take what was sent to them, in the route tick.
-- The reviewers and Second Look still read unrouted items as before (route_settings.unrouted_reads); only what came by
-- a pass is forwarded. Not wired, and why: harness/PLAN.md (H0) and RISKS.md RK168.

-- ---- The CSO's queue and model role ----
set local role dog_owner;
alter table app.oversight_roles drop constraint oversight_roles_role_check;
alter table app.oversight_roles add constraint oversight_roles_role_check
  check (role = any (array['exploit_researcher', 'penetration_tester', 'quality_assurance', 'solution_architect', 'fable_report', 'fable_crosscheck', 'classifier', 'cso']));
alter table app.oversight_calls drop constraint oversight_calls_role_check;
alter table app.oversight_calls add constraint oversight_calls_role_check
  check (role = any (array['exploit_researcher', 'penetration_tester', 'quality_assurance', 'solution_architect', 'fable_report', 'fable_crosscheck', 'classifier', 'cso']));
-- Off, like every new paid role (077): no model call until Aaron turns it on. Its queue still takes what is sent to it,
-- so nothing stalls, and the administrators get one alert a day while items wait.
alter table app.oversight_roles disable row level security;
-- On a model the free tier serves, as every reviewer is since 091 (Ministral 14B, 091's price).
insert into app.oversight_roles (role, model, call_price_centi_cents, mode, daily_call_cap) values ('cso', 'mistral/ministral-14b', 10, 'off', 200);
alter table app.oversight_roles enable row level security;

create table app.cso_items (
  id uuid primary key default app.uuid_v7(),
  -- What was sent: a routed item (its kind and ref), or a lateral-movement alert (kind route_alert, ref the alert).
  kind text not null check (char_length(kind) between 2 and 40 and kind ~ '^[a-z][a-z_]*$'),
  ref uuid not null,
  pass_id uuid,
  from_component text not null check (char_length(from_component) between 2 and 63),
  decision text not null check (char_length(decision) between 2 and 40),
  body jsonb not null default '{}'::jsonb check (jsonb_typeof(body) = 'object' and octet_length(body::text) <= 20000),
  status text not null default 'waiting' check (status = any (array['waiting', 'claimed', 'decided', 'failed'])),
  attempts integer not null default 0 check (attempts between 0 and 10),
  verdict text check (verdict = any (array['attack', 'exception', 'closed', 'investigate'])),
  reason text check (char_length(reason) <= 300),
  model text check (char_length(model) <= 80),
  error text check (char_length(error) <= 40),
  created_at timestamptz not null default now(),
  claimed_at timestamptz,
  decided_at timestamptz
);
create index cso_items_status on app.cso_items (status, created_at);
alter table app.cso_items enable row level security;
alter table app.cso_items force row level security;
create policy cso_items_work on app.cso_items for all to dog_work using (true) with check (true);
create policy cso_items_owner on app.cso_items for select to dog_owner using (true);
grant select, insert, update on app.cso_items to dog_work;

-- ---- edge -> wall -> next, as the Wall decides ----
-- A trigger on the Wall's own decision log: the edge announces the item to the Wall, the Wall accepts it and announces
-- the next hop from its decision. A failure here never stops the work: the item goes ahead as before and the
-- administrators get one alert a day.
create function app.route_on_wall() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
declare w boolean; d text; r jsonb; n integer := 0; rv text;
begin
  select x.wired into w from app.route_settings x where x.singleton;
  if not coalesce(w, false) then return null; end if;
  begin
    r := app.rt_edge('send', jsonb_build_object('kind', new.kind, 'ref', new.ref, 'to', 'wall', 'decision', 'submitted'));
    if not coalesce((r ->> 'ok')::boolean, false) then return null; end if;
    perform app.rt_wall('take', jsonb_build_object('kind', new.kind, 'ref', new.ref));
    d := case when new.decision = 'block' then 'refuse' when new.decision = 'hold' then 'hold'
              when jsonb_array_length(new.flags) > 0 then 'flag' else 'pass' end;
    if d in ('pass', 'refuse') then
      perform app.rt_wall('send', jsonb_build_object('kind', new.kind, 'ref', new.ref, 'to', 'egress', 'decision', d));
    elsif new.kind = 'submission' then
      -- Each model reviewer that is on and under its cap; none: Second Look (a person when Second Look is off).
      for rv in select o.role from app.oversight_roles o
                 where o.role = any (array['exploit_researcher', 'penetration_tester', 'quality_assurance', 'solution_architect'])
                   and app.route_ready(o.role) order by o.role loop
        perform app.rt_wall('send', jsonb_build_object('kind', new.kind, 'ref', new.ref, 'to', rv, 'decision', d));
        n := n + 1;
      end loop;
      if n = 0 then
        perform app.route_off_alert('wall', 'exploit_researcher');
        perform app.rt_wall('send', jsonb_build_object('kind', new.kind, 'ref', new.ref, 'to', 'second_look', 'decision', d));
      end if;
    elsif new.kind <> 'pr_files' then
      -- 3e: no reviewer reads a task, a dispute or evidence: Second Look does.
      perform app.rt_wall('send', jsonb_build_object('kind', new.kind, 'ref', new.ref, 'to', 'second_look', 'decision', d));
    end if;
    -- 3e: a pull request's files also go to Third Look, which reads them; 3g: so does a link sent as work.
    if new.kind = 'pr_files' then
      perform app.rt_wall('send', jsonb_build_object('kind', new.kind, 'ref', new.ref, 'to', 'third_look', 'decision', 'read files'));
    elsif new.kind = 'submission' and exists (select 1 from app.work_submissions x where x.id = new.ref and x.artifact_kind = 'link') then
      perform app.rt_wall('send', jsonb_build_object('kind', new.kind, 'ref', new.ref, 'to', 'third_look', 'decision', 'read link'));
    end if;
  exception when others then
    perform app.notify(null, 'alert', 'A layer pass failed at the Wall',
      'The route step for a ' || new.kind || ' failed (' || sqlstate || '). The item went ahead as before; the route has a gap for it.',
      '/admin/review', 'route', new.ref, 'route:fail:wall:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
  end;
  return null;
end $$;
revoke execute on function app.route_on_wall() from public;
create trigger route_on_wall after insert on app.wall_decisions for each row execute function app.route_on_wall();

-- ---- reviewer -> next, and second_look -> next (run with the work role's rights, as each component) ----
create function app.route_reviewer_next(p_role text, p_sub uuid, p_verdict text) returns void
language plpgsql set search_path = pg_catalog as $$
declare h jsonb; dest text; dec text; k text := case when p_role = 'classifier' then 'post' else 'submission' end;
begin
  if p_role <> all (array['classifier', 'exploit_researcher', 'penetration_tester', 'quality_assurance', 'solution_architect']) or p_verdict is null then return; end if;
  if not coalesce((select x.wired from app.route_settings x where x.singleton), false) then return; end if;
  execute format('select app.rt_%s($1, $2)', p_role) into h using 'held', jsonb_build_object('kind', k, 'ref', p_sub);
  if not coalesce((h ->> 'held')::boolean, false) then return; end if;
  if p_verdict = 'ok' then dest := 'egress'; dec := 'no concern';
  -- The classifier looks for phishing and prompt injection: a security finding, as the exploit researcher's.
  elsif p_role in ('classifier', 'exploit_researcher', 'penetration_tester') then dest := 'cso'; dec := 'security finding';
  else dest := 'second_look'; dec := 'hold'; end if;
  execute format('select app.rt_%s($1, $2)', p_role) using 'send', jsonb_build_object('kind', k, 'ref', p_sub, 'to', dest, 'decision', dec);
end $$;

create function app.route_sl_next(p_kind text, p_ref uuid, p_decision text) returns void
language plpgsql set search_path = pg_catalog as $$
declare h jsonb;
begin
  if p_decision is null or p_decision <> all (array['clear', 'leave', 'reject']) then return; end if;
  if not coalesce((select x.wired from app.route_settings x where x.singleton), false) then return; end if;
  h := app.rt_second_look('held', jsonb_build_object('kind', p_kind, 'ref', p_ref));
  if not coalesce((h ->> 'held')::boolean, false) then return; end if;
  -- 3e, appeals (096): Second Look's clear upholds it (out); anything else goes to a person.
  if p_kind = 'heal_appeal' then
    perform app.rt_second_look('send', jsonb_build_object('kind', p_kind, 'ref', p_ref,
      'to', case p_decision when 'clear' then 'egress' else 'human' end, 'decision', case p_decision when 'clear' then 'clear' else 'unsure' end));
    return;
  end if;
  perform app.rt_second_look('send', jsonb_build_object('kind', p_kind, 'ref', p_ref,
    'to', case p_decision when 'reject' then 'cso' else 'egress' end,
    'decision', case p_decision when 'clear' then 'clear' when 'leave' then 'keep held' else 'security' end));
end $$;
revoke execute on function app.route_reviewer_next(text, uuid, text), app.route_sl_next(text, uuid, text) from public;
grant execute on function app.route_reviewer_next(text, uuid, text), app.route_sl_next(text, uuid, text) to dog_work;

-- ---- human: an administrator's inbox and decision ----
create function app.route_human_inbox() returns jsonb
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if app.actor_kind() <> 'admin' then raise exception 'only an administrator reads the person''s route inbox' using errcode = '42501'; end if;
  return app.rt_human('inbox', '{}'::jsonb);
end $$;
create function app.route_human_decide(p_kind text, p_ref uuid, p_to text) returns jsonb
language plpgsql security definer set search_path = pg_catalog as $$
declare t jsonb;
begin
  if app.actor_kind() <> 'admin' then raise exception 'only an administrator decides for the person' using errcode = '42501'; end if;
  if p_to is null or p_to <> all (array['egress', 'healer']) then raise exception 'bad destination' using errcode = '22023'; end if;
  -- 3j: an appeal is decided by 096's own appeal decision (heal/decide), which takes it out; the healer takes only a post,
  -- a submission or a task (it makes the person's confirmation an incident).
  if p_kind = 'heal_appeal' then raise exception 'decide an appeal with heal/decide' using errcode = '22023'; end if;
  if p_to = 'healer' and p_kind <> all (array['post', 'submission', 'task']) then
    raise exception 'only a post, a submission or a task goes to the healer' using errcode = '22023';
  end if;
  t := app.rt_human('take', jsonb_build_object('kind', p_kind, 'ref', p_ref));
  if jsonb_array_length(coalesce(t -> 'taken', '[]'::jsonb)) = 0
     and not coalesce((app.rt_human('held', jsonb_build_object('kind', p_kind, 'ref', p_ref)) ->> 'held')::boolean, false) then
    return jsonb_build_object('ok', false, 'reason', 'nothing_waiting');
  end if;
  return app.rt_human('send', jsonb_build_object('kind', p_kind, 'ref', p_ref, 'to', p_to, 'decision', 'decided'));
end $$;
revoke execute on function app.route_human_inbox(), app.route_human_decide(text, uuid, text) from public;
grant execute on function app.route_human_inbox(), app.route_human_decide(text, uuid, text) to dog_app;
reset role;

-- ---- The work role's claim and record functions, wired ----
grant create on schema app to dog_work;
set local role dog_work;

-- 094's claim, plus: work a live pass brought to this reviewer is taken first (and accepted); then, while
-- unrouted_reads is on, today's reads as before.
create or replace function app.oversight_claim(p_role text, p_n integer) returns table (submission_id uuid, model text)
language plpgsql security definer set search_path = pg_catalog as $$
declare
  s record;
  r record;
  spent bigint;
  today integer;
  k integer;
  rw boolean;
  ru boolean;
  t jsonb;
  p jsonb;
  sub uuid;
  v record;
  routed uuid[] := '{}';
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer runs the model reviewers' using errcode = '42501';
  end if;
  if p_n is null or p_n < 1 or p_n > 3 then raise exception 'bad claim' using errcode = '22023'; end if;
  select * into s from app.oversight_settings x where x.singleton;
  select * into r from app.oversight_roles x where x.role = p_role for update;
  if r.id is null or r.mode = 'off' or s.monthly_cap_cents = 0 or r.role in ('fable_report', 'fable_crosscheck', 'classifier', 'cso') then return; end if;
  select count(*) into today from app.oversight_calls c where c.role = p_role and c.created_at >= date_trunc('day', now() at time zone 'UTC') at time zone 'UTC';
  k := least(p_n, r.daily_call_cap - today);
  if s.monthly_cap_cents is not null then
    select coalesce(sum(c.centi_cents), 0) into spent from app.oversight_calls c where c.created_at >= date_trunc('month', now() at time zone 'UTC') at time zone 'UTC';
    k := least(k, ((s.monthly_cap_cents::bigint * 100 - spent) / r.call_price_centi_cents)::integer);
  end if;
  if k < 1 then return; end if;
  select x.wired, x.unrouted_reads into rw, ru from app.route_settings x where x.singleton;
  -- 097: what the Wall sent this reviewer by a live pass.
  if coalesce(rw, false) then
    begin
      execute format('select app.rt_%s($1, $2)', p_role) into t using 'take_all', jsonb_build_object('kind', 'submission', 'max', k);
    exception when others then t := null; end;
    for p in select * from jsonb_array_elements(coalesce(t -> 'taken', '[]'::jsonb)) loop
      sub := (p ->> 'ref')::uuid;
      select c.verdict, c.error into v from app.oversight_calls c where c.submission_id = sub and c.role = p_role order by c.created_at desc limit 1;
      if found and (v.verdict is not null or v.error = 'pending') then
        -- Already read (as an unrouted read): its answer goes on now. Still pending: it goes on when recorded.
        if v.verdict is not null then perform app.route_reviewer_next(p_role, sub, v.verdict); end if;
      else
        -- Never read, or (3e) its last reading failed and the tick sent it again: read it now.
        insert into app.oversight_calls (role, submission_id, model, centi_cents, error) values (p_role, sub, r.model, r.call_price_centi_cents, 'pending');
        routed := routed || sub;
      end if;
    end loop;
  end if;
  return query select u, r.model from unnest(routed) u;
  k := k - coalesce(array_length(routed, 1), 0);
  if k < 1 or (coalesce(rw, false) and not coalesce(ru, true)) then return; end if;
  return query
    with picked as (
      select x.id from app.work_submissions x
       where x.status in ('waiting', 'review', 'passed') and (x.created_at > now() - interval '2 days' or (x.status = 'review' and x.route = 'admin'))
         and not exists (select 1 from app.oversight_calls c where c.submission_id = x.id and c.role = p_role)
       -- 094 review: held work waits on these readings, so it is read first, and while it waits, however old.
       order by (x.status = 'review' and x.route = 'admin') desc, x.created_at limit k),
    booked as (insert into app.oversight_calls (role, submission_id, model, centi_cents, error)
               select p_role, picked.id, r.model, r.call_price_centi_cents, 'pending' from picked returning oversight_calls.submission_id)
    select b.submission_id, r.model from booked b;
end $$;

-- 077's record, plus: a reviewer that holds the item by a pass announces its next hop from the verdict.
create or replace function app.oversight_record(p_role text, p_sub uuid, p_verdict text, p_reason text, p_error text) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
declare ok boolean;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer records the model reviewers' using errcode = '42501';
  end if;
  update app.oversight_calls c set verdict = case when p_error is null then p_verdict end, reason = left(p_reason, 300), error = left(p_error, 40)
   where c.role = p_role and c.submission_id = p_sub and c.error = 'pending';
  ok := found;
  if ok and p_error is not null and p_role = any (array['exploit_researcher', 'penetration_tester', 'quality_assurance', 'solution_architect'])
     and coalesce((select x.wired from app.route_settings x where x.singleton), false) then
    -- 3e: the error route: the failure is recorded on the pass; the tick sends it again once, then onward.
    begin
      execute format('select app.rt_%s($1, $2)', p_role) using 'fail', jsonb_build_object('kind', 'submission', 'ref', p_sub, 'why', left(p_error, 40));
    exception when others then null;
    end;
  end if;
  if ok and p_error is null then
    begin
      perform app.route_reviewer_next(p_role, p_sub, p_verdict);
    exception when others then
      perform app.notify(null, 'alert', 'A layer pass failed at a reviewer',
        'The ' || p_role || '''s route step failed (' || sqlstate || '). Its reading is recorded; the route has a gap for this item.',
        '/admin/review', 'submission', p_sub, 'route:fail:' || p_role || ':' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
    end;
  end if;
  return ok;
end $$;

-- 070's claim, plus: what a live pass brought to Second Look is taken (queued if it isn't, forwarded at once if Second
-- Look already answered it); then the queue as before (unrouted items only while unrouted_reads is on).
create or replace function app.sl_item_claim(p_n integer) returns table (id uuid, kind text, body text, model text)
language plpgsql security definer set search_path = pg_catalog as $$
declare s record; today integer; rw boolean; ru boolean; t jsonb; p jsonb; kk text; rf uuid; it record; b text;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer hands items to Second Look' using errcode = '42501';
  end if;
  if p_n is null or p_n < 1 or p_n > 3 then raise exception 'bad Second Look claim' using errcode = '22023'; end if;
  select x.mode, x.model into s from app.sl_settings x where x.singleton;
  if not found or s.mode = 'off' then return; end if;
  -- Copies are kept 30 days after Second Look answers, then only the decision's existence remains in the alerts.
  delete from app.sl_items i where i.decided_at < now() - interval '30 days';
  select x.wired, x.unrouted_reads into rw, ru from app.route_settings x where x.singleton;
  if coalesce(rw, false) then
    begin
      -- A post JEVs holds (sent as hold) is for Second Look's held-post queue (sl_claim), not this one.
      t := app.rt_second_look('take_all', jsonb_build_object('max', 50, 'skip', 'post:hold'));
    exception when others then t := null; end;
    for p in select * from jsonb_array_elements(coalesce(t -> 'taken', '[]'::jsonb)) loop
      kk := p ->> 'kind'; rf := (p ->> 'ref')::uuid;
      if kk <> all (array['task', 'submission', 'dispute', 'evidence', 'post', 'heal_appeal']) then continue; end if;
      select i.id, i.decided_at, i.decision into it from app.sl_items i where i.kind = kk and i.ref = rf;
      if it.id is null then
        b := case kk when 'submission' then (select x.note from app.work_submissions x where x.id = rf)
                     when 'task' then (select x.title || E'\n' || x.description from app.work_tasks x where x.id = rf)
                     when 'dispute' then (select x.reason from app.work_disputes x where x.id = rf)
                     when 'post' then (select x.body from app.posts x where x.id = rf)
                     when 'evidence' then (select x.note from app.work_dispute_evidence x where x.id = rf) end;
        insert into app.sl_items (kind, ref, author_member, body)
          values (kk, rf, null, left(coalesce(nullif(btrim(b), ''), '(no text: sent by the ' || coalesce(p ->> 'from', 'route') || ')'), 6000))
          on conflict do nothing;
      elsif it.decided_at is not null then
        perform app.route_sl_next(kk, rf, it.decision);
      end if;
    end loop;
  end if;
  select count(*) into today from app.sl_items i where i.claimed_at >= date_trunc('day', now() at time zone 'UTC') at time zone 'UTC';
  if today >= 200 then return; end if;
  return query
    with picked as (
      select i.id from app.sl_items i
       where i.decided_at is null and (i.claimed_at is null or i.claimed_at < now() - interval '3 minutes')
         and (not coalesce(rw, false) or coalesce(ru, true)
              or coalesce((app.rt_second_look('held', jsonb_build_object('kind', i.kind, 'ref', i.ref)) ->> 'held')::boolean, false))
         -- No one author takes more than 20 of the day's 200 (the fresh review, M3): theirs wait for tomorrow.
         and (i.author_member is null or (select count(*) from app.sl_items j where j.author_member = i.author_member
               and j.claimed_at >= date_trunc('day', now() at time zone 'UTC') at time zone 'UTC') < 20)
       order by i.created_at, i.id limit least(p_n, 200 - today) for update skip locked),
    claimed as (update app.sl_items i set claimed_at = now() from picked where i.id = picked.id returning i.id, i.kind, i.body)
    select c.id, c.kind, c.body, s.model from claimed c;
end $$;

-- 070's record, plus: Second Look's answer on an item it holds by a pass announces the next hop.
create or replace function app.sl_item_decide(p_id uuid, p_model text, p_decision text, p_reason text) returns text
language plpgsql security definer set search_path = pg_catalog as $$
declare i record;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer records Second Look''s answers' using errcode = '42501';
  end if;
  if p_decision is null or p_decision <> all (array['clear', 'reject', 'leave']) then raise exception 'bad decision' using errcode = '22023'; end if;
  update app.sl_items x set decided_at = now(), decision = p_decision, model = left(p_model, 60), reason = left(p_reason, 1000)
   where x.id = p_id and x.decided_at is null returning * into i;
  if i.id is null then return 'not_waiting'; end if;
  -- A reject flags for the administrator; nothing is hidden or held.
  if p_decision = 'reject' then
    perform app.notify(null, 'alert', 'Second Look flagged a ' || i.kind, left(coalesce(p_reason, 'Something looked wrong.'), 300),
      case i.kind when 'task' then '/tasks/' || i.ref when 'submission' then '/admin/review#work' else '/admin/review#work' end,
      case i.kind when 'task' then 'task' else 'submission' end,
      case i.kind when 'task' then i.ref
                  when 'submission' then i.ref
                  when 'dispute' then (select d.submission_id from app.work_disputes d where d.id = i.ref)
                  else (select d.submission_id from app.work_dispute_evidence e join app.work_disputes d on d.id = e.dispute_id where e.id = i.ref) end,
      'sl:item:' || i.id);
  end if;
  begin
    perform app.route_sl_next(i.kind, i.ref, p_decision);
  exception when others then
    perform app.notify(null, 'alert', 'A layer pass failed at Second Look',
      'Second Look''s route step failed (' || sqlstate || '). Its answer is recorded; the route has a gap for this item.',
      '/admin/review', 'route', i.ref, 'route:fail:second_look:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
  end;
  return p_decision;
end $$;

-- The CSO (a new route, push-down only). The timer's claim takes everything a live pass brought to the CSO, and the
-- lateral-movement alerts addressed to it, into its queue; then, only while the CSO's model role is on and within its
-- caps, hands up to 3 to the model. Off, the queue keeps them (nothing stalls) and the administrators get one alert a day.
create function app.cso_claim(p_n integer) returns table (id uuid, kind text, ref uuid, from_component text, decision text, body jsonb, model text)
language plpgsql security definer set search_path = pg_catalog as $$
declare s record; r record; rw boolean; t jsonb; k integer; today integer; spent bigint; waiting integer;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer runs the CSO' using errcode = '42501';
  end if;
  if p_n is null or p_n < 1 or p_n > 3 then raise exception 'bad claim' using errcode = '22023'; end if;
  -- 3k: while the CSO's model is off, takes nothing in (the tick moves what waits to the person's inbox).
  if not exists (select 1 from app.oversight_roles x where x.role = 'cso' and x.mode = 'on')
     or coalesce((select x.monthly_cap_cents = 0 from app.oversight_settings x where x.singleton), false) then return; end if;
  select x.wired into rw from app.route_settings x where x.singleton;
  if coalesce(rw, false) then
    t := app.rt_cso('take_all', jsonb_build_object('max', 50));
    insert into app.cso_items (kind, ref, pass_id, from_component, decision, body)
      select e ->> 'kind', (e ->> 'ref')::uuid, (e ->> 'pass')::uuid, e ->> 'from', e ->> 'decision',
             case when e ->> 'kind' = 'submission' then coalesce((
               select jsonb_build_object('title', tk.title, 'description', tk.description, 'note', x.note, 'link', x.artifact_url,
                        'files', (select f.files from app.tl_files f where f.number = x.pr_number))
                 from app.work_submissions x join app.work_tasks tk on tk.id = x.task_id where x.id = (e ->> 'ref')::uuid), '{}'::jsonb)
                  else '{}'::jsonb end
        from jsonb_array_elements(coalesce(t -> 'taken', '[]'::jsonb)) e;
    t := app.rt_cso('inbox', '{}'::jsonb);
    insert into app.cso_items (kind, ref, from_component, decision, body)
      select 'route_alert', (e ->> 'id')::uuid, left(e ->> 'about', 63), 'lateral movement', jsonb_build_object('alert', e -> 'detail', 'about', e ->> 'about')
        from jsonb_array_elements(coalesce(t -> 'alerts', '[]'::jsonb)) e
       where e ->> 'kind' = 'lateral' and not exists (select 1 from app.cso_items c where c.kind = 'route_alert' and c.ref = (e ->> 'id')::uuid);
  end if;
  select * into s from app.oversight_settings x where x.singleton;
  select * into r from app.oversight_roles x where x.role = 'cso' for update;
  if r.id is null or r.mode = 'off' or s.monthly_cap_cents = 0 then
    select count(*) into waiting from app.cso_items c where c.status = 'waiting';
    if waiting > 0 then
      perform app.notify(null, 'alert', 'Items wait for the CSO', waiting || ' items wait in the CSO''s queue, and its model role is off. They are kept; nothing is dropped.',
        '/admin/review', 'route', null, 'cso:off:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
    end if;
    return;
  end if;
  select count(*) into today from app.oversight_calls c where c.role = 'cso' and c.created_at >= date_trunc('day', now() at time zone 'UTC') at time zone 'UTC';
  k := least(p_n, r.daily_call_cap - today);
  if s.monthly_cap_cents is not null then
    select coalesce(sum(c.centi_cents), 0) into spent from app.oversight_calls c where c.created_at >= date_trunc('month', now() at time zone 'UTC') at time zone 'UTC';
    k := least(k, ((s.monthly_cap_cents::bigint * 100 - spent) / r.call_price_centi_cents)::integer);
  end if;
  if k < 1 then return; end if;
  return query
    with picked as (
      select c.id from app.cso_items c
       where c.status = 'waiting' or (c.status = 'claimed' and c.claimed_at < now() - interval '5 minutes')
       order by c.created_at, c.id limit k for update skip locked),
    upd as (update app.cso_items c set status = 'claimed', claimed_at = now(), model = r.model from picked where c.id = picked.id returning c.*),
    booked as (insert into app.oversight_calls (role, submission_id, model, centi_cents, error)
               select 'cso', case when u.kind = 'submission' then u.ref end, r.model, r.call_price_centi_cents, 'pending' from upd u returning 1)
    select u.id, u.kind, u.ref, u.from_component, u.decision, u.body, r.model from upd u;
end $$;

-- The CSO's answer: attack (to a person, who confirms it to the healer: 096, the healer acts only on a person's
-- confirmation), exception (to a person), closed (out). On a lateral-movement alert, attack or exception is an alert for the administrators. A failed
-- call is tried again, 3 times in all, then the item is marked failed with an alert.
create function app.cso_record(p_id uuid, p_verdict text, p_reason text, p_error text) returns text
language plpgsql security definer set search_path = pg_catalog as $$
declare c record; rw boolean;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer records the CSO' using errcode = '42501';
  end if;
  if p_error is null and (p_verdict is null or p_verdict <> all (array['attack', 'exception', 'closed', 'investigate'])) then
    raise exception 'bad CSO verdict' using errcode = '22023';
  end if;
  select * into c from app.cso_items x where x.id = p_id and x.status = 'claimed' for update;
  if c.id is null then return 'not_claimed'; end if;
  update app.oversight_calls o set verdict = case when p_error is null then case when p_verdict = 'closed' then 'ok' else 'concern' end end,
         reason = left(p_reason, 300), error = left(p_error, 40)
   where o.id = (select y.id from app.oversight_calls y where y.role = 'cso' and y.error = 'pending'
                    and y.submission_id is not distinct from (case when c.kind = 'submission' then c.ref end)
                  order by y.created_at limit 1);
  if p_error is not null then
    if c.attempts + 1 >= 3 then
      update app.cso_items x set status = 'failed', attempts = c.attempts + 1, error = left(p_error, 40) where x.id = c.id;
      perform app.notify(null, 'alert', 'The CSO could not decide an item', 'Three model calls failed for a ' || c.kind || ' (' || left(p_error, 40) || '). It is kept in the CSO''s queue as failed.',
        '/admin/review', 'route', c.ref, 'cso:failed:' || c.id);
      return 'failed';
    end if;
    update app.cso_items x set status = 'waiting', claimed_at = null, attempts = c.attempts + 1, error = left(p_error, 40) where x.id = c.id;
    return 'retry';
  end if;
  update app.cso_items x set status = 'decided', verdict = p_verdict, reason = left(p_reason, 300), decided_at = now() where x.id = c.id;
  if c.kind = 'route_alert' then
    if p_verdict <> 'closed' then
      perform app.notify(null, 'alert', 'The CSO: ' || p_verdict || ' on a lateral-movement alert (' || left(c.from_component, 60) || ')',
        left(coalesce(p_reason, ''), 300), '/admin/review', 'route', c.ref, 'cso:alert:' || c.id);
    end if;
    return p_verdict;
  end if;
  -- 3i (review 1): Third Look reads only a pull request's files or a link sent as work, once. Anything else, or work it
  -- has already decided, goes to a person instead (an exception), so nothing loops between the CSO and Third Look.
  if p_verdict = 'investigate' and not (
       (c.kind = 'pr_files' or (c.kind = 'submission' and exists (select 1 from app.work_submissions x where x.id = c.ref and x.artifact_kind = 'link')))
       and not exists (select 1 from app.tl_reviews r where r.submission_id = c.ref and r.decided_at is not null)) then
    p_verdict := 'exception';
    p_reason := left('Third Look can''t read this (' || c.kind || ', or already decided); for a person. ' || coalesce(p_reason, ''), 300);
    update app.cso_items x set verdict = 'exception', reason = p_reason where x.id = c.id;
  end if;
  select x.wired into rw from app.route_settings x where x.singleton;
  if coalesce(rw, false) then
    perform app.rt_cso('send', jsonb_build_object('kind', c.kind, 'ref', c.ref,
      'to', case p_verdict when 'closed' then 'egress' when 'investigate' then 'third_look' else 'human' end,
      'decision', case p_verdict when 'attack' then 'confirmed attack' when 'exception' then 'exception' when 'investigate' then 'investigate' else 'closed' end));
  end if;
  return p_verdict;
end $$;
revoke execute on function app.cso_claim(integer), app.cso_record(uuid, text, text, text) from public;
grant execute on function app.cso_claim(integer), app.cso_record(uuid, text, text, text) to dog_app;
reset role;
revoke create on schema app from dog_work;

-- ================= 3e: the rest of the components we can program =================
-- The owner role the route functions run as reads only the two looks' settings. Members' words (posts, Second Look's
-- copies, appeals) stay unreadable to it under forced row-level security: what it needs from them (a hash, a count) it
-- asks of the role that already reads them, through the narrow functions below.
set local role dog_owner;
create policy sl_settings_route_read on app.sl_settings for select to dog_owner using (true);
create policy tl_settings_route_read on app.tl_settings for select to dog_owner using (true);

-- Second Look reads posts sent to it by a pass, in its item queue.
alter table app.sl_items drop constraint sl_items_kind_check;
alter table app.sl_items add constraint sl_items_kind_check check (kind = any (array['task', 'submission', 'dispute', 'evidence', 'heal_appeal', 'post']));

-- ---- Posts: edge -> wall -> the classifier (or Second Look, or a person) or out ----
-- The post gate (JEVs, the healer's fingerprints) runs before the insert as before; a post it refuses never enters.
-- The Wall's text rules decide the post's route: a blocking rule refuses (out), any flag sends it to the classifier.
-- Routing never changes the post itself (push-down only): JEVs and the reviewers still decide what is shown.
create function app.route_on_post() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
declare w boolean; f jsonb; d text; r jsonb;
begin
  select x.wired into w from app.route_settings x where x.singleton;
  if not coalesce(w, false) then return null; end if;
  -- 3g: an edit re-enters at the edge, so the edited words' hash is checked again.
  if tg_op = 'UPDATE' and new.body is not distinct from old.body then return null; end if;
  begin
    r := app.rt_edge('send', jsonb_build_object('kind', 'post', 'ref', new.id, 'to', 'wall', 'decision', case when tg_op = 'UPDATE' then 'edited' else 'submitted' end));
    if not coalesce((r ->> 'ok')::boolean, false) then return null; end if;
    perform app.rt_wall('take', jsonb_build_object('kind', 'post', 'ref', new.id));
    f := app.wall_text_flags(new.body);
    d := case when app.wall_decide(f) = 'block' then 'refuse' when jsonb_array_length(f) > 0 then 'flag' else 'pass' end;
    perform app.rt_wall('send', jsonb_build_object('kind', 'post', 'ref', new.id,
      'to', case when d in ('pass', 'refuse') then 'egress' else 'classifier' end, 'decision', d));
  exception when others then
    perform app.notify(null, 'alert', 'A layer pass failed at the Wall',
      'The route step for a post failed (' || sqlstate || '). The post went ahead as before; the route has a gap for it.',
      '/admin/review', 'route', new.id, 'route:fail:post:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
  end;
  return null;
end $$;
revoke execute on function app.route_on_post() from public;
create trigger route_on_post after insert or update of body on app.posts for each row execute function app.route_on_post();

-- ---- Third Look: takes the pass when it claims the work, announces done or a finding when it answers ----
create function app.route_on_tl() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
declare h jsonb; k text;
begin
  if not coalesce((select x.wired from app.route_settings x where x.singleton), false) then return null; end if;
  begin
    -- A pull request's files (kind pr_files) or a link, or what the CSO asked it to investigate (either kind).
    if tg_op = 'INSERT' then
      perform app.rt_third_look('take', jsonb_build_object('kind', 'pr_files', 'ref', new.submission_id));
      perform app.rt_third_look('take', jsonb_build_object('kind', 'submission', 'ref', new.submission_id));
    elsif old.decided_at is null and new.decided_at is not null then
      for k in select unnest(array['pr_files', 'submission']) loop
        h := app.rt_third_look('held', jsonb_build_object('kind', k, 'ref', new.submission_id));
        if coalesce((h ->> 'held')::boolean, false) then
          perform app.rt_third_look('send', jsonb_build_object('kind', k, 'ref', new.submission_id,
            'to', case when new.suggestion = 'pass' then 'egress' else 'cso' end, 'decision', case when new.suggestion = 'pass' then 'done' else 'finding' end));
        end if;
      end loop;
    end if;
  exception when others then
    perform app.notify(null, 'alert', 'A layer pass failed at Third Look', 'Third Look''s route step failed (' || sqlstate || '). Its answer is recorded.',
      '/admin/review', 'route', new.submission_id, 'route:fail:third_look:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
  end;
  return null;
end $$;
revoke execute on function app.route_on_tl() from public;
create trigger route_on_tl after insert or update on app.tl_reviews for each row execute function app.route_on_tl();

-- ---- Healer appeals (096's rules): in through the edge to the healer; a refusal only to a person; others to Second
-- Look (whose clear upholds it out, anything else to a person); a trusted account's upheld out; a person's decision out.
create function app.route_on_appeal() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
declare h jsonb; t jsonb;
begin
  if not coalesce((select x.wired from app.route_settings x where x.singleton), false) then return null; end if;
  begin
    if tg_op = 'INSERT' then
      -- 3g: in through the edge and the Wall, whose text rules read the reason (a flag goes with it; nothing is refused:
      -- the healer's own appeal rules decide).
      perform app.rt_edge('send', jsonb_build_object('kind', 'heal_appeal', 'ref', new.id, 'to', 'wall', 'decision', 'appeal'));
      perform app.rt_wall('take', jsonb_build_object('kind', 'heal_appeal', 'ref', new.id));
      perform app.rt_wall('send', jsonb_build_object('kind', 'heal_appeal', 'ref', new.id, 'to', 'healer',
        'decision', case when jsonb_array_length(app.wall_text_flags(new.reason)) > 0 then 'appeal flagged' else 'appeal' end));
      perform app.rt_healer('take', jsonb_build_object('kind', 'heal_appeal', 'ref', new.id));
      return null;
    end if;
    if new.status is not distinct from old.status then return null; end if;
    h := app.rt_healer('held', jsonb_build_object('kind', 'heal_appeal', 'ref', new.id));
    if coalesce((h ->> 'held')::boolean, false) then
      if new.status = 'second_look' then
        perform app.rt_healer('send', jsonb_build_object('kind', 'heal_appeal', 'ref', new.id, 'to', 'second_look', 'decision', 'appeal'));
      elsif new.status = 'review' then
        perform app.rt_healer('send', jsonb_build_object('kind', 'heal_appeal', 'ref', new.id, 'to', 'human', 'decision', 'refusal-only appeal'));
      elsif new.status = 'upheld' then
        perform app.rt_healer('send', jsonb_build_object('kind', 'heal_appeal', 'ref', new.id, 'to', 'egress', 'decision', 'restored'));
      elsif new.status = 'kept' then
        perform app.rt_healer('send', jsonb_build_object('kind', 'heal_appeal', 'ref', new.id, 'to', 'egress', 'decision', 'refused'));
      end if;
    elsif new.status in ('upheld', 'kept') and new.decided_by = 'reviewer' then
      -- A person (an administrator) decided it: the person's pass takes it out.
      t := app.rt_human('take', jsonb_build_object('kind', 'heal_appeal', 'ref', new.id));
      if coalesce((app.rt_human('held', jsonb_build_object('kind', 'heal_appeal', 'ref', new.id)) ->> 'held')::boolean, false) then
        perform app.rt_human('send', jsonb_build_object('kind', 'heal_appeal', 'ref', new.id, 'to', 'egress', 'decision', 'decided'));
      end if;
    end if;
  exception when others then
    perform app.notify(null, 'alert', 'A layer pass failed for a healer appeal', 'The route step failed (' || sqlstate || '). The appeal went ahead as before.',
      '/admin/review', 'route', new.id, 'route:fail:appeal:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
  end;
  return null;
end $$;
revoke execute on function app.route_on_appeal() from public;
create trigger route_on_appeal after insert or update of status on app.heal_appeals for each row execute function app.route_on_appeal();

-- ---- A confirmed attack: the CSO -> a person -> the healer, which makes it an incident (a person confirmed it, as 096
-- requires); the incident's outcome is the healer's pass out: refused when processed, restored when retracted.
alter table app.heal_incidents drop constraint heal_incidents_source_check;
alter table app.heal_incidents add constraint heal_incidents_source_check
  check (source = any (array['wall_confirmed', 'post_removed', 'dispute_upheld', 'check_reversed', 'decoy', 'invariant', 'person_confirmed']));

create function app.route_on_incident() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
declare k text; h jsonb;
begin
  if new.source <> 'person_confirmed' or new.processed is not distinct from old.processed or new.processed not in ('done', 'retracted') then return null; end if;
  if not coalesce((select x.wired from app.route_settings x where x.singleton), false) then return null; end if;
  k := case new.ref_kind when 'decision' then null else new.ref_kind end;
  -- The item's own kind is on the incident's key (route:<kind>:<pass>).
  k := coalesce(split_part(new.source_key, ':', 2), k);
  begin
    h := app.rt_healer('held', jsonb_build_object('kind', k, 'ref', new.ref));
    if coalesce((h ->> 'held')::boolean, false) then
      perform app.rt_healer('send', jsonb_build_object('kind', k, 'ref', new.ref, 'to', 'egress',
        'decision', case new.processed when 'done' then 'refused' else 'restored' end));
    end if;
  exception when others then
    perform app.notify(null, 'alert', 'A layer pass failed at the healer', 'The route step failed (' || sqlstate || ').',
      '/admin/review', 'route', new.ref, 'route:fail:healer:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
  end;
  return null;
end $$;
revoke execute on function app.route_on_incident() from public;
create trigger route_on_incident after update of processed on app.heal_incidents for each row execute function app.route_on_incident();

-- ---- Notices to members and agents leave through egress ----
-- Each function still writes its notice under its own role's rules (so no role can send what it couldn't before), but a
-- notice about an item still on its route is held, unseen, until egress accepts that item's final pass; the route tick
-- then releases it (or after 24 hours, so none is lost). Every release is on the chain. Alerts to administrators are
-- not held.
alter table app.notices add column released_at timestamptz default now();
create function app.route_notice_hold() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if new.member_id is null or not coalesce((select x.wired from app.route_settings x where x.singleton), false) then return new; end if;
  if new.subject_kind is not null and new.subject_id is not null
     and exists (select 1 from app.route_passes r where r.item_kind = new.subject_kind and r.item_ref = new.subject_id)
     and not exists (select 1 from app.route_passes r where r.item_kind = new.subject_kind and r.item_ref = new.subject_id
                      and r.receiver = 'egress' and r.status = 'accepted') then
    new.released_at := null;
  else
    new.released_at := now();
    perform app.route_log_add('deliver', null, left(new.subject_kind, 40), new.subject_id, 'egress', jsonb_build_object('notice', new.kind));
  end if;
  return new;
end $$;
revoke execute on function app.route_notice_hold() from public;
create trigger notices_route_hold before insert on app.notices for each row execute function app.route_notice_hold();
-- Members and agents (the site's role) see a notice only once egress has released it.
create policy notices_released on app.notices as restrictive for select to dog_app using (released_at is not null);
-- One read policy for the owner role: the watchtower's alerts (089), and now the notices egress still holds.
alter policy notices_owner_watchtower on app.notices
  -- (released now: Postgres checks the read policy on the row an update leaves, so the tick may see only what it is
  -- releasing in this transaction; delivered notices stay unreadable to it.)
  using ((member_id is null and kind = 'alert' and dedupe_key like 'watchtower:%') or released_at is null or released_at = now());
grant select (id, released_at) on app.notices to dog_owner;
grant update (released_at) on app.notices to dog_owner;
create policy notices_route_release on app.notices for update to dog_owner using (released_at is null) with check (released_at is not null);
reset role;

-- ---- The classifier takes routed posts first, and its answer announces the next hop ----
grant create on schema app to dog_work;
set local role dog_work;
-- The two looks' claims today. The work role already reads these; the route functions get only the counts.
create function app.route_looks_today(p_look text) returns integer
language sql stable security definer set search_path = pg_catalog as $$
  select case p_look
    when 'second_look' then (select count(*) from app.sl_items i where i.claimed_at >= date_trunc('day', now() at time zone 'UTC') at time zone 'UTC')
    when 'third_look' then (select count(*) from app.tl_reviews r where r.claimed_at >= date_trunc('day', now() at time zone 'UTC') at time zone 'UTC')
    end::integer
$$;
revoke execute on function app.route_looks_today(text) from public;
grant execute on function app.route_looks_today(text) to dog_owner;
create or replace function app.oversight_classify_claim(p_n integer) returns table (post_id uuid, model text, body text)
language plpgsql security definer set search_path = pg_catalog as $$
declare
  s record;
  r record;
  spent bigint;
  today integer;
  k integer;
  rw boolean;
  ru boolean;
  t jsonb;
  p jsonb;
  pst uuid;
  v record;
  routed uuid[] := '{}';
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer runs the classifier' using errcode = '42501';
  end if;
  if p_n is null or p_n < 1 or p_n > 10 then raise exception 'bad claim' using errcode = '22023'; end if;
  select * into s from app.oversight_settings x where x.singleton;
  select * into r from app.oversight_roles x where x.role = 'classifier' for update;
  if r.id is null or r.mode = 'off' or s.monthly_cap_cents = 0 then return; end if;
  select count(*) into today from app.oversight_calls c where c.role = 'classifier' and c.created_at >= date_trunc('day', now() at time zone 'UTC') at time zone 'UTC';
  k := least(p_n, r.daily_call_cap - today);
  if s.monthly_cap_cents is not null then
    select coalesce(sum(c.centi_cents), 0) into spent from app.oversight_calls c where c.created_at >= date_trunc('month', now() at time zone 'UTC') at time zone 'UTC';
    k := least(k, ((s.monthly_cap_cents::bigint * 100 - spent) / r.call_price_centi_cents)::integer);
  end if;
  if k < 1 then return; end if;
  select x.wired, x.unrouted_reads into rw, ru from app.route_settings x where x.singleton;
  -- 097 3e: posts the Wall sent the classifier by a live pass.
  if coalesce(rw, false) then
    begin
      t := app.rt_classifier('take_all', jsonb_build_object('kind', 'post', 'max', k));
    exception when others then t := null; end;
    for p in select * from jsonb_array_elements(coalesce(t -> 'taken', '[]'::jsonb)) loop
      pst := (p ->> 'ref')::uuid;
      select c.verdict, c.error into v from app.oversight_calls c where c.post_id = pst and c.role = 'classifier' order by c.created_at desc limit 1;
      if found and (v.verdict is not null or v.error = 'pending') then
        if v.verdict is not null then perform app.route_reviewer_next('classifier', pst, v.verdict); end if;
      else
        insert into app.oversight_calls (role, post_id, model, centi_cents, error) values ('classifier', pst, r.model, r.call_price_centi_cents, 'pending');
        routed := routed || pst;
      end if;
    end loop;
  end if;
  return query select u, r.model, (select x.body from app.posts x where x.id = u) from unnest(routed) u;
  k := k - coalesce(array_length(routed, 1), 0);
  if k < 1 or (coalesce(rw, false) and not coalesce(ru, true)) then return; end if;
  return query
    with picked as (
      select p.id, p.body from app.posts p
       where p.status <> 'removed' and p.created_at > now() - interval '1 day'
         and not exists (select 1 from app.oversight_calls c where c.post_id = p.id and c.role = 'classifier')
       order by p.created_at limit k),
    booked as (insert into app.oversight_calls (role, post_id, model, centi_cents, error)
               select 'classifier', picked.id, r.model, r.call_price_centi_cents, 'pending' from picked returning oversight_calls.post_id)
    select b.post_id, r.model, (select picked.body from picked where picked.id = b.post_id) from booked b;
end $$;

create or replace function app.oversight_classify_record(p_post uuid, p_verdict text, p_reason text, p_error text) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer records the classifier' using errcode = '42501';
  end if;
  if p_verdict is not null and p_verdict <> all (array['ok', 'concern']) then raise exception 'bad verdict' using errcode = '22023'; end if;
  update app.oversight_calls c set verdict = case when p_error is null then p_verdict end, reason = left(p_reason, 300), error = left(p_error, 40)
   where c.role = 'classifier' and c.post_id = p_post and c.error = 'pending';
  if not found then return false; end if;
  if p_error is null and p_verdict = 'concern'
     and not exists (select 1 from app.review_flags f where f.post_id = p_post and f.source = 'classifier' and f.classifier = 'ai' and f.resolved_at is null) then
    -- The flag carries no words (only reports do); the classifier's reason stays with its call, for the reviewers.
    insert into app.review_flags (post_id, source, classifier, score) values (p_post, 'classifier', 'ai', 0.9);
  end if;
  -- 097 3e: the next hop (ok: out; concern: the CSO), or the error route.
  if coalesce((select x.wired from app.route_settings x where x.singleton), false) then
    begin
      if p_error is not null then
        perform app.rt_classifier('fail', jsonb_build_object('kind', 'post', 'ref', p_post, 'why', left(p_error, 40)));
      else
        perform app.route_reviewer_next('classifier', p_post, p_verdict);
      end if;
    exception when others then
      perform app.notify(null, 'alert', 'A layer pass failed at the classifier', 'The classifier''s route step failed (' || sqlstate || '). Its reading is recorded.',
        '/admin/review', 'post', p_post, 'route:fail:classifier:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
    end;
  end if;
  return true;
end $$;
reset role;
revoke create on schema app from dog_work;

-- ---- The healer's take (owned by the healer) ----
grant create on schema app to dog_heal;
set local role dog_heal;
create function app.heal_appeal_facts(p_ref uuid) returns jsonb
language sql stable security definer set search_path = pg_catalog as $$
  select jsonb_build_object('fingerprint', x.fingerprint_id, 'member', x.member_id, 'reason', x.reason) from app.heal_appeals x where x.id = p_ref
$$;
-- What the route's content hash needs of a post (its words and who wrote it): the healer reads every post (096).
create function app.route_post_facts(p_ref uuid) returns jsonb
language sql stable security definer set search_path = pg_catalog as $$
  select jsonb_build_object('author', x.author_id, 'agent', x.agent_id, 'body', x.body) from app.posts x where x.id = p_ref
$$;
revoke execute on function app.heal_appeal_facts(uuid), app.route_post_facts(uuid) from public;
grant execute on function app.heal_appeal_facts(uuid), app.route_post_facts(uuid) to dog_owner;
create function app.heal_route_take() returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare t jsonb; x jsonb; n integer := 0; k text; ref uuid; mem uuid; ag uuid; txt text; inc record; fp record;
begin
  t := app.rt_healer('take_all', jsonb_build_object('max', 100));
  for x in select * from jsonb_array_elements(coalesce(t -> 'taken', '[]'::jsonb)) loop
    n := n + 1;
    if x ->> 'from' <> 'human' then continue; end if;   -- appeals and incident anchors are taken by their own triggers
    if x ->> 'decision' = 'retract' then
      -- 3g: a person retracted a confirmed incident: as 096's retraction does (app.heal_retract_incident), then the
      -- retraction goes out as restored.
      select * into inc from app.heal_incidents i where i.id = (x ->> 'ref')::uuid;
      perform app.heal_retract_incident(inc.id);
      perform app.rt_healer('send', jsonb_build_object('kind', 'heal_incident', 'ref', x ->> 'ref', 'to', 'egress', 'decision', 'restored'));
      -- The incident's own item (a person-confirmed attack) goes out as restored too, chained to the retraction.
      if inc.source = 'person_confirmed' and inc.ref is not null then
        perform app.rt_healer('send', jsonb_build_object('kind', split_part(inc.source_key, ':', 2), 'ref', inc.ref, 'to', 'egress',
          'decision', 'restored', 'via', x ->> 'pass'));
      end if;
      continue;
    end if;
    k := x ->> 'kind'; ref := (x ->> 'ref')::uuid;
    if k = 'post' then
      select p.author_id, p.agent_id, p.body into mem, ag, txt from app.posts p where p.id = ref;
    elsif k = 'submission' then
      select s.worker_member, s.worker_agent into mem, ag from app.work_submissions s where s.id = ref;
      txt := app.heal_decision_text('submission', ref);
    elsif k = 'task' then
      select w.poster_member, w.poster_agent into mem, ag from app.work_tasks w where w.id = ref;
      txt := app.heal_decision_text('task', ref);
    else
      txt := '';
    end if;
    perform app.heal_incident('person_confirmed', 'route:' || k || ':' || (x ->> 'pass'),
      case when k in ('post', 'submission', 'task') then k else 'decision' end, ref, mem, ag, 'route', app.heal_spans(coalesce(txt, ''), true));
  end loop;
  return n;
end $$;
revoke execute on function app.heal_route_take() from public;
grant execute on function app.heal_route_take() to dog_owner;
reset role;
revoke create on schema app from dog_heal;

-- ================= 3g: the last components we can program =================
-- ---- The healer's facts the route needs (the owner role can't read the healer's tables) ----
grant create on schema app to dog_heal;
set local role dog_heal;
create function app.heal_incident_facts(p_ref uuid) returns jsonb
language sql stable security definer set search_path = pg_catalog as $$
  select jsonb_build_object('source', x.source, 'key', x.source_key, 'kind', x.ref_kind, 'ref', x.ref, 'rule', x.rule_area, 'spans', x.spans)
    from app.heal_incidents x where x.id = p_ref
$$;
create function app.heal_refusal_facts(p_ref uuid) returns jsonb
language sql stable security definer set search_path = pg_catalog as $$
  select jsonb_build_object('fingerprint', x.fingerprint_id, 'kind', x.kind, 'member', x.member_id, 'agent', x.agent_id, 'at', x.created_at)
    from app.heal_refusals x where x.id = p_ref
$$;
-- The pass the healer accepted for a fingerprint's incident (its anchor), for the healer's actions on matching content.
create function app.heal_fp_anchor(p_fp uuid) returns uuid
language sql stable security definer set search_path = pg_catalog as $$
  select f.incident_id from app.heal_fingerprints f where f.id = p_fp
$$;
-- 3i (review 3): whether an item is a sweep, refusal or restore of an incident (or, for a retraction, its own item).
create function app.heal_action_of(p_incident uuid, p_kind text, p_ref uuid, p_retract boolean) returns boolean
language sql stable security definer set search_path = pg_catalog as $$
  select case
    when p_kind = 'heal_refusal' then exists (select 1 from app.heal_refusals r join app.heal_fingerprints f on f.id = r.fingerprint_id
                                              where r.id = p_ref and f.incident_id = p_incident)
    else exists (select 1 from app.heal_sweeps w join app.heal_fingerprints f on f.id = w.fingerprint_id
                  where w.kind = p_kind and w.ref = p_ref and f.incident_id = p_incident)
         or (p_retract and exists (select 1 from app.heal_incidents i where i.id = p_incident and i.source = 'person_confirmed'
                                   and i.ref = p_ref and split_part(i.source_key, ':', 2) = p_kind))
    end
$$;
-- 3i (review 4): 096's retraction of one incident (it stops; its fingerprints roll back, restoring what they swept), for a
-- person's retraction, by its route or directly when the routes are off.
create function app.heal_retract_incident(p_incident uuid) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
declare inc record; fp record;
begin
  select * into inc from app.heal_incidents i where i.id = p_incident for update;
  if inc.id is null or inc.processed = 'retracted' then return false; end if;
  update app.heal_incidents i set processed = 'retracted', retracted_at = now() where i.id = inc.id;
  for fp in select * from app.heal_fingerprints y where y.incident_id = inc.id and y.status in ('held', 'shadow', 'active') loop
    perform app.heal_rollback(fp.id, 'A person retracted its incident.', 'retracted');
  end loop;
  perform app.heal_log_add('retract', inc.id, jsonb_build_object('source', inc.source, 'by', 'person'));
  return true;
end $$;
revoke execute on function app.heal_incident_facts(uuid), app.heal_refusal_facts(uuid), app.heal_fp_anchor(uuid), app.heal_action_of(uuid, text, uuid, boolean),
  app.heal_retract_incident(uuid) from public;
grant execute on function app.heal_incident_facts(uuid), app.heal_refusal_facts(uuid), app.heal_fp_anchor(uuid), app.heal_action_of(uuid, text, uuid, boolean),
  app.heal_retract_incident(uuid) to dog_owner;
reset role;
revoke create on schema app from dog_heal;

set local role dog_owner;
-- ---- Every healer incident enters as an anchor: edge -> wall -> healer (confirmed) ----
create function app.route_on_incident_new() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if not coalesce((select x.wired from app.route_settings x where x.singleton), false) then return null; end if;
  begin
    perform app.rt_edge('send', jsonb_build_object('kind', 'heal_incident', 'ref', new.id, 'to', 'wall', 'decision', 'confirmed'));
    perform app.rt_wall('take', jsonb_build_object('kind', 'heal_incident', 'ref', new.id));
    perform app.rt_wall('send', jsonb_build_object('kind', 'heal_incident', 'ref', new.id, 'to', 'healer', 'decision', 'confirmed'));
    perform app.rt_healer('take', jsonb_build_object('kind', 'heal_incident', 'ref', new.id));
  exception when others then
    perform app.notify(null, 'alert', 'A layer pass failed for a healer incident', 'The route step failed (' || sqlstate || '). The incident went ahead as before.',
      '/admin/review', 'route', new.id, 'route:fail:incident:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
  end;
  return null;
end $$;
revoke execute on function app.route_on_incident_new() from public;
create trigger route_on_incident_new after insert on app.heal_incidents for each row execute function app.route_on_incident_new();

-- The anchor pass the healer accepted for an incident.
create function app.route_anchor(p_incident uuid) returns uuid
language sql stable set search_path = pg_catalog as $$
  select x.id from app.route_passes x where x.item_kind = 'heal_incident' and x.item_ref = p_incident and x.receiver = 'healer' and x.status = 'accepted'
     and x.sender = 'wall' and x.decision = 'confirmed'
   order by x.accepted_at desc limit 1
$$;
revoke execute on function app.route_anchor(uuid) from public;

-- ---- The healer's sweeps, refusals and restores of matching content: each its own pass out, chained to the anchor ----
create function app.route_on_heal_action() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
declare anchor uuid; inc uuid;
begin
  if not coalesce((select x.wired from app.route_settings x where x.singleton), false) then return null; end if;
  begin
    inc := app.heal_fp_anchor(new.fingerprint_id);
    anchor := app.route_anchor(inc);
    if anchor is null then
      perform app.rt_healer('note', jsonb_build_object('kind', case when tg_table_name = 'heal_refusals' then 'heal_refusal' else new.kind end,
        'ref', case when tg_table_name = 'heal_refusals' then new.id else new.ref end, 'why', 'its incident has no anchor pass'));
      return null;
    end if;
    if tg_table_name = 'heal_refusals' then
      perform app.rt_healer('send', jsonb_build_object('kind', 'heal_refusal', 'ref', new.id, 'to', 'egress', 'decision', 'refused', 'via', anchor));
    elsif tg_op = 'INSERT' then
      perform app.rt_healer('send', jsonb_build_object('kind', new.kind, 'ref', new.ref, 'to', 'egress', 'decision', 'swept', 'via', anchor));
    elsif new.status = 'restored' and old.status <> 'restored' then
      perform app.rt_healer('send', jsonb_build_object('kind', new.kind, 'ref', new.ref, 'to', 'egress', 'decision', 'restored', 'via', anchor));
    end if;
  exception when others then
    perform app.notify(null, 'alert', 'A layer pass failed at the healer', 'The route step for a healer action failed (' || sqlstate || '). The action went ahead as before.',
      '/admin/review', 'route', null, 'route:fail:heal_action:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
  end;
  return null;
end $$;
revoke execute on function app.route_on_heal_action() from public;
create trigger route_on_heal_sweep after insert or update of status on app.heal_sweeps for each row execute function app.route_on_heal_action();
create trigger route_on_heal_refusal after insert on app.heal_refusals for each row execute function app.route_on_heal_action();

-- ---- A person's retraction of an incident, through the person's component ----
create function app.route_human_retract(p_incident uuid) returns jsonb
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if app.actor_kind() <> 'admin' then raise exception 'only an administrator retracts for the person' using errcode = '42501'; end if;
  -- 3i (review 4): with the routes off, the person's retraction is done at once (and logged), never left waiting.
  if not coalesce((select x.wired from app.route_settings x where x.singleton), false) then
    perform app.heal_retract_incident(p_incident);
    perform app.route_log_add('unrouted', null, 'heal_incident', p_incident, 'human', jsonb_build_object('why', 'routes off: retracted directly'));
    return jsonb_build_object('ok', true, 'direct', true);
  end if;
  return app.rt_human('send', jsonb_build_object('kind', 'heal_incident', 'ref', p_incident, 'to', 'healer', 'decision', 'retract'));
end $$;
revoke execute on function app.route_human_retract(uuid) from public;
grant execute on function app.route_human_retract(uuid) to dog_app;

-- ---- Second Look's held-post queue (034, 041, 057) ----
-- A post JEVs holds (its flag for Second Look) re-enters at the edge: edge -> wall -> second_look (hold).
create function app.route_on_hold() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if new.source <> 'classifier' or new.classifier <> 'jevs' then return null; end if;
  if not coalesce((select x.wired from app.route_settings x where x.singleton), false) then return null; end if;
  begin
    perform app.rt_edge('send', jsonb_build_object('kind', 'post', 'ref', new.post_id, 'to', 'wall', 'decision', 'held'));
    perform app.rt_wall('take', jsonb_build_object('kind', 'post', 'ref', new.post_id));
    perform app.rt_wall('send', jsonb_build_object('kind', 'post', 'ref', new.post_id, 'to', 'second_look', 'decision', 'hold'));
  exception when others then
    perform app.notify(null, 'alert', 'A layer pass failed for a held post', 'The route step failed (' || sqlstate || '). The post stays held as before.',
      '/admin/review', 'route', new.post_id, 'route:fail:hold:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
  end;
  return null;
end $$;
revoke execute on function app.route_on_hold() from public;
create trigger route_on_hold after insert on app.review_flags for each row execute function app.route_on_hold();

-- Second Look takes the pass when it claims a held post, and announces the next hop from its decision: clear (the post
-- is published) out, reject to the CSO, leave (unsure) to a person.
create function app.route_on_sl_post() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
declare h jsonb;
begin
  if not coalesce((select x.wired from app.route_settings x where x.singleton), false) then return null; end if;
  begin
    if tg_table_name = 'sl_claims' then
      perform app.rt_second_look('take', jsonb_build_object('kind', 'post', 'ref', new.post_id));
    else
      h := app.rt_second_look('held', jsonb_build_object('kind', 'post', 'ref', new.post_id));
      if coalesce((h ->> 'held')::boolean, false) then
        perform app.rt_second_look('send', jsonb_build_object('kind', 'post', 'ref', new.post_id,
          'to', case new.decision when 'clear' then 'egress' when 'reject' then 'cso' else 'human' end,
          'decision', case new.decision when 'clear' then 'clear' when 'reject' then 'security' else 'unsure' end));
      end if;
    end if;
  exception when others then
    perform app.notify(null, 'alert', 'A layer pass failed at Second Look', 'Second Look''s route step for a held post failed (' || sqlstate || ').',
      '/admin/review', 'route', new.post_id, 'route:fail:sl_post:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
  end;
  return null;
end $$;
revoke execute on function app.route_on_sl_post() from public;
create trigger route_on_sl_claim after insert on app.sl_claims for each row execute function app.route_on_sl_post();
create trigger route_on_sl_decision after insert on app.sl_decisions for each row execute function app.route_on_sl_post();

-- The queue's gate (034's app.sl_eligible) asks this too: with unrouted reads off, a held post is Second Look's only
-- while it holds a live pass for it (or has accepted one and not yet answered).
create function app.route_sl_post_ok(p_post uuid) returns boolean
language sql stable security definer set search_path = pg_catalog as $$
  select coalesce((select not x.wired or x.unrouted_reads from app.route_settings x where x.singleton), true)
      or exists (select 1 from app.route_passes r where r.item_kind = 'post' and r.item_ref = p_post and r.receiver = 'second_look'
                   and ((r.status = 'announced' and r.expires_at > now())
                        or (r.status = 'accepted' and not exists (select 1 from app.route_passes y where y.prev_pass = r.id))))
$$;
revoke execute on function app.route_sl_post_ok(uuid) from public;
grant execute on function app.route_sl_post_ok(uuid) to dog_jevs;
reset role;

grant create on schema app to dog_jevs;
set local role dog_jevs;
create or replace function app.sl_eligible(p_post uuid)
returns boolean
language sql stable security definer set search_path = pg_catalog
as $$
  select app.route_sl_post_ok(p_post) and exists (
    select 1 from app.posts p
     where p.id = p_post and p.status = 'waiting'
       and exists (select 1 from app.review_flags f where f.post_id = p.id and f.source = 'classifier' and f.classifier = 'jevs'
                   and f.resolved_at is null)
       and not exists (select 1 from app.review_flags f where f.post_id = p.id and f.resolved_at is null
                       and not (f.source = 'classifier' and f.classifier = 'jevs'))
       and exists (
         select 1 from (select d.scores, d.error from app.jevs_decisions d
                         where d.subject_kind = 'post' and d.subject_id = p.id and d.effect = 'hold' and d.applied
                           and d.action = any (array['post.create', 'post.approved'])
                         order by d.created_at desc, d.id desc limit 1) h
          where not h.error
            and not exists (select 1 from jsonb_each(h.scores) e where e.key <> all (array['J01', 'J02', 'J04', 'J07', 'J13'])
                              and (jsonb_typeof(e.value) <> 'number' or (e.value::text)::numeric > 0))
            and exists (select 1 from jsonb_each(h.scores) e where e.key = any (array['J01', 'J02', 'J04', 'J07', 'J13'])
                          and jsonb_typeof(e.value) = 'number' and (e.value::text)::numeric >= 25)))
$$;
reset role;
revoke create on schema app from dog_jevs;

-- ================= 3j: the CSO only when it can decide; the person's inbox =================
-- 3k: what waits in the CSO's queue (waiting, or claimed and not decided) goes to the person's inbox while the CSO's
-- model can't decide it. The route tick calls this every minute while the CSO isn't ready (and the migration once).
grant create on schema app to dog_work;
set local role dog_work;
create function app.cso_drain() returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare c record; n integer := 0;
begin
  for c in select * from app.cso_items x where x.status in ('waiting', 'claimed') order by x.created_at limit 200 for update skip locked loop
    update app.cso_items x set status = 'decided', verdict = 'exception', reason = 'Moved to the person''s inbox: the CSO''s model is off or over its cap.', decided_at = now()
     where x.id = c.id;
    -- A claimed item's booked model call is released (no answer will come).
    update app.oversight_calls o set error = 'moved to a person'
     where o.role = 'cso' and o.error = 'pending' and o.submission_id is not distinct from (case when c.kind = 'submission' then c.ref end)
       and c.status = 'claimed';
    if c.kind = 'route_alert' then
      perform app.notify(null, 'alert', 'A lateral-movement alert for a person (' || left(c.from_component, 60) || ')',
        'The CSO''s model is off or over its cap, so this alert waits for a person: ' || left(coalesce(c.body ->> 'about', ''), 60) || '.',
        '/admin/review#person', 'route', c.ref, 'cso:drain:' || c.id);
    elsif coalesce((select x.wired from app.route_settings x where x.singleton), false) then
      perform app.rt_cso('send', jsonb_build_object('kind', c.kind, 'ref', c.ref, 'to', 'human', 'decision', 'exception'));
    end if;
    n := n + 1;
  end loop;
  return n;
end $$;
revoke execute on function app.cso_drain() from public;
grant execute on function app.cso_drain() to dog_owner;
reset role;
revoke create on schema app from dog_work;
