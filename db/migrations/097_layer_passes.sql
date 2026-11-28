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
    ('cso', 'confirmed attack', 'healer'), ('cso', 'exception', 'human'), ('cso', 'closed', 'egress'),
    ('healer', 'refused', 'egress'), ('healer', 'swept', 'egress'), ('healer', 'restored', 'egress'),
    ('healer', 'refusal-only appeal', 'human'),
    ('human', 'decided', 'egress'), ('human', 'decided', 'healer')) v (f, d, t)
  union all
  select 'wall', d, r from unnest(array['flag', 'hold']) d,
    unnest(array['classifier', 'exploit_researcher', 'penetration_tester', 'quality_assurance', 'solution_architect']) r
  union all
  select r, d, t from unnest(array['classifier', 'exploit_researcher', 'penetration_tester', 'quality_assurance', 'solution_architect']) r,
    (values ('no concern', 'egress'), ('hold', 'second_look'), ('security finding', 'cso')) v (d, t);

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
  status text not null default 'announced' check (status = any (array['announced', 'accepted', 'expired', 'returned'])),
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
  op text not null check (op = any (array['announce', 'accept', 'inbox', 'held', 'note', 'other'])),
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
  kind text not null check (kind = any (array['lateral', 'stalled'])),
  -- lateral: the component refused; stalled: the receiver that never accepted.
  about text not null check (char_length(about) between 2 and 63),
  pass_id uuid,
  detail jsonb not null default '{}'::jsonb check (jsonb_typeof(detail) = 'object' and octet_length(detail::text) <= 2000),
  seen_at timestamptz,
  created_at timestamptz not null default now()
);
create index route_alerts_to on app.route_alerts (addressed_to, created_at);

create table app.route_log (
  id uuid primary key default app.uuid_v7(),
  kind text not null check (kind = any (array['announce', 'accept', 'expire', 'reannounce', 'return', 'refusal', 'lateral_alert', 'unrouted'])),
  pass_id uuid,
  item_kind text check (char_length(item_kind) <= 40),
  item_ref uuid,
  component text check (char_length(component) <= 63),
  detail jsonb not null default '{}'::jsonb check (jsonb_typeof(detail) = 'object' and octet_length(detail::text) <= 4000),
  prev_hash text not null unique check (char_length(prev_hash) = 64 and prev_hash ~ '^[0-9a-f]+$'),
  hash text not null unique check (char_length(hash) = 64 and hash ~ '^[0-9a-f]+$'),
  created_at timestamptz not null default now()
);
create index route_log_item on app.route_log (item_kind, item_ref, created_at, id);

do $route_rls$
declare t text;
begin
  foreach t in array array['route_settings', 'route_components', 'route_routes', 'route_keys', 'route_passes', 'route_refusals',
                           'route_alerts', 'route_log'] loop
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
declare prev text; h text; d jsonb := coalesce(p_detail, '{}'::jsonb);
begin
  perform pg_advisory_xact_lock(7309701);
  select l.hash into prev from app.route_log l where not exists (select 1 from app.route_log y where y.prev_hash = l.hash);
  prev := coalesce(prev, repeat('0', 64));
  h := encode(sha256(convert_to(concat_ws('|', prev, p_kind, coalesce(p_pass::text, ''), coalesce(p_item_kind, ''),
         coalesce(p_item_ref::text, ''), coalesce(p_component, ''), d::text), 'UTF8')), 'hex');
  insert into app.route_log (kind, pass_id, item_kind, item_ref, component, detail, prev_hash, hash)
    values (p_kind, p_pass, p_item_kind, p_item_ref, p_component, d, prev, h);
end $$;

-- A refusal: logged on the chain, counted, and at the third for one component in 10 minutes, one lateral-movement
-- alert addressed to the CSO (and the administrators' alert). Alerts only: nothing is blocked beyond the refused call.
create function app.route_refuse(p_me text, p_caller text, p_op text, p_reason text, p_pass uuid, p_kind text, p_ref uuid) returns jsonb
language plpgsql set search_path = pg_catalog as $$
declare s record; n integer; who text := coalesce(p_me, 'outsider:' || left(p_caller, 50));
begin
  insert into app.route_refusals (component, caller, op, reason, pass_id, item_kind, item_ref)
    values (p_me, left(p_caller, 63), case when p_op = any (array['announce', 'accept', 'inbox', 'held', 'note']) then p_op else 'other' end,
            left(p_reason, 40), p_pass, left(p_kind, 40), p_ref);
  perform app.route_log_add('refusal', p_pass, left(p_kind, 40), p_ref, who, jsonb_build_object('op', p_op, 'reason', p_reason));
  select * into s from app.route_settings x where x.singleton;
  select count(*) into n from app.route_refusals r
   where coalesce(r.component, 'outsider:' || left(r.caller, 50)) = who and r.created_at > now() - make_interval(mins => s.lateral_minutes);
  if n >= s.lateral_refusals and not exists (select 1 from app.route_alerts a where a.kind = 'lateral' and a.about = who
                                              and a.created_at > now() - make_interval(mins => s.lateral_minutes)) then
    insert into app.route_alerts (addressed_to, kind, about, detail)
      values ('cso', 'lateral', who, jsonb_build_object('refusals', n, 'minutes', s.lateral_minutes, 'last_reason', p_reason));
    perform app.route_log_add('lateral_alert', p_pass, left(p_kind, 40), p_ref, who, jsonb_build_object('refusals', n));
    perform app.notify(null, 'alert', 'Possible lateral movement: ' || left(who, 60),
      n || ' route refusals for ' || who || ' in ' || s.lateral_minutes || ' minutes (last: ' || p_reason || '). Addressed to the CSO; nothing was blocked beyond the refused calls.',
      '/admin/review', 'route', p_pass, 'route:lateral:' || who || ':' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI'));
  end if;
  return jsonb_build_object('ok', false, 'reason', p_reason);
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
    if p_me <> 'edge' then
      select x.id, x.content_hash into prev_id, prev_h from app.route_passes x
       where x.item_kind = k and x.item_ref = ref and x.receiver = p_me and x.status = 'accepted'
       order by x.accepted_at desc, x.id desc limit 1;
      if prev_id is null then return app.route_refuse(p_me, p_caller, p_op, 'not_received', null, k, ref); end if;
      if prev_h <> h then return app.route_refuse(p_me, p_caller, p_op, 'content_changed', prev_id, k, ref); end if;
      if exists (select 1 from app.route_passes x where x.prev_pass = prev_id and x.receiver = dest)
         and not exists (select 1 from app.route_passes x where x.prev_pass = prev_id and x.receiver = dest and x.status = 'returned') then
        return app.route_refuse(p_me, p_caller, p_op, 'already_sent', prev_id, k, ref);
      end if;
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
                    'decision', x.decision, 'hash', x.content_hash, 'expires_at', x.expires_at) order by x.created_at, x.id)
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

  elsif p_op = 'note' then
    -- An item the component couldn't route on (no receiver is on, or no route exists for its kind): on the chain.
    perform app.route_log_add('unrouted', null, left(k, 40), ref, p_me, jsonb_build_object('why', left(coalesce(a ->> 'why', ''), 200)));
    return jsonb_build_object('ok', true);
  end if;
  return app.route_refuse(p_me, p_caller, 'other', 'bad_request', null, k, ref);
end $$;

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
    when 'pr_files' then (select jsonb_build_object('number', x.number, 'files', x.files) from app.tl_files x where x.id = p_ref)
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
-- pass for one item), take_all (accept every live pass in the inbox, up to max, of one kind if given), held, note.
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
          return app.route_announce(a ->> 'kind', (a ->> 'ref')::uuid, h, a ->> 'to', a ->> 'decision');
        elsif p_op in ('held', 'note') then
          return app.route_call(p_op, a);
        elsif p_op in ('take', 'take_all') then
          box := app.route_call('inbox', jsonb_build_object('kind', a ->> 'kind', 'max', coalesce(a ->> 'max', '200')));
          for p in select * from jsonb_array_elements(coalesce(box -> 'passes', '[]'::jsonb)) loop
            if p_op = 'take' and (p ->> 'ref') is distinct from (a ->> 'ref') then continue; end if;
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
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer runs the route tick' using errcode = '42501';
  end if;
  select * into s from app.route_settings r where r.singleton;
  if s.wired then
    t := app.rt_egress('take_all', jsonb_build_object('max', 500));
    n_out := jsonb_array_length(coalesce(t -> 'taken', '[]'::jsonb));
    -- The healer acts only on a person's confirmation (096): a CSO's "confirmed attack" is an alert for the
    -- administrators, never an incident.
    t := app.rt_healer('take_all', jsonb_build_object('max', 100));
    for x in select * from jsonb_array_elements(coalesce(t -> 'taken', '[]'::jsonb)) loop
      n_heal := n_heal + 1;
      perform app.notify(null, 'alert', 'The CSO reports a confirmed attack (' || (x ->> 'kind') || ')',
        'The CSO sent a ' || (x ->> 'kind') || ' to the healer as a confirmed attack. The healer acts only on a person''s confirmation: confirm it the usual way (remove for security, or uphold the Wall''s block) to make it an incident.',
        '/admin/review', 'route', (x ->> 'pass')::uuid, 'route:heal:' || (x ->> 'pass'));
    end loop;
  end if;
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
      perform app.route_log_add('return', p.id, p.item_kind, p.item_ref, p.sender, jsonb_build_object('to', p.receiver, 'attempts', p.attempt + 1));
      insert into app.route_alerts (addressed_to, kind, about, pass_id, detail)
        values (p.sender, 'stalled', p.receiver, p.id, jsonb_build_object('from', p.sender, 'to', p.receiver, 'decision', p.decision, 'kind', p.item_kind));
      perform app.notify(null, 'alert', 'A route stalled: ' || p.sender || ' to ' || p.receiver,
        'A ' || p.item_kind || ' sent from the ' || p.sender || ' to the ' || p.receiver || ' (' || p.decision || ') was not accepted after '
          || (p.attempt + 1) || ' announcements. It is back in the ' || p.sender || '''s queue as returned; nothing was dropped.',
        '/admin/review', 'route', p.id, 'route:stalled:' || p.id);
      n_ret := n_ret + 1;
    end if;
  end loop;
  return jsonb_build_object('out', n_out, 'healer', n_heal, 'reannounced', n_re, 'returned', n_ret);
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
                 'at', l.created_at) order by l.created_at, l.id)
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
  for l in with recursive c as (
             select r.* from app.route_log r where r.prev_hash = repeat('0', 64)
             union all select r.* from app.route_log r join c on r.prev_hash = c.hash)
           select * from c loop
    if l.prev_hash <> prev or l.hash <> encode(sha256(convert_to(concat_ws('|', l.prev_hash, l.kind, coalesce(l.pass_id::text, ''),
         coalesce(l.item_kind, ''), coalesce(l.item_ref::text, ''), coalesce(l.component, ''), l.detail::text), 'UTF8')), 'hex') then
      return false;
    end if;
    prev := l.hash; n := n + 1;
  end loop;
  return n = total;
end $$;

revoke execute on function app.route_tick(), app.route_trace(text, uuid), app.route_chain_ok() from public;
grant execute on function app.route_tick(), app.route_trace(text, uuid), app.route_chain_ok() to dog_app;
reset role;
