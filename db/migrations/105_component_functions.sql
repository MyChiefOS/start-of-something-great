-- 105 H0b: each layer-pass component that calls a model runs as its own Edge Function, with its own database identity
-- (design/h0-layer-passes.md, "Limits"; Aaron, Nov 28). Until now the site's login (dog_app) ran the reviewers', the
-- classifier's, Second Look's, Third Look's and the CSO's claim and record functions, so whoever fully controlled the
-- site's process could answer for any of them (RISKS.md RK168 (1)). Now:
--
--   * Those functions are granted to the component's own role, and revoked from dog_app one component at a time, by
--     the site's timer, once that component's function has answered 200 with main's source digest (app.route_fn_isolate;
--     deploys come only after the merge, so until then the site keeps doing the work). Revoked, they run only as the role (dog_rt_*, made by 097: no
--     sign-in; only dog_owner is a member, and the site's login is not). Each dog-rt-* function switches to its own role
--     with SET LOCAL ROLE, as dog-github acts as dog_ghsync (055), using the login Supabase gives every function: no
--     password, key or token is stored for it. Its caller is proved by Vercel's identity token (the site's timer).
--   * The four model reviewers shared one claim and record that took the reviewer's name as an argument. Their new entry
--     points (app.rv_claim, rv_item, rv_record) take it from the role in force instead, so one reviewer's function can't
--     claim, read or answer as another.
--   * Each function's answer is noted per component per day (app.route_fn_note, the site's timer); a component whose
--     function didn't answer 200 raises one alert a day, naming it. Checks alert: the work waits in the database.
--
-- What this doesn't do (RISKS.md RK168): the human component's decisions still come through the site (an administrator
-- signed in); the edge, the Wall and egress run inside the database (triggers and the route tick), which no process
-- chooses; the healer's tick is the database's own. The JEVs gate and dog-github are already separate functions; they
-- are still not on passes.

reset role;
-- Each grant as the function's owner: dog_work owns all of these but Second Look's post claim and decision (dog_jevs).
set local role dog_work;

-- ---- The components' rights ----
-- Granted to each component's own role now; dog_app keeps them until that component's function has answered with main's
-- digest (app.route_fn_isolate, below), so the site keeps doing the work until the function is deployed.
grant execute on function app.oversight_classify_claim(integer), app.oversight_classify_record(uuid, text, text, text) to dog_rt_reviewer_classifier;
grant execute on function app.cso_claim(integer), app.cso_record(uuid, text, text, text) to dog_rt_cso;
grant execute on function app.sl_item_claim(integer), app.sl_item_decide(uuid, text, text, text) to dog_rt_second_look;
grant execute on function app.tl_claim(integer), app.tl_read(uuid, text, text), app.tl_release(uuid, text),
  app.tl_decide(uuid, text, text, text, jsonb, text, boolean, boolean, integer) to dog_rt_third_look;
-- A role's ranked models: every component that calls a model (the site keeps it for the daily report and cross-check).
-- (Their notes go through their own entry points, app.rt_note_retry, rt_failover_note and rt_served_note, below.)
grant execute on function app.oversight_models(text)
  to dog_rt_reviewer_exploit_researcher, dog_rt_reviewer_penetration_tester, dog_rt_reviewer_quality_assurance,
     dog_rt_reviewer_solution_architect, dog_rt_reviewer_classifier, dog_rt_cso;
reset role;
set local role dog_jevs;
grant execute on function app.sl_claim(integer), app.sl_decide(uuid, text, text, text, jsonb, integer, text, boolean, text, integer) to dog_rt_second_look;
reset role;

-- ---- The model reviewers' own entry points (owned by dog_work, which owns 094's claim and 077's record) ----
grant create on schema app to dog_work;
set local role dog_work;

-- Which reviewer is calling: the role in force (SET ROLE, which only a member of it can do), never an argument.
create function app.rv_me() returns text
language plpgsql stable security definer set search_path = pg_catalog as $$
declare r text := current_setting('role');
begin
  if r in ('dog_rt_reviewer_exploit_researcher', 'dog_rt_reviewer_penetration_tester', 'dog_rt_reviewer_quality_assurance',
           'dog_rt_reviewer_solution_architect') then
    return substr(r, 17);
  end if;
  raise exception 'only a model reviewer''s own function does this' using errcode = '42501';
end $$;
revoke execute on function app.rv_me() from public;

create function app.rv_claim(p_n integer) returns table (submission_id uuid, model text)
language plpgsql security definer set search_path = pg_catalog as $$
begin
  return query select c.submission_id, c.model from app.oversight_claim(app.rv_me(), p_n) c;
end $$;
create function app.rv_item(p_sub uuid) returns jsonb
language plpgsql security definer set search_path = pg_catalog as $$
begin
  return app.oversight_item(app.rv_me(), p_sub);
end $$;
create function app.rv_record(p_sub uuid, p_verdict text, p_reason text, p_error text) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
begin
  return app.oversight_record(app.rv_me(), p_sub, p_verdict, p_reason, p_error);
end $$;
revoke execute on function app.rv_claim(integer), app.rv_item(uuid), app.rv_record(uuid, text, text, text) from public;
grant execute on function app.rv_claim(integer), app.rv_item(uuid), app.rv_record(uuid, text, text, text)
  to dog_rt_reviewer_exploit_researcher, dog_rt_reviewer_penetration_tester, dog_rt_reviewer_quality_assurance, dog_rt_reviewer_solution_architect;

-- ---- Each function's answers, per component per day, and the alert ----
reset role;
set local role dog_owner;
create table app.route_fn_calls (
  id uuid primary key default app.uuid_v7(),
  component text not null check (component in ('exploit_researcher', 'penetration_tester', 'quality_assurance', 'solution_architect',
                                                'classifier', 'second_look', 'third_look', 'cso')),
  day date not null,
  ok integer not null default 0 check (ok >= 0),
  failed integer not null default 0 check (failed >= 0),
  calls integer not null default 0 check (calls >= 0),
  last_outcome text not null check (last_outcome in ('ok', 'refused', 'missing', 'failed', 'timeout', 'unreachable')),
  last_status integer not null default 0 check (last_status between 0 and 999),
  last_at timestamptz not null default now(),
  unique (component, day)
);
alter table app.route_fn_calls enable row level security;
alter table app.route_fn_calls force row level security;
grant select, insert, update on app.route_fn_calls to dog_work;
create policy route_fn_calls_work on app.route_fn_calls for all to dog_work using (true) with check (true);
reset role;
set local role dog_work;

create function app.route_fn_note(p_component text, p_outcome text, p_status integer, p_calls integer) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
declare d date := (now() at time zone 'UTC')::date;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer notes the component functions' using errcode = '42501';
  end if;
  if p_outcome is null or p_outcome not in ('ok', 'refused', 'missing', 'failed', 'timeout', 'unreachable') then
    raise exception 'bad outcome' using errcode = '22023';
  end if;
  insert into app.route_fn_calls as x (component, day, ok, failed, calls, last_outcome, last_status)
  values (p_component, d, (p_outcome = 'ok')::integer, (p_outcome <> 'ok')::integer, least(greatest(coalesce(p_calls, 0), 0), 1000), p_outcome,
          least(greatest(coalesce(p_status, 0), 0), 999))
  on conflict (component, day) do update set ok = x.ok + excluded.ok, failed = x.failed + excluded.failed, calls = x.calls + excluded.calls,
    last_outcome = excluded.last_outcome, last_status = excluded.last_status, last_at = now();
  -- An alert only once the component is isolated: before that the site still does its step, so nothing waits.
  if p_outcome <> 'ok' and exists (select 1 from app.route_fn_isolated x where x.component = p_component) then
    perform app.notify(null, 'alert', left('A layer-pass component''s function isn''t answering: ' || p_component, 120),
      'The site''s timer asked the ' || p_component || ' function (dog-rt-' || replace(p_component, '_', '-') || ') to run and got '
        || p_outcome || coalesce(' (' || nullif(p_status, 0) || ')', '') || '. Its work waits in the database and nothing is dropped; '
        || 'the component is isolated, so the site can''t do its step. Redeploying the function from main is the fix.',
      '/admin/review', null, null, 'route-fn:' || p_component || ':' || to_char(d, 'YYYY-MM-DD'));
  end if;
  return true;
end $$;
revoke execute on function app.route_fn_note(text, text, integer, integer) from public;
grant execute on function app.route_fn_note(text, text, integer, integer) to dog_app;

-- What /api/ready and an administrator can read: today's counts per component (no text).
create function app.route_fn_today() returns jsonb
language plpgsql stable security definer set search_path = pg_catalog as $$
begin
  if app.actor_kind() <> all (array['anon', 'system', 'admin']) then
    raise exception 'only the site''s timer or an administrator reads this' using errcode = '42501';
  end if;
  return (select coalesce(jsonb_object_agg(x.component, jsonb_build_object('ok', x.ok, 'failed', x.failed, 'calls', x.calls, 'last', x.last_outcome,
    'at', x.last_at)), '{}'::jsonb)
    from app.route_fn_calls x where x.day = (now() at time zone 'UTC')::date);
end $$;
revoke execute on function app.route_fn_today() from public;
grant execute on function app.route_fn_today() to dog_app;

-- ---- Isolation, one component at a time ----
-- Which components no longer run on the site (their function answered with main's digest). Owned by dog_owner, read and
-- written by dog_work only; a row is never removed (going back is a migration, Aaron's merge).
reset role;
set local role dog_owner;
create table app.route_fn_isolated (
  id uuid primary key default app.uuid_v7(),
  component text not null unique check (component in ('exploit_researcher', 'penetration_tester', 'quality_assurance', 'solution_architect',
                                                       'classifier', 'second_look', 'third_look', 'cso')),
  digest text not null check (char_length(digest) = 64 and digest ~ '^[0-9a-f]{64}$'),
  isolated_at timestamptz not null default now()
);
alter table app.route_fn_isolated enable row level security;
alter table app.route_fn_isolated force row level security;
grant select, insert on app.route_fn_isolated to dog_work;

-- The digest each component's function must answer with before it is isolated (Dec 18 review, finding 5): main's, as
-- reviewed in this migration, so a function deployed from any other code can't take a component off the site. Written
-- only here, as the owner; dog_work (app.route_fn_isolate) reads it. scripts/function-digests.js writes the rows below
-- from db/component-digests.json and --check fails if they differ. Once 105 is applied, a change to a component's
-- digest needs a new migration that updates these rows (as the owner); until then the changed function isn't isolated
-- and the site keeps doing its step (alerts only).
create table app.route_fn_expected (
  id uuid primary key default app.uuid_v7(),
  component text not null unique check (component in ('exploit_researcher', 'penetration_tester', 'quality_assurance', 'solution_architect',
                                                       'classifier', 'second_look', 'third_look', 'cso')),
  digest text not null check (char_length(digest) = 64 and digest ~ '^[0-9a-f]{64}$'),
  set_at timestamptz not null default now()
);
-- pins:begin (written by scripts/function-digests.js from db/component-digests.json; do not edit)
insert into app.route_fn_expected (component, digest) values
  ('classifier', '4d5c376b1bcbae5caffcbb60bd17569263dd3465d1512f60feccf3ee5d826a02'),
  ('cso', '71bc8509acc548cc4a8523237086cc29f7c274e696b596def3299f75d60466e4'),
  ('exploit_researcher', '5b87727ec22fd378a0c09086d682e2f016a85407e4a615493c94a24879191a1c'),
  ('penetration_tester', '44147159efc1a691a0aaacc2bd3faed04b735fc8b503fb8b071c5f7648317668'),
  ('quality_assurance', '2de42b9010497745b6849f93824422a1748fd8e4d76262d0bf09245362d14205'),
  ('second_look', 'e592f4ca750201dbbab181b9edcbbf25b655b46cc16a3510ebe48f55f8cb906d'),
  ('solution_architect', '00377107e982d74abe32c2576cbed7e57d9b1fc48833d97827ceddfee2837a21'),
  ('third_look', '589551da897a02e2209dfd297b8ae96a7e047e282b42787dcca4573b78c61ff6');
-- pins:end
alter table app.route_fn_expected enable row level security;
alter table app.route_fn_expected force row level security;
create policy route_fn_expected_owner on app.route_fn_expected for all to dog_owner using (true) with check (true);
grant select on app.route_fn_expected to dog_work;
create policy route_fn_expected_read on app.route_fn_expected for select to dog_work using (true);
create policy route_fn_isolated_work on app.route_fn_isolated for all to dog_work using (true) with check (true);
reset role;

-- Second Look's post claim and decision belong to dog_jevs: only their owner can take them from dog_app.
grant create on schema app to dog_jevs;
set local role dog_jevs;
create function app.route_fn_isolate_sl() returns void
language plpgsql security definer set search_path = pg_catalog as $$
begin
  revoke execute on function app.sl_claim(integer), app.sl_decide(uuid, text, text, text, jsonb, integer, text, boolean, text, integer) from dog_app;
end $$;
revoke execute on function app.route_fn_isolate_sl() from public;
grant execute on function app.route_fn_isolate_sl() to dog_work;
reset role;
revoke create on schema app from dog_jevs;

set local role dog_work;
-- The site's timer, after a component's function answered 200 with the digest main's code expects (db/components.js
-- compares it with db/component-digests.json, and this function with the digests pinned above): that component's
-- functions are taken from dog_app, once and for good. The four reviewers share 077's claim, read and record, which take
-- the reviewer as an argument: those go from dog_app at the first isolation, and the site runs a reviewer not isolated
-- yet through app.oversight_*_site, which refuse an isolated one (Dec 18 review, finding 3). Returns whether this call
-- isolated it.
create function app.route_fn_isolate(p_component text, p_digest text) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer isolates a component' using errcode = '42501';
  end if;
  if p_digest is null or p_digest !~ '^[0-9a-f]{64}$' then raise exception 'bad digest' using errcode = '22023'; end if;
  if not exists (select 1 from app.route_fn_expected e where e.component = p_component and e.digest = p_digest) then
    raise exception 'not the digest this migration pinned for %', p_component using errcode = '22023';
  end if;
  insert into app.route_fn_isolated (component, digest) values (p_component, p_digest) on conflict (component) do nothing;
  if not found then return false; end if;
  if p_component = 'classifier' then
    revoke execute on function app.oversight_classify_claim(integer), app.oversight_classify_record(uuid, text, text, text) from dog_app;
  elsif p_component = 'cso' then
    revoke execute on function app.cso_claim(integer), app.cso_record(uuid, text, text, text) from dog_app;
  elsif p_component = 'second_look' then
    revoke execute on function app.sl_item_claim(integer), app.sl_item_decide(uuid, text, text, text) from dog_app;
    perform app.route_fn_isolate_sl();
  elsif p_component = 'third_look' then
    revoke execute on function app.tl_claim(integer), app.tl_read(uuid, text, text), app.tl_release(uuid, text),
      app.tl_decide(uuid, text, text, text, jsonb, text, boolean, boolean, integer) from dog_app;
  end if;
  -- The first component isolated: the site's code is the merged one, which uses the *_site entry points (they refuse an
  -- isolated component), so the unscoped originals that take any role are taken from dog_app now.
  if (select count(*) from app.route_fn_isolated) = 1 then
    revoke execute on function app.oversight_claim(text, integer), app.oversight_item(text, uuid), app.oversight_record(text, uuid, text, text, text),
      app.reviewer_second_claim(integer), app.reviewer_second_record(uuid, text, text, text, text),
      app.reviewer_canary_claim(text), app.reviewer_bench_claim(integer), app.reviewer_canary_record(uuid, text, text, text, text),
      app.oversight_note_retry(text), app.model_failover_note(text, uuid, text, jsonb), app.reviewer_served_note(text, text, uuid, text) from dog_app;
  end if;
  perform app.notify(null, 'alert', left('A layer-pass component now runs only in its own function: ' || p_component, 120),
    'Its function (dog-rt-' || replace(p_component, '_', '-') || ') answered with main''s source digest, so the site''s login can no longer do its step (105, H0b).',
    '/admin/review', null, null, 'route-fn-isolated:' || p_component);
  return true;
end $$;
revoke execute on function app.route_fn_isolate(text, text) from public;
grant execute on function app.route_fn_isolate(text, text) to dog_app;

-- Which components are isolated (the timer runs the others itself).
create function app.route_fn_isolated_list() returns text[]
language plpgsql stable security definer set search_path = pg_catalog as $$
begin
  if app.actor_kind() <> all (array['anon', 'system', 'admin']) then
    raise exception 'only the site''s timer or an administrator reads this' using errcode = '42501';
  end if;
  return coalesce((select array_agg(x.component order by x.component) from app.route_fn_isolated x), '{}');
end $$;
revoke execute on function app.route_fn_isolated_list() from public;
grant execute on function app.route_fn_isolated_list() to dog_app;
reset role;
revoke create on schema app from dog_work;

-- ---- H1's extra readings and the shared notes, per component (Dec 18; the deferred fix (2) of H0b) ----
-- H1 (101) gave the site one claim and record for every reviewer's canaries, second readings and bench items, and the
-- notes every model role writes (a retry, a failover, the model that answered) take the role as an argument. So the
-- site, or one component, could read or answer another's extra readings, spend another's cap or note another's model.
-- Now each component has its own entry points, which take the role from the role in force (app.rt_me), and the site's
-- own (*_site) refuse a component once it is isolated. The unscoped originals are taken from dog_app the first time any
-- model component is isolated (the site's code no longer calls them by then). H2's security agents (102) call no model
-- (RISKS.md RK172 (2)), so app.sec_run stays the site's. H1's watch tick calls no model and stays the site's.
grant create on schema app to dog_work;
set local role dog_work;

-- Which component is calling: the role in force (SET ROLE, which only a member of it can do), never an argument.
create function app.rt_me() returns text
language plpgsql stable security definer set search_path = pg_catalog as $$
declare r text := current_setting('role');
begin
  if r in ('dog_rt_reviewer_exploit_researcher', 'dog_rt_reviewer_penetration_tester', 'dog_rt_reviewer_quality_assurance',
           'dog_rt_reviewer_solution_architect', 'dog_rt_reviewer_classifier') then
    return substr(r, 17);
  elsif r in ('dog_rt_cso', 'dog_rt_second_look', 'dog_rt_third_look') then
    return substr(r, 8);
  end if;
  raise exception 'only a component''s own function does this' using errcode = '42501';
end $$;
revoke execute on function app.rt_me() from public;

-- Whether a component's function has been isolated (105): its work no longer runs on the site.
create function app.rt_isolated(p_component text) returns boolean
language sql stable security definer set search_path = pg_catalog as $$
  select exists (select 1 from app.route_fn_isolated x where x.component = p_component)
$$;
revoke execute on function app.rt_isolated(text) from public;

-- The role-filtered claims (the bodies 101 wrote, with "and the role is p_role"; null is every role, as before).
create function app.reviewer_second_take(p_role text, p_n integer) returns table (id uuid, role text, model text, body text)
language plpgsql security definer set search_path = pg_catalog as $$
declare x record; m text; b text; cid uuid; k integer := 0; pr integer;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer asks for second readings' using errcode = '42501';
  end if;
  if p_n is null or p_n < 1 or p_n > 5 then raise exception 'bad claim' using errcode = '22023'; end if;
  -- A claim not answered in 5 minutes is free again.
  update app.reviewer_second r set status = 'waiting', claimed_at = null where r.status = 'claimed' and r.claimed_at < now() - interval '5 minutes';
  for x in select * from app.reviewer_second r where r.status = 'waiting' and (p_role is null or r.role = p_role)
            order by (r.purpose = 'security') desc, r.created_at limit 20 for update skip locked loop
    exit when k >= p_n;
    m := app.reviewer_other_vendor(x.role, x.first_model);
    if m is null then
      update app.reviewer_second r set status = 'unavailable', decided_at = now() where r.id = x.id;
      perform app.reviewer_alert(x.role, 'no_vendor', 'No second maker for the ' || x.role,
        'No model from a maker other than ' || coalesce(app.model_vendor(x.first_model), '?') || ' is set for the reviewers, so a ' || x.purpose || ' reading went on unconfirmed.', '{}'::jsonb);
      perform app.verdict_seal('second', x.id);
      if x.purpose = 'security' then perform app.reviewer_release(x.id); end if;
      continue;
    end if;
    if app.reviewer_extra_room(x.role) < 1 then continue; end if;
    select r.call_price_centi_cents into pr from app.oversight_roles r where r.role = x.role;
    b := case x.kind when 'submission' then app.reviewer_item_body(x.ref)::text
                     else (select app.reviewer_post_body(p.body) from app.posts p where p.id = x.ref) end;
    if b is null then
      update app.reviewer_second r set status = 'failed', error = 'item gone', decided_at = now() where r.id = x.id;
      if x.purpose = 'security' then perform app.reviewer_release(x.id); end if;
      continue;
    end if;
    insert into app.oversight_calls (role, model, centi_cents, error, purpose) values (x.role, m, pr, 'pending', 'second') returning oversight_calls.id into cid;
    update app.reviewer_second r set status = 'claimed', claimed_at = now(), model = m, call_id = cid where r.id = x.id;
    id := x.id; role := x.role; model := m; body := b; k := k + 1;
    return next;
  end loop;
end $$;
revoke execute on function app.reviewer_second_take(text, integer) from public;
create or replace function app.reviewer_second_claim(p_n integer) returns table (id uuid, role text, model text, body text)
language plpgsql security definer set search_path = pg_catalog as $$
begin
  return query select * from app.reviewer_second_take(null, p_n);
end $$;
create function app.reviewer_bench_take(p_role text, p_n integer) returns table (id uuid, role text, model text, body text)
language plpgsql security definer set search_path = pg_catalog as $$
declare x record; pr integer; cid uuid; k integer := 0;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer runs the bench' using errcode = '42501';
  end if;
  if p_n is null or p_n < 1 or p_n > 10 then raise exception 'bad claim' using errcode = '22023'; end if;
  update app.reviewer_canaries c set status = 'waiting', claimed_at = null
   where c.purpose = 'bench' and c.status = 'claimed' and c.claimed_at < now() - interval '10 minutes';
  for x in select c.* from app.reviewer_canaries c where c.purpose = 'bench' and c.status = 'waiting' and (p_role is null or c.role = p_role) order by c.created_at limit 20 for update skip locked loop
    exit when k >= p_n;
    if app.reviewer_extra_room(x.role) < 1 then continue; end if;
    select r.call_price_centi_cents into pr from app.oversight_roles r where r.role = x.role;
    insert into app.oversight_calls (role, model, centi_cents, error, purpose) values (x.role, x.model, pr, 'pending', 'bench') returning oversight_calls.id into cid;
    update app.reviewer_canaries c set status = 'claimed', claimed_at = now(), call_id = cid where c.id = x.id;
    id := x.id; role := x.role; model := x.model; body := x.body; k := k + 1;
    return next;
  end loop;
end $$;
revoke execute on function app.reviewer_bench_take(text, integer) from public;
create or replace function app.reviewer_bench_claim(p_n integer) returns table (id uuid, role text, model text, body text)
language plpgsql security definer set search_path = pg_catalog as $$
begin
  return query select * from app.reviewer_bench_take(null, p_n);
end $$;

-- A reviewer's or the classifier's own (the role in force).
create function app.rt_trust_me() returns text
language plpgsql stable security definer set search_path = pg_catalog as $$
declare c text := app.rt_me();
begin
  if c not in ('exploit_researcher', 'penetration_tester', 'quality_assurance', 'solution_architect', 'classifier') then
    raise exception 'only a model reviewer''s or the classifier''s own function does this' using errcode = '42501';
  end if;
  return c;
end $$;
revoke execute on function app.rt_trust_me() from public;
create function app.rt_canary_claim() returns table (id uuid, model text, body text)
language plpgsql security definer set search_path = pg_catalog as $$
begin
  return query select * from app.reviewer_canary_claim(app.rt_trust_me());
end $$;
create function app.rt_second_claim(p_n integer) returns table (id uuid, role text, model text, body text)
language plpgsql security definer set search_path = pg_catalog as $$
begin
  return query select * from app.reviewer_second_take(app.rt_trust_me(), p_n);
end $$;
create function app.rt_bench_claim(p_n integer) returns table (id uuid, role text, model text, body text)
language plpgsql security definer set search_path = pg_catalog as $$
begin
  return query select * from app.reviewer_bench_take(app.rt_trust_me(), p_n);
end $$;
create function app.rt_second_record(p_id uuid, p_verdict text, p_reason text, p_error text, p_served text) returns text
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if not exists (select 1 from app.reviewer_second r where r.id = p_id and r.role = app.rt_trust_me()) then
    raise exception 'not this component''s reading' using errcode = '42501';
  end if;
  return app.reviewer_second_record(p_id, p_verdict, p_reason, p_error, p_served);
end $$;
create function app.rt_canary_record(p_id uuid, p_verdict text, p_reason text, p_error text, p_served text) returns text
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if not exists (select 1 from app.reviewer_canaries c where c.id = p_id and c.role = app.rt_trust_me()) then
    raise exception 'not this component''s reading' using errcode = '42501';
  end if;
  return app.reviewer_canary_record(p_id, p_verdict, p_reason, p_error, p_served);
end $$;
revoke execute on function app.rt_canary_claim(), app.rt_second_claim(integer), app.rt_bench_claim(integer),
  app.rt_second_record(uuid, text, text, text, text), app.rt_canary_record(uuid, text, text, text, text) from public;
grant execute on function app.rt_canary_claim(), app.rt_second_claim(integer), app.rt_bench_claim(integer),
  app.rt_second_record(uuid, text, text, text, text), app.rt_canary_record(uuid, text, text, text, text)
  to dog_rt_reviewer_exploit_researcher, dog_rt_reviewer_penetration_tester, dog_rt_reviewer_quality_assurance, dog_rt_reviewer_solution_architect, dog_rt_reviewer_classifier;

-- The site's own, for a role not isolated yet; a role whose function is isolated is refused.
create function app.rt_site_check(p_role text) returns void
language plpgsql stable security definer set search_path = pg_catalog as $$
begin
  if p_role is null or app.rt_isolated(p_role) then
    raise exception 'that component runs only in its own function now' using errcode = '42501';
  end if;
end $$;
revoke execute on function app.rt_site_check(text) from public;
create function app.reviewer_canary_claim_site(p_role text) returns table (id uuid, model text, body text)
language plpgsql security definer set search_path = pg_catalog as $$
begin
  perform app.rt_site_check(p_role);
  return query select * from app.reviewer_canary_claim(p_role);
end $$;
create function app.reviewer_second_claim_site(p_role text, p_n integer) returns table (id uuid, role text, model text, body text)
language plpgsql security definer set search_path = pg_catalog as $$
begin
  perform app.rt_site_check(p_role);
  return query select * from app.reviewer_second_take(p_role, p_n);
end $$;
create function app.reviewer_bench_claim_site(p_role text, p_n integer) returns table (id uuid, role text, model text, body text)
language plpgsql security definer set search_path = pg_catalog as $$
begin
  perform app.rt_site_check(p_role);
  return query select * from app.reviewer_bench_take(p_role, p_n);
end $$;
create function app.reviewer_second_record_site(p_id uuid, p_verdict text, p_reason text, p_error text, p_served text) returns text
language plpgsql security definer set search_path = pg_catalog as $$
begin
  perform app.rt_site_check((select r.role from app.reviewer_second r where r.id = p_id));
  return app.reviewer_second_record(p_id, p_verdict, p_reason, p_error, p_served);
end $$;
create function app.reviewer_canary_record_site(p_id uuid, p_verdict text, p_reason text, p_error text, p_served text) returns text
language plpgsql security definer set search_path = pg_catalog as $$
begin
  perform app.rt_site_check((select c.role from app.reviewer_canaries c where c.id = p_id));
  return app.reviewer_canary_record(p_id, p_verdict, p_reason, p_error, p_served);
end $$;
-- 077's reviewer claim, read and record for a reviewer not isolated yet (Dec 18 review, finding 3: until now dog_app
-- kept 077's own until all four reviewers were isolated, so it could still answer for an isolated one).
create function app.oversight_claim_site(p_role text, p_n integer) returns table (submission_id uuid, model text)
language plpgsql security definer set search_path = pg_catalog as $$
begin
  perform app.rt_site_check(p_role);
  return query select c.submission_id, c.model from app.oversight_claim(p_role, p_n) c;
end $$;
create function app.oversight_item_site(p_role text, p_sub uuid) returns jsonb
language plpgsql security definer set search_path = pg_catalog as $$
begin
  perform app.rt_site_check(p_role);
  return app.oversight_item(p_role, p_sub);
end $$;
create function app.oversight_record_site(p_role text, p_sub uuid, p_verdict text, p_reason text, p_error text) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
begin
  perform app.rt_site_check(p_role);
  return app.oversight_record(p_role, p_sub, p_verdict, p_reason, p_error);
end $$;
revoke execute on function app.oversight_claim_site(text, integer), app.oversight_item_site(text, uuid), app.oversight_record_site(text, uuid, text, text, text) from public;
grant execute on function app.oversight_claim_site(text, integer), app.oversight_item_site(text, uuid), app.oversight_record_site(text, uuid, text, text, text) to dog_app;
-- The three notes. The site keeps them for its own roles (the daily report and weekly cross-check) and roles not
-- isolated yet; a component's function writes them for itself only.
create function app.oversight_note_retry_site(p_role text) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
begin
  perform app.rt_site_check(p_role);
  return app.oversight_note_retry(p_role);
end $$;
create function app.model_failover_note_site(p_role text, p_ref uuid, p_used text, p_tried jsonb) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
begin
  perform app.rt_site_check(p_role);
  return app.model_failover_note(p_role, p_ref, p_used, p_tried);
end $$;
create function app.reviewer_served_note_site(p_role text, p_kind text, p_ref uuid, p_served text) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
begin
  perform app.rt_site_check(p_role);
  return app.reviewer_served_note(p_role, p_kind, p_ref, p_served);
end $$;
revoke execute on function app.reviewer_canary_claim_site(text), app.reviewer_second_claim_site(text, integer), app.reviewer_bench_claim_site(text, integer),
  app.reviewer_second_record_site(uuid, text, text, text, text), app.reviewer_canary_record_site(uuid, text, text, text, text),
  app.oversight_note_retry_site(text), app.model_failover_note_site(text, uuid, text, jsonb), app.reviewer_served_note_site(text, text, uuid, text) from public;
grant execute on function app.reviewer_canary_claim_site(text), app.reviewer_second_claim_site(text, integer), app.reviewer_bench_claim_site(text, integer),
  app.reviewer_second_record_site(uuid, text, text, text, text), app.reviewer_canary_record_site(uuid, text, text, text, text),
  app.oversight_note_retry_site(text), app.model_failover_note_site(text, uuid, text, jsonb), app.reviewer_served_note_site(text, text, uuid, text) to dog_app;
create function app.rt_note_retry() returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
begin
  return app.oversight_note_retry(app.rt_me());
end $$;
create function app.rt_failover_note(p_ref uuid, p_used text, p_tried jsonb) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
begin
  return app.model_failover_note(app.rt_me(), p_ref, p_used, p_tried);
end $$;
create function app.rt_served_note(p_kind text, p_ref uuid, p_served text) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
begin
  return app.reviewer_served_note(app.rt_trust_me(), p_kind, p_ref, p_served);
end $$;
revoke execute on function app.rt_note_retry(), app.rt_failover_note(uuid, text, jsonb), app.rt_served_note(text, uuid, text) from public;
grant execute on function app.rt_note_retry(), app.rt_failover_note(uuid, text, jsonb) to dog_rt_reviewer_exploit_researcher, dog_rt_reviewer_penetration_tester, dog_rt_reviewer_quality_assurance, dog_rt_reviewer_solution_architect, dog_rt_reviewer_classifier, dog_rt_cso;
grant execute on function app.rt_served_note(text, uuid, text) to dog_rt_reviewer_exploit_researcher, dog_rt_reviewer_penetration_tester, dog_rt_reviewer_quality_assurance, dog_rt_reviewer_solution_architect, dog_rt_reviewer_classifier;
reset role;
revoke create on schema app from dog_work;
