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
-- A role's ranked models and the record of a failover: every model-calling component (the site keeps them for the
-- daily report and cross-check).
grant execute on function app.oversight_models(text), app.model_failover_note(text, uuid, text, jsonb)
  to dog_rt_reviewer_exploit_researcher, dog_rt_reviewer_penetration_tester, dog_rt_reviewer_quality_assurance,
     dog_rt_reviewer_solution_architect, dog_rt_reviewer_classifier, dog_rt_second_look, dog_rt_third_look, dog_rt_cso;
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
-- compares it with db/component-digests.json): that component's functions are taken from dog_app, once and for good.
-- The four reviewers share one claim and record, so those go when the last of the four is isolated (until then the
-- site still runs only the reviewers whose function isn't isolated). Returns whether this call isolated it.
create function app.route_fn_isolate(p_component text, p_digest text) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
declare n integer;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer isolates a component' using errcode = '42501';
  end if;
  if p_digest is null or p_digest !~ '^[0-9a-f]{64}$' then raise exception 'bad digest' using errcode = '22023'; end if;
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
  else
    select count(*) into n from app.route_fn_isolated x
     where x.component in ('exploit_researcher', 'penetration_tester', 'quality_assurance', 'solution_architect');
    if n = 4 then
      revoke execute on function app.oversight_claim(text, integer), app.oversight_item(text, uuid),
        app.oversight_record(text, uuid, text, text, text) from dog_app;
    end if;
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
