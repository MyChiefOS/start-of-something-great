-- 100 Resilience (Aaron, Nov 28 and 29: remove each single point of failure; launch with every feature enabled).
--
-- 1. A second model path and failover. Every model role had one model through one AI Gateway. Each role now has a
--    ranked list of backups, all models the team's current gateway tier answers (090's check, 091: Qwen3 Coder 30B,
--    Ministral 14B, GPT-5 mini). After one retry, a 403, a 404, a 5xx or a second 429 moves to the next model
--    (oversight/retry.js, modelCall). The weekly cross-check keeps to another maker than the daily report's (Mistral),
--    so its only backup is Qwen. Every failover is recorded (app.model_failovers) with the model that actually
--    answered, which is also written on the reviewer's reading, and the administrators get one alert per role per
--    day. The daily gateway check (090) now tests the backups too.
--    The second path (another provider) is on in code and needs an account and key only Aaron can create (RK190).
-- 2. The backup scheduler is a GitHub workflow (scripts/backup-timer.js); nothing in the database.
-- 3. The feed floor: an alert (never a block) when any of the wiki's threat feeds, or NVD or KEV, falls to 0 entries
--    or by more than 80% from its count in the version before. Each feed's count is kept per wiki version
--    (app.wiki_feed_counts), so a drop alerts on the day it happens, once a feed a day.

-- ---- 1. Ranked backups and the failover record ----
reset role;
alter table app.oversight_roles add column backup_models text[] not null default '{}'
  check (cardinality(backup_models) <= 3 and array_position(backup_models, null) is null
         and array_to_string(backup_models, ',') ~ '^([a-z0-9-]+/[a-z0-9.:-]+(,|$))*$');
alter table app.oversight_roles disable row level security;
update app.oversight_roles set backup_models = case
    when model = 'alibaba/qwen3-coder-30b-a3b' then array['mistral/ministral-14b', 'openai/gpt-5-mini']
    when role = 'fable_crosscheck' then array['alibaba/qwen3-coder-30b-a3b']
    when model = 'mistral/ministral-14b' then array['alibaba/qwen3-coder-30b-a3b', 'openai/gpt-5-mini']
    else array['mistral/ministral-14b', 'alibaba/qwen3-coder-30b-a3b'] end;
alter table app.oversight_roles enable row level security;

set local role dog_owner;
create table app.model_failovers (
  id uuid primary key default app.uuid_v7(),
  role text not null check (char_length(role) between 2 and 40 and role ~ '^[a-z_]+$'),
  ref uuid,
  used text check (char_length(used) <= 80),
  tried jsonb not null check (jsonb_typeof(tried) = 'array' and jsonb_array_length(tried) between 1 and 5 and octet_length(tried::text) <= 2000),
  created_at timestamptz not null default now()
);
create index model_failovers_recent on app.model_failovers (role, created_at);
alter table app.model_failovers enable row level security;
alter table app.model_failovers force row level security;
create policy model_failovers_owner on app.model_failovers for all to dog_owner using (true) with check (true);
create policy model_failovers_work on app.model_failovers for all to dog_work using (true) with check (true);
grant select, insert, delete on app.model_failovers to dog_work;
reset role;

grant create on schema app to dog_work;
set local role dog_work;

-- A role's ranked models: its own first, then its backups, without repeats.
create function app.oversight_models(p_role text) returns text[]
language plpgsql security definer set search_path = pg_catalog as $$
declare r record; out text[] := '{}'; m text;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer reads the model chain' using errcode = '42501';
  end if;
  select x.model, x.backup_models into r from app.oversight_roles x where x.role = p_role;
  if not found then return '{}'; end if;
  foreach m in array array[r.model] || r.backup_models loop
    if m <> all (out) then out := out || m; end if;
  end loop;
  return out;
end $$;
revoke execute on function app.oversight_models(text) from public;
grant execute on function app.oversight_models(text) to dog_app;

-- One failover: which models didn't answer and why, and which did (null: none did). Alerts once a role a UTC day.
create function app.model_failover_note(p_role text, p_ref uuid, p_used text, p_tried jsonb) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
declare body text;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer records a failover' using errcode = '42501';
  end if;
  if p_role is null or not exists (select 1 from app.oversight_roles x where x.role = p_role)
     or p_tried is null or jsonb_typeof(p_tried) <> 'array' or jsonb_array_length(p_tried) not between 1 and 5
     or octet_length(p_tried::text) > 2000 or char_length(coalesce(p_used, '')) > 80 then
    return false;
  end if;
  -- Old records go after 90 days; at most 2,000 a role a day are kept (a storm can't fill the table).
  delete from app.model_failovers f where f.created_at < now() - interval '90 days';
  if (select count(*) from app.model_failovers f where f.role = p_role and f.created_at > now() - interval '1 day') >= 2000 then return false; end if;
  insert into app.model_failovers (role, ref, used, tried) values (p_role, p_ref, p_used, p_tried);
  -- The reading is recorded under the model that gave it.
  if p_ref is not null and p_used is not null then
    update app.oversight_calls c set model = left(p_used, 80) where c.role = p_role and c.submission_id = p_ref and c.error = 'pending';
  end if;
  select string_agg(left(coalesce(e ->> 'model', '?'), 80) || ': ' || left(coalesce(e ->> 'why', '?'), 40), E'\n') into body
    from jsonb_array_elements(p_tried) e;
  perform app.notify(null, 'alert',
    left(case when p_used is null then 'Every model path failed for the ' else 'Model failover for the ' end || p_role, 120),
    left(coalesce(body, '') || E'\n' || case when p_used is null then 'No model answered; the item waits for the next run.'
      else 'Answered by ' || p_used || '.' end || ' Alerts only; nothing is switched off.', 2000),
    '/admin', null, null, 'model-failover:' || p_role || ':' || (p_used is null)::text || ':' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
  return true;
end $$;
revoke execute on function app.model_failover_note(text, uuid, text, jsonb) from public;
grant execute on function app.model_failover_note(text, uuid, text, jsonb) to dog_app;

-- 090's daily check, now with every backup model in it.
create or replace function app.gateway_check_claim() returns text[]
language plpgsql security definer set search_path = pg_catalog as $$
declare
  today date := (now() at time zone 'UTC')::date;
  ms text[];
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer checks the gateway' using errcode = '42501';
  end if;
  update app.oversight_settings s set gateway_checked_on = today
   where s.singleton and (s.gateway_checked_on is null or s.gateway_checked_on < today);
  if not found then return null; end if;
  select array_agg(distinct m order by m) into ms from (
    select r.model as m from app.oversight_roles r
    union select unnest(r.backup_models) from app.oversight_roles r
    union select 'openai/gpt-5-mini' union select 'openai/gpt-5.5') x;
  return ms;
end $$;

-- ---- 3. The feed floor ----
reset role;
set local role dog_owner;
create table app.wiki_feed_counts (
  source text primary key check (char_length(source) between 2 and 20 and source ~ '^[a-z_]+$'),
  version_id uuid,
  entries integer not null check (entries >= 0),
  prev_version_id uuid,
  prev_entries integer check (prev_entries >= 0),
  checked_at timestamptz not null default now()
);
alter table app.wiki_feed_counts enable row level security;
alter table app.wiki_feed_counts force row level security;
create policy wiki_feed_counts_owner on app.wiki_feed_counts for all to dog_owner using (true) with check (true);
create policy wiki_feed_counts_work on app.wiki_feed_counts for all to dog_work using (true) with check (true);
grant select, insert, update on app.wiki_feed_counts to dog_work;
reset role;
set local role dog_work;

create function app.wiki_feed_floor_check() returns jsonb
language plpgsql security definer set search_path = pg_catalog as $$
declare
  v record;
  k text;
  n integer;
  c record;
  base integer;
  probs jsonb := '[]'::jsonb;
  day text := to_char(now() at time zone 'UTC', 'YYYY-MM-DD');
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer checks the wiki''s feeds' using errcode = '42501';
  end if;
  select * into v from app.wiki_versions x where x.status = 'active';
  if v.id is null then return jsonb_build_object('problems', probs); end if;
  foreach k in array array['feodo', 'spamhaus', 'certpl', 'phishtank', 'et', 'cins', 'eset', 'urlhaus', 'threatfox', 'malwarebazaar', 'nvd', 'kev'] loop
    if k in ('nvd', 'kev') then
      n := case when (v.sources ->> k) ~ '^[0-9]+$' then (v.sources ->> k)::integer end;
    else
      select count(*) into n from app.wiki_indicators i where i.version_id = v.id and i.source = k;
    end if;
    select * into c from app.wiki_feed_counts f where f.source = k for update;
    if not found then
      if n is not null then insert into app.wiki_feed_counts (source, version_id, entries) values (k, v.id, n); end if;
      continue;
    end if;
    if n is null then continue; end if;
    if c.version_id is distinct from v.id then
      update app.wiki_feed_counts f set prev_version_id = c.version_id, prev_entries = c.entries, version_id = v.id, entries = n, checked_at = now()
       where f.source = k;
      base := c.entries;
    else
      base := c.prev_entries;
      update app.wiki_feed_counts f set entries = n, checked_at = now() where f.source = k;
    end if;
    if n = 0 and coalesce(base, 0) > 0 then
      probs := probs || jsonb_build_array(k || ': 0 entries (was ' || base || ')');
    elsif base is not null and base > 0 and n * 5 < base then
      probs := probs || jsonb_build_array(k || ': ' || n || ' entries, down ' || (100 - (n * 100 / base)) || '% from ' || base);
    end if;
  end loop;
  for k in select jsonb_array_elements_text(probs) loop
    perform app.notify(null, 'alert', left('Security wiki feed floor: ' || k, 120),
      'A threat feed fell to nothing or by more than 80% from the version before. The Wall keeps using what the active version holds; an administrator can roll the wiki back one version (POST /api/work/wiki/rollback). Alerts only.',
      '/checks', null, null, 'wiki-floor:' || split_part(k, ':', 1) || ':' || day);
  end loop;
  return jsonb_build_object('problems', probs);
end $$;
revoke execute on function app.wiki_feed_floor_check() from public;
grant execute on function app.wiki_feed_floor_check() to dog_app;

reset role;
revoke create on schema app from dog_work;
