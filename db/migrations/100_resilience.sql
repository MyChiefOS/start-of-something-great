-- 100 Resilience (Aaron, Nov 28 and 29: remove each single point of failure; launch with every feature enabled).
--
-- 1. A second model path and failover. Every model role had one model through one AI Gateway. Each role now has a
--    ranked list of backups (app.oversight_backups), all models the team's current gateway tier answers (090's check, 091: Qwen3 Coder 30B,
--    Ministral 14B, GPT-5 mini). After one retry, a 403, a 404, a 5xx or a second 429 moves to the next model
--    (oversight/retry.js, modelCall). The weekly cross-check keeps to another maker than the daily report's (Mistral),
--    so its only backup is Qwen. Every failover is recorded (app.model_failovers) with the model that actually
--    answered, which is also written on the reviewer's reading, and the administrators get one alert per role per
--    day. The daily gateway check (090) now tests the backups too.
--    The second path (another provider) is on in code and needs an account and key only Aaron can create (RK170).
-- 2. The backup scheduler is a GitHub workflow (scripts/backup-timer.js); nothing in the database.
-- 3. The feed floor: an alert (never a block) when any of the wiki's threat feeds, or NVD or KEV, falls to 0 entries
--    or by more than 80% from its count in the version before. Each feed's count is kept per wiki version
--    (app.wiki_feed_counts), so a drop alerts on the day it happens, once a feed a day.
-- 4. The Wall behind the firewall. The firewall (middleware.js) lets a request through when it fails or can't read the
--    body in time (087). Each such request that reaches the site's API is counted, reason only, never its body
--    (app.wall_failopens); 50 or more in 10 minutes is a spike, alerted once an hour. A post, task or submission such
--    a request creates is queued (app.wall_failopen_items, by triggers reading app.req_unchecked), and the timer reads
--    its text with the firewall's own body check (oversight/failopen.js). What the check finds is an alert with the
--    item as its subject; the item stays as it is (checks alert; the Wall's own rules already ran on it in the database).

-- ---- 1. Ranked backups and the failover record ----
reset role;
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
-- Each role's backups, in rank order (1 first).
create table app.oversight_backups (
  id uuid primary key default app.uuid_v7(),
  role_id uuid not null references app.oversight_roles (id) on delete cascade,
  rank integer not null check (rank between 1 and 3),
  model text not null check (char_length(model) between 3 and 80 and model ~ '^[a-z0-9-]+/[a-z0-9.:-]+$'),
  unique (role_id, rank),
  unique (role_id, model)
);
alter table app.oversight_backups enable row level security;
alter table app.oversight_backups force row level security;
create policy oversight_backups_owner on app.oversight_backups for all to dog_owner using (true) with check (true);
create policy oversight_backups_work on app.oversight_backups for select to dog_work using (true);
grant select on app.oversight_backups to dog_work;
reset role;
alter table app.oversight_roles disable row level security;
insert into app.oversight_backups (role_id, rank, model)
  select r.id, b.rank, b.model from app.oversight_roles r
  cross join lateral (select * from (values
    (1, case when r.model = 'alibaba/qwen3-coder-30b-a3b' then 'mistral/ministral-14b' when r.model = 'openai/gpt-5-mini' then 'alibaba/qwen3-coder-30b-a3b' else 'alibaba/qwen3-coder-30b-a3b' end),
    (2, case when r.model = 'openai/gpt-5-mini' then null else 'openai/gpt-5-mini' end)) v(rank, model)) b
  where b.model is not null and b.model <> r.model;
alter table app.oversight_roles enable row level security;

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
  select x.id, x.model into r from app.oversight_roles x where x.role = p_role;
  if not found then return '{}'; end if;
  foreach m in array array[r.model] || coalesce((select array_agg(b.model order by b.rank) from app.oversight_backups b where b.role_id = r.id), '{}') loop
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
    union select b.model from app.oversight_backups b
    union select 'openai/gpt-5-mini' union select 'openai/gpt-5.5') x;
  return ms;
end $$;

-- ---- 3. The feed floor ----
reset role;
set local role dog_owner;
create table app.wiki_feed_counts (
  id uuid primary key default app.uuid_v7(),
  source text not null unique check (char_length(source) between 2 and 20 and source ~ '^[a-z_]+$'),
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

-- ---- 4. Fail-opens and the Wall's re-check ----
reset role;
set local role dog_owner;
create table app.wall_failopens (
  id uuid primary key default app.uuid_v7(),
  why text not null check (why = any (array['error', 'body_timeout', 'body_error'])),
  created_at timestamptz not null default now()
);
create index wall_failopens_recent on app.wall_failopens (created_at);
create table app.wall_failopen_items (
  id uuid primary key default app.uuid_v7(),
  kind text not null check (kind = any (array['post', 'task', 'submission'])),
  ref uuid not null,
  why text not null check (why = any (array['error', 'body_timeout', 'body_error'])),
  status text not null default 'pending' check (status = any (array['pending', 'claimed', 'clear', 'found', 'gone'])),
  finding text check (char_length(finding) <= 80),
  claimed_at timestamptz,
  created_at timestamptz not null default now(),
  unique (kind, ref)
);
create index wall_failopen_items_pending on app.wall_failopen_items (status, created_at);
do $t$
declare t text;
begin
  foreach t in array array['wall_failopens', 'wall_failopen_items'] loop
    execute format('alter table app.%I enable row level security', t);
    execute format('alter table app.%I force row level security', t);
    execute format('create policy %I on app.%I for all to dog_owner using (true) with check (true)', t || '_owner', t);
    execute format('create policy %I on app.%I for all to dog_work using (true) with check (true)', t || '_work', t);
    execute format('grant select, insert, update, delete on app.%I to dog_work', t);
  end loop;
end
$t$;
reset role;
set local role dog_work;

create function app.wall_failopen_note(p_why text) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
declare n integer;
begin
  if p_why is null or p_why <> all (array['error', 'body_timeout', 'body_error']) then return false; end if;
  -- At most 5,000 an hour are kept (enough to show any spike); records go after 30 days.
  if (select count(*) from app.wall_failopens f where f.created_at > now() - interval '1 hour') >= 5000 then return false; end if;
  delete from app.wall_failopens f where f.created_at < now() - interval '30 days';
  insert into app.wall_failopens (why) values (p_why);
  select count(*) into n from app.wall_failopens f where f.created_at > now() - interval '10 minutes';
  if n >= 50 then
    perform app.notify(null, 'alert', 'The firewall is failing open: ' || n || ' requests in 10 minutes',
      'Requests reached the site without the firewall''s check (it failed, or a body couldn''t be read in 1.5 s). Posts, tasks and submissions they created are re-read by the Wall. Alerts only; nothing is blocked.',
      '/checks', null, null, 'wall-failopen-spike:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD"t"HH24'));
  end if;
  return true;
end $$;
revoke execute on function app.wall_failopen_note(text) from public;
grant execute on function app.wall_failopen_note(text) to dog_app;


-- The timer's claim: up to 20 items and their text (a claim is freed after 5 minutes).
create function app.wall_failopen_claim(p_n integer) returns table (id uuid, kind text, body text)
language plpgsql security definer set search_path = pg_catalog as $$
declare it record; b text;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer re-checks fail-opens' using errcode = '42501';
  end if;
  if p_n is null or p_n < 1 or p_n > 20 then raise exception 'bad claim' using errcode = '22023'; end if;
  for it in select i.* from app.wall_failopen_items i
             where i.status = 'pending' or (i.status = 'claimed' and i.claimed_at < now() - interval '5 minutes')
             order by i.created_at limit p_n for update skip locked loop
    b := case it.kind when 'post' then (select x.body from app.posts x where x.id = it.ref)
                      when 'task' then (select x.title || E'\n' || x.description from app.work_tasks x where x.id = it.ref)
                      when 'submission' then (select coalesce(x.artifact_url, '') || E'\n' || x.note from app.work_submissions x where x.id = it.ref) end;
    if b is null then
      update app.wall_failopen_items i set status = 'gone' where i.id = it.id;
      continue;
    end if;
    update app.wall_failopen_items i set status = 'claimed', claimed_at = now() where i.id = it.id;
    id := it.id; kind := it.kind; body := b;
    return next;
  end loop;
end $$;
revoke execute on function app.wall_failopen_claim(integer) from public;
grant execute on function app.wall_failopen_claim(integer) to dog_app;

-- The re-check's result: null is clear; a finding (the firewall's rule and kind) alerts with the item as its subject.
create function app.wall_failopen_record(p_id uuid, p_finding text) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
declare it record;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer re-checks fail-opens' using errcode = '42501';
  end if;
  update app.wall_failopen_items i set status = case when p_finding is null then 'clear' else 'found' end, finding = left(p_finding, 80)
   where i.id = p_id and i.status = 'claimed' returning i.* into it;
  if not found then return false; end if;
  if p_finding is not null then
    perform app.notify(null, 'alert', left('The Wall''s re-check found ' || p_finding || ' in a ' || it.kind, 120),
      'This ' || it.kind || ' was created by a request the firewall let through unchecked (' || it.why || '). Its text, read again with the firewall''s body check, shows ' || left(p_finding, 80) || '. It was not changed: a person or the reviewers decide.',
      '/admin/review', it.kind, it.ref, 'wall-failopen-found:' || it.id);
  end if;
  return true;
end $$;
revoke execute on function app.wall_failopen_record(uuid, text) from public;
grant execute on function app.wall_failopen_record(uuid, text) to dog_app;

reset role;
set local role dog_owner;
-- Queues what an unchecked request created. Never fails the insert.
create function app.wall_failopen_queue() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
declare w text := coalesce(current_setting('app.req_unchecked', true), '');
begin
  if w = any (array['error', 'body_timeout', 'body_error']) then
    begin
      insert into app.wall_failopen_items (kind, ref, why) values (tg_argv[0], new.id, w) on conflict (kind, ref) do nothing;
    exception when others then null;
    end;
  end if;
  return null;
end $$;
revoke execute on function app.wall_failopen_queue() from public;
create trigger wall_failopen_post after insert on app.posts for each row execute function app.wall_failopen_queue('post');
create trigger wall_failopen_task after insert on app.work_tasks for each row execute function app.wall_failopen_queue('task');
create trigger wall_failopen_submission after insert on app.work_submissions for each row execute function app.wall_failopen_queue('submission');
reset role;
revoke create on schema app from dog_work;
