-- 122 Notices are signal only (Aaron, Dec 20: "Too many notices (73 this week) should be noise not signal ... we need to
--   be doing rapid patching and ongoing security"; "The life and safety should come to me"). Production's administrators'
--   inbox had 86 alerts from Dec 14 to 20; 49 of them were the same seven conditions sent again each day.
--  1. A condition that repeats is one notice when it starts and one when it clears. The checks keep their own once-a-
--     period keys ("...:2026-12-20", hourly "...:2026121913"); the inbox now reads that stamp: while a condition is open,
--     a later period's alert is counted, not sent (the security event log still gets each one). A condition not seen
--     for one and a half periods clears, with one notice. The daily summary lists what is open and for how long.
--  2. Some notices always arrive at once, every time: life and safety, attacks on the system's own controls (the CSO's
--     alerts, a lateral move, the audit chain and its settings, a decoy, a planted test that slipped through, the
--     firewall failing open, Second Look unlocked or paused, account watch), a tripped breaker and a route switched off
--     (harness/ACTIVE-DEFENSE.md, "What reaches Aaron"). They are listed in app.notice_rules.
--     A later period's alert whose title or body differs from the last one is sent, not only counted: a new incident
--     of the same kind is never hidden behind an open one. An older stamp never moves a condition back (the broker's
--     watch reads last hour and this hour every minute). A condition seen in one period only (a one-off dated event)
--     closes without a "Cleared" notice.
--  3. Daily reports (the review digest, the CSO's daily containment notice and the held-post check) go into the one daily
--     summary instead of arriving on their own, as ACTIVE-DEFENSE.md item 3 says.
--  4. An upstream fact that isn't ours to fix is a source status, not an alert. Feodo Tracker's recommended list is
--     regenerated every 5 minutes and holds only C2 servers active in the past hours (feodotracker.abuse.ch/blocklist,
--     read Dec 20, 2026), so its newest entry's date is when a live server was first seen, not how fresh the list is,
--     and an empty or one-entry list is upstream being quiet. A model the gateway refuses that no reviewer uses is the
--     same: recorded, not alerted. Freshness is judged against each source's own rhythm (app.source_rhythm).
--  Keys arrive lower-cased (119, the CSO breaker hotfix), so the stamps here are read in lower case.

reset role;
set local role dog_owner;

-- ---- What always arrives, and what goes into the daily summary ----
-- Every administrators' alert key with a day or hour stamp in db/migrations is either here or on the reviewed list of
-- conditions in test/notice-signal.test.js (NS9), so a new security alert can't be collapsed without review.
create table app.notice_rules (
  id uuid primary key default app.uuid_v7(),
  prefix text not null unique check (char_length(prefix) between 2 and 80 and prefix ~ '^[a-z0-9_:.-]+$'),
  treatment text not null check (treatment = any (array['always', 'digest'])),
  why text not null check (char_length(why) between 1 and 200)
);
alter table app.notice_rules enable row level security;
alter table app.notice_rules force row level security;
create policy notice_rules_owner on app.notice_rules for all to dog_owner using (true) with check (true);
create policy notice_rules_work on app.notice_rules for select to dog_work using (true);
grant select on app.notice_rules to dog_work;
insert into app.notice_rules (prefix, treatment, why) values
  ('daily:', 'always', 'The daily summary itself'),
  ('notice-cleared:', 'always', 'A repeating condition cleared'),
  ('cso:safety:', 'always', 'Life and safety (Aaron, Dec 20)'),
  ('cso:alert:', 'always', 'An attack on the system''s own controls'),
  ('cso:breaker:', 'always', 'A circuit breaker tripped'),
  ('invariant:b3:', 'always', 'A level-3 account''s level was corrected (121): told the same hour'),
  ('route:lateral:', 'always', 'An attack on the system''s own controls: a lateral move'),
  ('route:off:', 'always', 'A route switched off'),
  ('audit:chain', 'always', 'The audit chain: tampering with the log'),
  ('audit:setting', 'always', 'An audit setting changed'),
  ('audit:tlmode', 'always', 'An audit setting changed'),
  ('audit:fail:', 'always', 'The audit log refused a write'),
  ('heal:decoy', 'always', 'A decoy was used: an attack'),
  ('review:canary', 'always', 'A planted test slipped through Second Look'),
  ('wall-failopen', 'always', 'The firewall is failing open'),
  ('secondlook:unlock', 'always', 'Second Look unlocked'),
  ('secondlook:pause', 'always', 'Second Look paused'),
  ('watch:', 'always', 'Account watch: an attack on an account, administrators included'),
  ('egress:key:', 'always', 'Egress refused a key: a secret on its way out'),
  ('alert:broker:busy:', 'always', 'The key broker handed out the site''s keys unusually often: a token may be in use by someone else'),
  ('alert:signups:', 'always', 'A sign-up surge'),
  ('reach-sybil:', 'always', 'Earned Reach found a Sybil cluster'),
  ('siem-push:', 'always', 'Security events failed to reach the SIEM'),
  ('wall:off:', 'always', 'The Wall switched off for a kind of work'),
  ('wall:words:fail:', 'always', 'The Wall''s check on words failed and the step went ahead unchecked'),
  ('review:digest:', 'digest', 'The daily review digest goes into the daily summary'),
  ('cso:contained:', 'digest', 'The CSO''s daily containment notice goes into the daily summary (ACTIVE-DEFENSE.md item 3)'),
  ('wall:held:', 'digest', 'The held-post check goes into the daily summary (ACTIVE-DEFENSE.md item 3)');

-- ---- Repeating conditions and folded reports (a report's whole text is kept in last_body) ----
create table app.notice_conditions (
  id uuid primary key default app.uuid_v7(),
  cond_key text not null unique check (char_length(cond_key) between 1 and 160),
  treatment text not null check (treatment = any (array['condition', 'digest'])),
  period interval not null,
  title text not null check (char_length(title) between 1 and 120),
  link text check (char_length(link) <= 200),
  open boolean not null default true,
  first_at timestamptz not null default now(),
  last_seen timestamptz not null default now(),
  last_stamp text not null check (char_length(last_stamp) between 1 and 160),
  last_body text check (char_length(last_body) <= 2000),
  last_sent text check (char_length(last_sent) <= 160),
  periods integer not null default 1,
  cleared_at timestamptz,
  digested_at timestamptz
);
create index notice_conditions_open on app.notice_conditions (last_seen) where open;
alter table app.notice_conditions enable row level security;
alter table app.notice_conditions force row level security;
create policy notice_conditions_owner on app.notice_conditions for all to dog_owner using (true) with check (true);
create policy notice_conditions_work on app.notice_conditions for all to dog_work using (true) with check (true);
grant select, insert, update on app.notice_conditions to dog_work;

-- ---- Upstream sources: their rhythm, and what they say now ----
-- newest_max_age: how old a source's newest entry may be before it means our copy is stale; null means the entries'
-- dates say when a threat was first seen, not when the list was made, so they are no freshness signal.
create table app.source_rhythm (
  id uuid primary key default app.uuid_v7(),
  source text not null unique check (char_length(source) between 1 and 40),
  publishes text not null check (char_length(publishes) between 1 and 300),
  newest_max_age interval,
  can_be_empty boolean not null default false,
  basis text not null check (char_length(basis) between 1 and 200)
);
alter table app.source_rhythm enable row level security;
alter table app.source_rhythm force row level security;
create policy source_rhythm_owner on app.source_rhythm for all to dog_owner using (true) with check (true);
create policy source_rhythm_work on app.source_rhythm for select to dog_work using (true);
grant select on app.source_rhythm to dog_work;
insert into app.source_rhythm (source, publishes, newest_max_age, can_be_empty, basis) values
  ('feodo', 'Regenerated every 5 minutes; holds only botnet C2 servers active in the past hours, so it may hold one entry or none',
   null, true, 'feodotracker.abuse.ch/blocklist, read Dec 20, 2026');

create table app.source_status (
  id uuid primary key default app.uuid_v7(),
  source text not null unique check (char_length(source) between 1 and 120),
  kind text not null check (kind = any (array['feed', 'model'])),
  state text not null check (state = any (array['ok', 'quiet', 'empty', 'old', 'refused', 'fell'])),
  detail text not null default '' check (char_length(detail) <= 300),
  alerted boolean not null default false,
  checked_at timestamptz not null default now()
);
alter table app.source_status enable row level security;
alter table app.source_status force row level security;
create policy source_status_owner on app.source_status for all to dog_owner using (true) with check (true);
create policy source_status_work on app.source_status for all to dog_work using (true) with check (true);
grant select, insert, update on app.source_status to dog_work;

-- The period stamp at the end of an administrators' alert key: a day ("2026-12-20", "20261220") or an hour
-- ("2026-12-20t13", "2026122013"). Minute and second stamps are single events and are left alone.
create function app.notice_stamp(p_key text) returns text[]
language sql immutable set search_path = pg_catalog as $$
  select case when m is null then null
              else array[m[1], m[2], case when m[3] is not null or m[4] is not null then 'hour' else 'day' end] end
    from (select regexp_match(p_key, '^(.+)[:.]([0-9]{4}-[0-9]{2}-[0-9]{2}(t[0-9]{2})?|[0-9]{8}([0-9]{2})?)$') as m) x
$$;
revoke execute on function app.notice_stamp(text) from public;
grant execute on function app.notice_stamp(text) to dog_work;

reset role;
grant create on schema app to dog_work;
set local role dog_work;


-- Clears what has stopped: an open condition not seen for one and a half periods. One notice each.
create function app.notice_sweep_core() returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare c record; n integer := 0;
begin
  for c in select * from app.notice_conditions x
            where x.open and x.treatment = 'condition' and x.last_seen < now() - x.period * 1.5
            order by x.last_seen for update skip locked loop
    update app.notice_conditions x set open = false, cleared_at = now() where x.cond_key = c.cond_key;
    -- A one-off dated event (seen in one period only) closes quietly: there was nothing repeating to clear.
    if c.periods < 2 then continue; end if;
    perform app.notify(null, 'alert', left('Cleared: ' || c.title, 120),
      left('This has stopped. It was first seen ' || to_char(c.first_at at time zone 'UTC', 'FMMonth FMDD HH24:MI') || ' UTC and last seen '
        || to_char(c.last_seen at time zone 'UTC', 'FMMonth FMDD HH24:MI') || ' UTC, on ' || c.periods || ' '
        || case when c.period = interval '1 hour' then 'hour' else 'day' end || case when c.periods = 1 then '' else 's' end
        || '. It was sent to you once, when it started.', 2000),
      c.link, null, null, 'notice-cleared:' || md5(c.cond_key) || ':' || to_char(c.first_at at time zone 'UTC', 'YYYYMMDDHH24MISSUS'));
    n := n + 1;
  end loop;
  return n;
end $$;
revoke execute on function app.notice_sweep_core() from public;

-- From the site's timer: clear what has stopped.
create function app.notice_sweep() returns integer
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer sweeps notices' using errcode = '42501';
  end if;
  return app.notice_sweep_core();
end $$;
revoke execute on function app.notice_sweep() from public;
grant execute on function app.notice_sweep() to dog_app;

-- The administrators' inbox, before a notice is stored.
create function app.notices_signal() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
declare
  tr text;
  st text[];
  base text;
  per interval;
  c record;
  extra text := '';
  part text;
  differs boolean;
begin
  if new.member_id is not null or new.kind <> 'alert' then return new; end if;
  select r.treatment into tr from app.notice_rules r where starts_with(new.dedupe_key, r.prefix) order by char_length(r.prefix) desc limit 1;
  st := app.notice_stamp(new.dedupe_key);

  if new.dedupe_key like 'daily:%' then
    -- The daily summary: what stopped, what is still open, the reports folded in, and what upstream says.
    perform app.notice_sweep_core();
    select string_agg(x.title || ' (' || x.periods || ' ' || case when x.period = interval '1 hour' then 'hour' else 'day' end
                      || case when x.periods = 1 then '' else 's' end || ' since ' || to_char(x.first_at at time zone 'UTC', 'FMMon FMDD') || ')', '; '
                      order by x.first_at)
      into part from app.notice_conditions x where x.open and x.treatment = 'condition';
    if part is not null then extra := extra || E'\n\nStill open (sent once, when each started): ' || part || '.'; end if;
    select string_agg(x.title, '; ' order by x.cleared_at) into part from app.notice_conditions x
     where x.treatment = 'condition' and not x.open and x.periods >= 2 and x.cleared_at > coalesce(x.digested_at, '-infinity'::timestamptz);
    if part is not null then extra := extra || E'\n\nCleared since the last summary: ' || part || '.'; end if;
    select string_agg(x.title, '; ' order by x.last_seen) into part from app.notice_conditions x
     where x.treatment = 'digest' and x.last_seen > coalesce(x.digested_at, '-infinity'::timestamptz);
    if part is not null then extra := extra || E'\n\nReports: ' || part || '.'; end if;
    select string_agg(s.source || ' ' || s.state || case when s.detail <> '' then ' (' || s.detail || ')' else '' end, '; ' order by s.source)
      into part from app.source_status s where s.state <> 'ok' and not s.alerted and s.checked_at > now() - interval '3 days';
    if part is not null then extra := extra || E'\n\nUpstream status, not alerts: ' || part || '.'; end if;
    update app.notice_conditions x set digested_at = now()
     where (x.treatment = 'digest' and x.last_seen > coalesce(x.digested_at, '-infinity'::timestamptz))
        or (x.treatment = 'condition' and not x.open and x.cleared_at > coalesce(x.digested_at, '-infinity'::timestamptz));
    new.body := left(new.body || extra, 2000);
    return new;
  end if;

  if tr = 'always' then return new; end if;
  if st is null and tr is distinct from 'digest' then return new; end if;

  base := left(coalesce(st[1], new.dedupe_key), 160);
  per := case when st[3] = 'hour' then interval '1 hour' else interval '1 day' end;
  select * into c from app.notice_conditions x where x.cond_key = base for update;

  if tr = 'digest' then
    -- A report: kept for the daily summary, not sent on its own. Once a period, as its key always said.
    if c.cond_key is not null and c.last_stamp >= left(coalesce(st[2], new.dedupe_key), 160) then
      raise exception 'this report was already kept' using errcode = 'unique_violation';
    end if;
    insert into app.notice_conditions as x (cond_key, treatment, period, title, link, last_stamp, last_body)
      values (base, 'digest', per, new.title, new.link, left(coalesce(st[2], new.dedupe_key), 160), new.body)
      on conflict (cond_key) do update set title = excluded.title, link = excluded.link, last_stamp = excluded.last_stamp,
        last_body = excluded.last_body, last_seen = now(), periods = x.periods + 1;
    -- Folded into the summary, but the security event log still records it.
    perform app.siem_note('alert', 'alert', 3::smallint, new.title, new.subject_kind, new.subject_id,
      jsonb_build_object('link', new.link, 'dedupe', left(new.dedupe_key, 160), 'digest', true));
    return null;
  end if;

  if c.cond_key is null or not c.open then
    -- It starts: this one is sent.
    insert into app.notice_conditions as x (cond_key, treatment, period, title, link, last_stamp, last_body, last_sent)
      values (base, 'condition', per, new.title, new.link, st[2], new.body, st[2])
      on conflict (cond_key) do update set open = true, first_at = now(), last_seen = now(), last_stamp = excluded.last_stamp,
        periods = 1, cleared_at = null, digested_at = null, title = excluded.title, link = excluded.link, period = excluded.period,
        last_body = excluded.last_body, last_sent = excluded.last_sent;
    new.body := left(new.body || E'\n\n(Sent once while this lasts, unless it changes: the daily summary counts it, and one more notice says when it clears.)', 2000);
    return new;
  end if;
  if st[2] < c.last_stamp then
    -- An older period than the one already counted (the broker's watch reads last hour and this hour every minute): it
    -- was handled then, and never moves the condition back.
    raise exception 'this condition was already handled for that period' using errcode = 'unique_violation';
  end if;
  if st[2] = c.last_stamp then
    -- The same period again. If its notice was sent, the notice's own key decides, exactly as before 122.
    if c.last_sent = st[2] then return new; end if;
    raise exception 'this condition was already counted this period' using errcode = 'unique_violation';
  end if;
  -- A later period: counted. Sent too if it says something different (a new incident of the same kind is never hidden).
  differs := new.title is distinct from c.title or new.body is distinct from c.last_body;
  update app.notice_conditions x set last_seen = now(), last_stamp = st[2], periods = x.periods + 1, title = new.title,
         last_body = new.body, last_sent = case when differs then st[2] else x.last_sent end
   where x.cond_key = base;
  if differs then return new; end if;
  -- Not sent again; the security event log still records it.
  perform app.siem_note('alert', 'alert', 3::smallint, new.title, new.subject_kind, new.subject_id,
    jsonb_build_object('link', new.link, 'dedupe', left(new.dedupe_key, 160), 'repeat', true));
  return null;
end $$;
revoke execute on function app.notices_signal() from public;
grant execute on function app.notices_signal() to dog_owner;

-- ---- The AI Gateway check (090's): alerts only for a model a reviewer uses; every answer is a source status ----
create or replace function app.gateway_check_record(p_results jsonb) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
declare
  body text;
  e jsonb;
  m text;
  ok boolean;
  used boolean;
  bad text[] := array[]::text[];
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer checks the gateway' using errcode = '42501';
  end if;
  if p_results is null or jsonb_typeof(p_results) <> 'array' or jsonb_array_length(p_results) > 20 then return false; end if;
  for e in select x from jsonb_array_elements(p_results) x loop
    m := left(coalesce(e ->> 'model', '?'), 80);
    ok := coalesce(e ->> 'status', '') = '200';
    used := exists (select 1 from app.oversight_roles r where r.model = m and r.mode = 'on');
    if not ok and used then bad := bad || m; end if;
    insert into app.source_status as s (source, kind, state, detail, alerted, checked_at)
      values ('model:' || m, 'model', case when ok then 'ok' else 'refused' end,
              left(case when ok then '' else left(coalesce(e ->> 'status', '?'), 10)
                   || case when coalesce(e ->> 'message', '') <> '' then ': ' || left(e ->> 'message', 200) else '' end
                   || case when used then '' else '; no reviewer uses it' end end, 300),
              not ok and used, now())
      on conflict (source) do update set state = excluded.state, detail = excluded.detail, alerted = excluded.alerted, checked_at = now();
  end loop;
  if cardinality(bad) = 0 then return true; end if;
  select string_agg(left(coalesce(x ->> 'model', '?'), 80) || ': ' || left(coalesce(x ->> 'status', '?'), 10)
           || case when coalesce(x ->> 'message', '') <> '' then ' (' || left(x ->> 'message', 200) || ')' else '' end, E'\n'
           order by x ->> 'model')
    into body from jsonb_array_elements(p_results) x;
  perform app.notify(null, 'alert', left('AI Gateway check: ' || cardinality(bad) || ' model(s) a reviewer uses refused', 120),
    left('One small test request to each model, from the site''s own identity. Refused and in use: ' || array_to_string(bad, ', ') || E'\n' || coalesce(body, ''), 2000),
    '/admin', null, null, 'gateway-check:' || md5(array_to_string((select array_agg(b order by b) from unnest(bad) b), ',')) || ':'
      || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
  return true;
end $$;

-- ---- The wiki's health (090's), judged by each source's own rhythm ----
create or replace function app.wiki_health_check() returns jsonb
language plpgsql security definer set search_path = pg_catalog as $$
declare
  v record;
  r record;
  last_good timestamptz;
  probs jsonb := '[]'::jsonb;
  upstream jsonb := '[]'::jsonb;
  keys jsonb := '[]'::jsonb;
  k text;
  d text;
  empty boolean;
  i integer;
  day text := to_char(now() at time zone 'UTC', 'YYYY-MM-DD');
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer checks the wiki' using errcode = '42501';
  end if;
  select max(x.created_at) into last_good from app.wiki_versions x where x.status in ('active', 'kept');
  select * into v from app.wiki_versions x where x.status = 'active';
  if last_good is null or last_good < now() - interval '24 hours' then
    probs := probs || jsonb_build_array('stale: no good run since ' || coalesce(to_char(last_good at time zone 'UTC', 'YYYY-MM-DD HH24:MI'), 'ever') || ' UTC');
    keys := keys || jsonb_build_array('stale');
  end if;
  if v.id is not null then
    foreach k in array array['feodo', 'spamhaus', 'certpl', 'phishtank', 'et', 'cins', 'eset', 'nvd', 'kev'] loop
      if not (v.sources ? k) then continue; end if;
      if k in ('nvd', 'kev') then
        empty := (v.sources ->> k) ~ '^[0-9]+$' and (v.sources ->> k)::bigint = 0;
      else
        empty := not exists (select 1 from app.wiki_indicators x where x.version_id = v.id and x.source = k);
      end if;
      select * into r from app.source_rhythm x where x.source = k;
      if empty and coalesce(r.can_be_empty, false) then
        upstream := upstream || jsonb_build_array('empty: ' || k);
        insert into app.source_status as s (source, kind, state, detail) values (k, 'feed', 'empty', 'the source lists nothing now; ' || r.publishes)
          on conflict (source) do update set kind = 'feed', state = excluded.state, detail = left(excluded.detail, 300), alerted = false, checked_at = now();
      elsif empty then
        probs := probs || jsonb_build_array('empty: ' || k);
        keys := keys || jsonb_build_array('empty:' || k);
        insert into app.source_status as s (source, kind, state, detail, alerted) values (k, 'feed', 'empty', 'our copy holds nothing', true)
          on conflict (source) do update set kind = 'feed', state = excluded.state, detail = excluded.detail, alerted = true, checked_at = now();
      else
        insert into app.source_status as s (source, kind, state) values (k, 'feed', 'ok')
          on conflict (source) do update set kind = 'feed', state = 'ok', detail = '', alerted = false, checked_at = now();
      end if;
    end loop;
    for k, d in select e.key, left(e.value, 10) from jsonb_each_text(coalesce(v.sources -> 'newest', '{}'::jsonb)) e
                 where e.value ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}' loop
      select * into r from app.source_rhythm x where x.source = k;
      if r.source is not null and r.newest_max_age is null then
        if d::date < (now() at time zone 'UTC')::date - 7 then
          upstream := upstream || jsonb_build_array('quiet: ' || k || ' newest entry ' || d);
          insert into app.source_status as s (source, kind, state, detail)
            values (k, 'feed', 'quiet', left('newest entry ' || d || '; our copy matches what it publishes. ' || r.publishes, 300))
            on conflict (source) do update set kind = 'feed', state = case when s.state = 'empty' then 'empty' else 'quiet' end,
              detail = case when s.state = 'empty' then s.detail else excluded.detail end, alerted = false, checked_at = now();
        end if;
      elsif d::date < (now() at time zone 'UTC')::date - coalesce(r.newest_max_age, interval '7 days') then
        probs := probs || jsonb_build_array('old: ' || k || ' newest entry ' || d);
        keys := keys || jsonb_build_array('old:' || k);
        insert into app.source_status as s (source, kind, state, detail, alerted) values (k, 'feed', 'old', 'newest entry ' || d, true)
          on conflict (source) do update set kind = 'feed', state = 'old', detail = excluded.detail, alerted = true, checked_at = now();
      end if;
    end loop;
  end if;
  for i in 0 .. jsonb_array_length(probs) - 1 loop
    perform app.notify(null, 'alert', left('Security wiki: ' || (probs ->> i), 120),
      'The security wiki''s health check found this. The Wall keeps using the last good copy; the next run tries again.',
      '/checks', null, null, 'wiki-health:' || (keys ->> i) || ':' || day);
  end loop;
  return jsonb_build_object('problems', probs, 'upstream', upstream, 'last_good', last_good);
end $$;

-- ---- The feed floor (100's): a source that may be empty upstream falling is a status, not an alert ----
create or replace function app.wiki_feed_floor_check() returns jsonb
language plpgsql security definer set search_path = pg_catalog as $$
declare
  v record;
  k text;
  n integer;
  c record;
  base integer;
  msg text;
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
    msg := null;
    if n = 0 and coalesce(base, 0) > 0 then
      msg := k || ': 0 entries (was ' || base || ')';
    elsif base is not null and base > 0 and n * 5 < base then
      msg := k || ': ' || n || ' entries, down ' || (100 - (n * 100 / base)) || '% from ' || base;
    end if;
    if msg is null then continue; end if;
    if coalesce((select x.can_be_empty from app.source_rhythm x where x.source = k), false) then
      insert into app.source_status as s (source, kind, state, detail) values (k, 'feed', 'fell', left(msg || '; upstream lists only what is active now', 300))
        on conflict (source) do update set kind = 'feed', state = 'fell', detail = excluded.detail, alerted = false, checked_at = now();
    else
      probs := probs || jsonb_build_array(msg);
    end if;
  end loop;
  for k in select jsonb_array_elements_text(probs) loop
    perform app.notify(null, 'alert', left('Security wiki feed floor: ' || k, 120),
      'A threat feed fell to nothing or by more than 80% from the version before. The Wall keeps checking with what the active version holds; nothing is blocked.',
      '/checks', null, null, 'wiki-floor:' || split_part(k, ':', 1) || ':' || day);
  end loop;
  return jsonb_build_object('problems', probs);
end $$;

reset role;
revoke create on schema app from dog_work;

-- The inbox's own trigger, by the table's owner. BEFORE triggers fire in name order: 011's notices_fill, then 097's
-- notices_route_hold (which lets administrators' alerts through at once), then this one.
set local role dog_owner;
create trigger notices_signal before insert on app.notices for each row execute function app.notices_signal();
alter table app.notices enable always trigger notices_signal;
