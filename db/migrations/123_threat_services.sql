-- 123 Two free threat services (Aaron, Dec 20, 2026: "Go set the free ones up: Google Web Risk, and AbuseIPDB"). Each is
-- built on and switches on by itself once Aaron sets its key in Vercel (WEB_RISK_API_KEY, ABUSEIPDB_API_KEY); without
-- it, it reports "off" and nothing is sent. Keys are never seen, printed, stored or logged by the site's code.
--  1. AbuseIPDB's blacklist (wiki/sync.js): a new wiki source, "abuseipdb", read once a day, stored as ip indicators,
--     carried over from the active version when a read fails (as Spamhaus is), and watched by the feed-floor alert.
--     Score-only, like CINS Army and Emerging Threats (086's precedent: addresses get reassigned, and the standing
--     decision is that Aaron and administrators are never locked out): an address in text is W28b (flagged, never
--     refused), and a request from one is flagged at the door by a new rule, W38b, and goes through. It never reaches W38.
--  2. Google Web Risk's Lookup API (wiki/webrisk.js): each distinct link in a post, an agent's post or draft, or a
--     task, submission, dispute or note of evidence is looked up before the text is written. The answers are kept here
--     (a listing until Google's expireTime, at least 5 minutes so the text being written sees it; a clean answer for 24
--     hours), so a repeat costs nothing. New rule W63, "Google Web Risk lists this link": it acts where W28 acts on work
--     (refused at once, a person can mark it a mistake), and on a post it HOLDS for Second Look (unpublished, never
--     removed or deleted), as 112's holds do. The click-time link check (/go) stops a listed link too.
--     Spending is bounded here, in the database: app.webrisk_calls counts each month's lookups, and its check
--     (calls between 0 and 50000) means the 50,001st is refused before it is sent: half of Google's free 100,000, so
--     no lookup can be billed (no spending without Aaron's OK, CHARTER.md section 3).
--     One member or agent can't spend the month: each may cause at most 200 lookups a day (app.webrisk_actor_calls,
--     keyed by a hash of who acts, never their ID). The administrators are alerted once at 80% of the month's cap and
--     once at the cap. While a link's lookup is running for one request, another request with the same link waits
--     for the answer (up to the same 2 seconds); if it is still running, the text is held for review (W63b), never
--     published unchecked.
--  3. The wiki's churn cap (113: a source whose rows change by more than half is held at its last copy) no longer
--     applies to score-only sources (AbuseIPDB, CINS Army, Emerging Threats): their lists turn over daily, they only
--     flag, and holding them would freeze them.

reset role;
set local role dog_owner;
alter table app.wiki_indicators drop constraint wiki_indicators_source_check;
alter table app.wiki_indicators add constraint wiki_indicators_source_check
  check (source = any (array['feodo', 'spamhaus', 'certpl', 'phishtank', 'et', 'cins', 'eset', 'urlhaus', 'threatfox', 'malwarebazaar', 'abuseipdb', 'reference']));

-- ---- Google Web Risk: the answers, the monthly count, and the lookups' plan and record ----
create table app.webrisk_cache (
  id uuid primary key default app.uuid_v7(),
  key text not null unique check (char_length(key) between 10 and 2000),
  verdict text not null check (verdict = any (array['pending', 'listed', 'clean', 'unchecked'])),
  threat text check (threat = any (array['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE'])), -- or null: nothing listed
  expires_at timestamptz not null,
  checked_at timestamptz not null default now()
);
create index webrisk_cache_expires on app.webrisk_cache (expires_at);
alter table app.webrisk_cache enable row level security;
alter table app.webrisk_cache force row level security;
create policy webrisk_cache_owner on app.webrisk_cache for all to dog_owner using (true) with check (true);

-- One row a month (UTC). calls is every lookup sent to Google, reserved before it is sent; its check is the cap.
create table app.webrisk_calls (
  id uuid primary key default app.uuid_v7(),
  month date not null unique check (extract(day from month) = 1),
  calls integer not null default 0 check (calls between 0 and 50000),
  listed integer not null default 0 check (listed between 0 and 50000),
  clean integer not null default 0 check (clean between 0 and 50000),
  not_checked integer not null default 0 check (not_checked between 0 and 50000),
  errors integer not null default 0 check (errors between 0 and 50000),
  cached integer not null default 0 check (cached between 0 and 100000000),
  capped integer not null default 0 check (capped between 0 and 100000000),
  over_budget integer not null default 0 check (over_budget between 0 and 100000000)
);
alter table app.webrisk_calls enable row level security;
alter table app.webrisk_calls force row level security;
create policy webrisk_calls_owner on app.webrisk_calls for all to dog_owner using (true) with check (true);

-- Lookups caused by one member or agent today (UTC): at most 200. actor is the SHA-256 of who acted ("member:<id>"
-- or "agent:<id>", as the site names them), so the table holds no member or agent ID. Rows go after 2 days.
create table app.webrisk_actor_calls (
  id uuid primary key default app.uuid_v7(),
  day date not null,
  actor text not null check (char_length(actor) = 64 and actor ~ '^[0-9a-f]{64}$'),
  calls integer not null default 0 check (calls between 0 and 200),
  unique (day, actor)
);
alter table app.webrisk_actor_calls enable row level security;
alter table app.webrisk_actor_calls force row level security;
create policy webrisk_actor_calls_owner on app.webrisk_actor_calls for all to dog_owner using (true) with check (true);

-- The links in a text, as the Wall reads them (a defanged hxxp or [.] reads as the real thing), in order of first
-- appearance, at most p_max: key is the Wall's normalized form (082's wall_url_norm), url the link as written (its
-- fragment dropped), which is what Google is asked about. The site's own address is never looked up.
create function app.webrisk_urls(p_text text, p_max integer) returns table (key text, url text)
language sql immutable set search_path = pg_catalog as $$
  select z.k, z.u from (
    select distinct on (y.k) y.k, y.u, y.o from (
      select app.wall_url_norm(x.u) as k, x.u, x.o from (
        select regexp_replace(split_part(rtrim(m.v[1], '.,;:)]''"'), '#', 1), '^hxxp', 'http', 'i') as u, m.o
          from regexp_matches(replace(replace(left(coalesce(p_text, ''), 200000), '[.]', '.'), '[:]', ':'),
                              '((?:https?|hxxps?)://[^[:space:]"''<>`]+)', 'gi') with ordinality m(v, o)) x) y
     where char_length(y.u) between 10 and 2000 and char_length(y.k) between 10 and 2000
       and y.k ~ '^https?://[^/?#]+'
       and substring(y.k from '^https?://(?:[^@/]*@)?([^/:?#]+)') !~ '(^|\.)dayonegreat\.(com|ai)$'
     order by y.k, y.o) z
  order by z.o
  limit greatest(0, least(coalesce(p_max, 0), 500))
$$;
revoke execute on function app.webrisk_urls(text, integer) from public;

-- W63 for each link in the text that Google listed and whose listing hasn't expired;
-- W63b for each link whose lookup is still running (another request claimed it): held for review, never published
-- unchecked because the answer hadn't come yet.
create function app.webrisk_flags(p_text text) returns jsonb
language sql stable security definer set search_path = pg_catalog as $$
  select coalesce(jsonb_agg(case when c.verdict = 'listed' then 'W63 google web risk ' || coalesce(lower(c.threat), 'listed') || ' ' || c.key
                                 else 'W63b google web risk check pending ' || c.key end order by c.key), '[]'::jsonb)
    from app.webrisk_urls(p_text, 200) u
    join app.webrisk_cache c on c.key = u.key and c.verdict = any (array['listed', 'pending']) and c.expires_at > now()
$$;
revoke execute on function app.webrisk_flags(text) from public;

-- Before a text is written (the site, as its timer's anon actor, naming who acts): which of its links (at most 10)
-- need a lookup. A link with a fresh answer costs nothing; a link another request is looking up is returned as
-- "pending", for the site to wait on. Each lookup is claimed and counted here, in this committed step, before it is
-- sent: past the actor's 200 today ("over_budget") or the month's 50,000 ("capped") it is refused and never sent.
-- The administrators are alerted once at 80% of the month's cap and once at the cap.
create function app.webrisk_plan(p_text text, p_actor text) returns jsonb
language plpgsql security definer set search_path = pg_catalog as $$
declare
  m date := date_trunc('month', now() at time zone 'UTC')::date;
  d date := (now() at time zone 'UTC')::date;
  who text := encode(sha256(convert_to('webrisk|' || left(coalesce(nullif(p_actor, ''), 'site'), 100), 'UTF8')), 'hex');
  u record;
  claimed text;
  got integer;
  mine integer;
  todo jsonb := '[]'::jsonb;
  waiting jsonb := '[]'::jsonb;
  nc integer := 0;
  ncap integer := 0;
  nbud integer := 0;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then raise exception 'only the site looks links up' using errcode = '42501'; end if;
  insert into app.webrisk_calls (month) values (m) on conflict (month) do nothing;
  -- Old answers go after 7 days, old budgets after 2 (a few at a time, on the index).
  delete from app.webrisk_cache c where c.id in (select x.id from app.webrisk_cache x where x.expires_at < now() - interval '7 days' limit 50);
  delete from app.webrisk_actor_calls a where a.id in (select x.id from app.webrisk_actor_calls x where x.day < d - 1 limit 50);
  for u in select * from app.webrisk_urls(left(coalesce(p_text, ''), 20000), 10) loop
    claimed := null;
    insert into app.webrisk_cache (key, verdict, expires_at) values (u.key, 'pending', now() + interval '2 minutes')
      on conflict (key) do update set verdict = 'pending', threat = null, expires_at = excluded.expires_at, checked_at = now()
      where not (app.webrisk_cache.expires_at > now() and app.webrisk_cache.verdict = any (array['pending', 'listed', 'clean']))
      returning app.webrisk_cache.key into claimed;
    if claimed is null then
      if exists (select 1 from app.webrisk_cache c where c.key = u.key and c.verdict = 'pending') then
        waiting := waiting || to_jsonb(u.key);
      else
        nc := nc + 1;
      end if;
      continue;
    end if;
    mine := null;
    insert into app.webrisk_actor_calls (day, actor, calls) values (d, who, 1)
      on conflict (day, actor) do update set calls = app.webrisk_actor_calls.calls + 1 where app.webrisk_actor_calls.calls < 200
      returning app.webrisk_actor_calls.calls into mine;
    if mine is null then
      nbud := nbud + 1;
      update app.webrisk_cache c set verdict = 'unchecked', expires_at = now() where c.key = u.key;
      continue;
    end if;
    got := null;
    update app.webrisk_calls x set calls = x.calls + 1 where x.month = m and x.calls < 50000 returning x.calls into got;
    if got is null then
      ncap := ncap + 1;
      update app.webrisk_cache c set verdict = 'unchecked', expires_at = now() where c.key = u.key;
      continue;
    end if;
    if got >= 40000 then
      perform app.notify(null, 'alert', 'Google Web Risk: 80% of this month''s lookups used',
        got || ' of this month''s 50,000 Google Web Risk lookups are used (free to 100,000). At 50,000 the site stops looking links up until next month; the Wall''s other rules keep running.',
        '/checks', null, null, 'webrisk:80:' || to_char(m, 'YYYY-MM'));
    end if;
    todo := todo || jsonb_build_array(jsonb_build_object('key', u.key, 'url', u.url));
  end loop;
  if ncap > 0 or exists (select 1 from app.webrisk_calls x where x.month = m and x.calls >= 50000) then
    perform app.notify(null, 'alert', 'Google Web Risk: this month''s lookups are used up',
      'The site has made this month''s 50,000 Google Web Risk lookups (the cap, half of the free 100,000), so links are not looked up until next month. The Wall''s other rules keep running.',
      '/checks', null, null, 'webrisk:cap:' || to_char(m, 'YYYY-MM'));
  end if;
  update app.webrisk_calls x set cached = least(x.cached + nc, 100000000), capped = least(x.capped + ncap, 100000000),
                                 over_budget = least(x.over_budget + nbud, 100000000) where x.month = m;
  return jsonb_build_object('check', todo, 'pending', waiting, 'cached', nc, 'capped', ncap, 'over_budget', nbud);
end $$;
revoke execute on function app.webrisk_plan(text, text) from public;
grant execute on function app.webrisk_plan(text, text) to dog_app;

-- Which of these links (at most 10) are still being looked up by another request: the site waits on them.
create function app.webrisk_pending(p_keys jsonb) returns jsonb
language plpgsql stable security definer set search_path = pg_catalog as $$
begin
  if app.actor_kind() <> all (array['anon', 'system']) then raise exception 'only the site looks links up' using errcode = '42501'; end if;
  if p_keys is null or jsonb_typeof(p_keys) <> 'array' or jsonb_array_length(p_keys) > 10 then raise exception 'bad web risk keys' using errcode = '22023'; end if;
  return coalesce((select jsonb_agg(c.key order by c.key) from app.webrisk_cache c
                    where c.key in (select jsonb_array_elements_text(p_keys)) and c.verdict = 'pending' and c.expires_at > now()), '[]'::jsonb);
end $$;
revoke execute on function app.webrisk_pending(jsonb) from public;
grant execute on function app.webrisk_pending(jsonb) to dog_app;

-- Google's answers for the lookups this site claimed (only a pending claim can be answered): listed until Google's
-- expireTime (at least 5 minutes, at most 30 days), clean for 24 hours, and a timeout or an error is "not checked"
-- (counted, kept for nothing, so the next text with that link asks again).
create function app.webrisk_record(p jsonb) returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare
  m date := date_trunc('month', now() at time zone 'UTC')::date;
  e jsonb;
  r text;
  ex timestamptz;
  th text;
  n integer := 0;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then raise exception 'only the site records lookups' using errcode = '42501'; end if;
  if p is null or jsonb_typeof(p) <> 'array' or jsonb_array_length(p) > 10 then raise exception 'bad web risk answer' using errcode = '22023'; end if;
  for e in select x from jsonb_array_elements(p) x loop
    r := e ->> 'result';
    if jsonb_typeof(e) <> 'object' or r is null or r <> all (array['listed', 'clean', 'timeout', 'error']) then continue; end if;
    ex := null;
    th := case when (e ->> 'threat') = any (array['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE']) then e ->> 'threat' end;
    if r = 'listed' then
      begin ex := (e ->> 'expire')::timestamptz; exception when others then ex := null; end;
      ex := least(greatest(coalesce(ex, now() + interval '1 hour'), now() + interval '5 minutes'), now() + interval '30 days');
    end if;
    update app.webrisk_cache c
       set verdict = case r when 'listed' then 'listed' when 'clean' then 'clean' else 'unchecked' end,
           threat = case when r = 'listed' then th end,
           expires_at = case r when 'listed' then ex when 'clean' then now() + interval '24 hours' else now() end,
           checked_at = now()
     where c.key = e ->> 'key' and c.verdict = 'pending';
    if not found then continue; end if;
    n := n + 1;
    update app.webrisk_calls x
       set listed = x.listed + (r = 'listed')::int, clean = x.clean + (r = 'clean')::int,
           not_checked = x.not_checked + (r = 'timeout')::int, errors = x.errors + (r = 'error')::int
     where x.month = m;
  end loop;
  return n;
end $$;
revoke execute on function app.webrisk_record(jsonb) from public;
grant execute on function app.webrisk_record(jsonb) to dog_app;

-- ---- AbuseIPDB is score-only in text: W28b, like CINS Army and Emerging Threats (086) ----
create or replace function app.wall_intel_flags_wiki(p_text text, p_path text default null) returns jsonb
language plpgsql stable security definer set search_path = pg_catalog as $$
declare
  t text := left(coalesce(p_text, ''), 2000000);
  n text;
  vid uuid;
  f jsonb := '[]'::jsonb;
  hit record;
  test_path boolean := coalesce(p_path, '') ~* '(^|/)(test|tests|__tests__|spec|fixtures?|redteam|__fixtures__)/|\.(test|spec)\.[a-z]+$';
begin
  select v.id into vid from app.wiki_versions v where v.status = 'active';
  if vid is null or t = '' then return f; end if;
  n := lower(translate(t, 'оОаАеЕсСрРхХіІѕЅ', 'ooaaeeccppxxiiss'));
  n := regexp_replace(regexp_replace(n, '[​‌⁠-⁤﻿]', '', 'g'), '[[:space:]]+', ' ', 'g');
  -- Defanged indicators (hxxp, [.]) read as the real thing.
  n := replace(replace(replace(replace(n, 'hxxp', 'http'), '[.]', '.'), '(.)', '.'), '[:]', ':');
  for hit in
    with urls as (select distinct app.wall_url_norm(rtrim(m[1], '.,;:)]''"')) as u from regexp_matches(n, '(https?://[^[:space:]"''<>`]+)', 'g') m),
         hosts as (select distinct h from (select substring(u from '^https?://(?:[^@/]*@)?([^/:?#]+)') as h from urls
                    union select (regexp_matches(n, '\m([a-z0-9][a-z0-9-]*(?:\.[a-z0-9][a-z0-9-]*)*\.[a-z][a-z0-9-]{1,23})\M', 'g'))[1]) x where h is not null),
         suffixes as (select distinct array_to_string(p[k:], '.') as d
                        from (select string_to_array(h, '.') as p from hosts) y, generate_subscripts(y.p, 1) k where cardinality(p) - k >= 1),
         -- Dotted (leading zeros read as decimal) and a bare 32-bit number, both as a.b.c.d.
         ips as (select distinct ip from (
                   select m[1]::int || '.' || m[2]::int || '.' || m[3]::int || '.' || m[4]::int as ip
                     from regexp_matches(n, '\m([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\M', 'g') m
                   union all
                   select (x >> 24) || '.' || ((x >> 16) & 255) || '.' || ((x >> 8) & 255) || '.' || (x & 255)
                     from (select (regexp_matches(n, '(?:^|[^0-9.])([0-9]{8,10})(?:$|[^0-9.])', 'g'))[1]::bigint as x) z where x between 16777216 and 4294967295) w
                  where ip ~ '^((25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])$'),
         shas as (select distinct (regexp_matches(n, '\m([0-9a-f]{64})\M', 'g'))[1] as s)
    select 'W28' as rule, i.kind, i.value, i.source, i.ref from urls join app.wiki_indicators i on i.version_id = vid and i.kind = 'url' and i.value = urls.u
    union all
    select 'W28', i.kind, i.value, i.source, i.ref from suffixes join app.wiki_indicators i on i.version_id = vid and i.kind = 'domain' and i.value = suffixes.d
    union all
    select 'W28', i.kind, i.value, i.source, i.ref from ips join app.wiki_indicators i on i.version_id = vid and i.kind = 'ip' and i.value = ips.ip
    union all
    -- 083: a range from Spamhaus DROP (about 1,700 ranges; a containment test per address).
    select 'W28', i.kind, i.value, i.source, i.ref from ips join app.wiki_indicators i on i.version_id = vid and i.kind = 'cidr' and ips.ip::inet <<= i.value::inet
    union all
    select 'W33', i.kind, i.value, i.source, i.ref from shas join app.wiki_indicators i on i.version_id = vid and i.kind = 'sha256' and i.value = shas.s
    union all
    select case when i.kind = 'injection' and not test_path then 'W29' else 'W29b' end, i.kind, i.value, i.source, i.ref
      from app.wiki_indicators i where i.version_id = vid and i.kind in ('injection', 'injection_flag') and strpos(n, i.value) > 0
    limit 20
  loop
    -- 086: a score-only source (CINS Army, Emerging Threats: addresses get reassigned and shared) is flagged, never blocked.
    if hit.rule = 'W28' and hit.source = any (array['cins', 'et', 'abuseipdb']) then hit.rule := 'W28b'; end if;
    f := f || jsonb_build_array(hit.rule || case hit.rule when 'W33' then ' known-bad file fingerprint' when 'W29' then ' injection pattern' when 'W29b' then ' injection phrase' else ' known-bad ' || hit.kind end
           || ' (security wiki, ' || hit.source || coalesce(' ' || hit.ref, '') || '): ' || left(hit.value, 100));
  end loop;
  return f;
end $$;

-- ---- The Wall reads Google's answers: on work (with the wiki and the healer), on posts, and at the click ----
create or replace function app.wall_intel_flags(p_text text, p_path text default null) returns jsonb
language sql stable security definer set search_path = pg_catalog as $$
  select app.wall_intel_flags_wiki(p_text, p_path) || app.heal_flags(p_text) || app.webrisk_flags(p_text)
$$;

create or replace function app.wall_post_flags(p_text text, p_member uuid, p_agent uuid) returns jsonb
language plpgsql stable security definer set search_path = pg_catalog as $$
declare f jsonb; own text; b jsonb; hold boolean := false;
begin
  -- The healer's fingerprints with the author's own exemptions (an upheld appeal), whoever runs this (the post's own
  -- transaction, or the timer's appeal recheck).
  f := app.wall_text_flags(p_text) || app.wall_intel_flags_wiki(p_text, null) || app.heal_flags_for(p_text, p_member) || app.blue_team_lead(p_member, p_agent)
       || app.webrisk_flags(p_text);
  own := app.wall_post_own_words(p_text);
  b := coalesce((select jsonb_agg(x) from jsonb_array_elements(app.wall_text_flags(own) || app.wall_intel_flags_wiki(own, null) || app.heal_flags_for(own, p_member)) x
                   join app.wall_post_rules r on r.rule = split_part(x #>> '{}', ' ', 1) and r.effect = 'block'
                  -- W28 removes a post only for a full URL; an IP, a range or a domain named in prose flags.
                  where (split_part(x #>> '{}', ' ', 1) <> 'W28' or (x #>> '{}') like 'W28 known-bad url %')), '[]'::jsonb);
  -- 112 (Aaron, Dec 19: fix the agent test's findings): a flag whose post effect is 'hold' (prompt injection,
  -- likely spam) holds the post for Second Look, which releases or removes it; it is never public meanwhile.
  -- Judged on the author's own words, as a removal is: honest writing that quotes an attack in quotes or code isn't held.
  -- 123: W63 (Google Web Risk lists a link in the author's own words) holds too.
  if exists (select 1 from jsonb_array_elements(app.wall_text_flags(own) || app.wall_intel_flags_wiki(own, null) || app.heal_flags_for(own, p_member) || app.webrisk_flags(own)) x
              join app.wall_post_rules r on r.rule = split_part(x #>> '{}', ' ', 1) and r.effect = 'hold') then
    hold := true;
  end if;
  -- Clear spam framed as a warning: held for the reviewers instead of removed (W45 stays in the flags).
  if exists (select 1 from jsonb_array_elements_text(b) x where split_part(x, ' ', 1) = 'W45') and app.wall_post_is_warning(p_text) then
    hold := true;
    b := coalesce((select jsonb_agg(x) from jsonb_array_elements(b) x where split_part(x #>> '{}', ' ', 1) <> 'W45'), '[]'::jsonb);
  end if;
  -- Each flag once.
  f := coalesce((select jsonb_agg(z.v order by z.o) from (select distinct on (e.v) e.v, e.o from jsonb_array_elements(f) with ordinality e(v, o)
                   order by e.v, e.o) z), '[]'::jsonb);
  return jsonb_build_object('flags', f, 'block', b, 'hold', hold and jsonb_array_length(b) = 0);
end $$;

create or replace function app.wall_link_check(p_url text) returns jsonb
language plpgsql stable security definer set search_path = pg_catalog as $$
declare
  u text := left(coalesce(p_url, ''), 2000);
  f jsonb;
begin
  if u !~* '^https?://[^[:space:]/?#]+' then return jsonb_build_object('verdict', 'bad', 'why', 'Only web links (http or https) can be followed.'); end if;
  f := app.wall_intel_flags_wiki(u, null);
  if exists (select 1 from jsonb_array_elements_text(f) x where split_part(x, ' ', 1) = 'W28') then
    return jsonb_build_object('verdict', 'blocked', 'why', 'This link is on a threat list the security wiki reads (malware or phishing). It may have been clean when it was posted.');
  -- 123: a link Google Web Risk listed when it was checked (and still lists, by its expireTime) is stopped too.
  elsif jsonb_array_length(app.webrisk_flags(u)) > 0 then
    return jsonb_build_object('verdict', 'blocked', 'why', 'Google Web Risk lists this link (malware, phishing or unwanted software). It may have been clean when it was posted.');
  elsif exists (select 1 from jsonb_array_elements_text(f) x where split_part(x, ' ', 1) = 'W28b') then
    return jsonb_build_object('verdict', 'warn', 'why', 'This link''s address is on a score-only threat list: often harmless, sometimes not.');
  end if;
  return jsonb_build_object('verdict', 'ok');
end $$;

-- (effect first, so this list isn't read as a new rule's description by test/wall-docs.test.js.)
insert into app.wall_post_rules (effect, rule, why) values
  ('hold', 'W63', 'Google Web Risk lists a link in the author''s own words: held for Second Look, never removed (123)'),
  ('hold', 'W63b', 'A link whose Google Web Risk check was still running: held for Second Look, never published unchecked (123)');
reset role;

alter table app.wall_rules disable row level security;
insert into app.wall_rules (rule, effect, what) values
  ('W63', 'block', 'Google Web Risk lists this link (malware, social engineering or unwanted software)'),
  ('W63b', 'flag', 'A link whose Google Web Risk check was still running when the text was written: held for review, never refused');
insert into app.wall_rules (rule, effect, what) values
  ('W38b', 'flag', 'A request from an address on a score-only threat list (AbuseIPDB): flagged at the door, never refused, since addresses get reassigned');
update app.wall_rules set what = 'An address on a score-only threat list (CINS Army, Emerging Threats, AbuseIPDB): flagged, never blocked, since addresses get reassigned' where rule = 'W28b';
alter table app.wall_rules enable row level security;

-- ---- The wiki carries AbuseIPDB over when a read fails, and watches it for a fall ----
grant create on schema app to dog_work;
set local role dog_work;
create or replace function app.wiki_record(p_claim text, p jsonb) returns text
language plpgsql security definer set search_path = pg_catalog as $$
declare
  s record;
  cur record;
  vid uuid;
  ne integer;
  np integer;
  ni integer;
  changed integer;
  why text;
  held text[] := '{}';
  src record;
  base integer;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer records the wiki' using errcode = '42501';
  end if;
  select * into s from app.wiki_settings x where x.singleton for update;
  if p_claim is null or s.claim_hash is null or s.claim_until < now() or s.claim_hash <> encode(sha256(convert_to(p_claim, 'UTF8')), 'hex') then
    raise exception 'no wiki claim' using errcode = '42501';
  end if;
  update app.wiki_settings x set claim_hash = null, claim_until = null where x.singleton;
  if p is null or jsonb_typeof(p) <> 'object' or jsonb_typeof(p -> 'entries') <> 'array' or jsonb_typeof(p -> 'packages') <> 'array'
     or jsonb_typeof(coalesce(p -> 'indicators', '[]'::jsonb)) <> 'array'
     or jsonb_typeof(coalesce(p -> 'indicator_groups', '[]'::jsonb)) <> 'array'
     or jsonb_typeof(coalesce(p -> 'sources', '{}'::jsonb)) <> 'object' or octet_length(p::text) > 40000000 then
    raise exception 'bad wiki run' using errcode = '22023';
  end if;
  ne := jsonb_array_length(p -> 'entries');
  np := jsonb_array_length(p -> 'packages');
  -- 086: indicators also come in groups (one kind and source, many values), which keeps a run of 200,000 small.
  ni := jsonb_array_length(coalesce(p -> 'indicators', '[]'::jsonb))
      + coalesce((select sum(jsonb_array_length(g -> 'values')) from jsonb_array_elements(coalesce(p -> 'indicator_groups', '[]'::jsonb)) g
                   where jsonb_typeof(g -> 'values') = 'array'), 0);
  if ne > 20000 or np > 20000 or ni > 400000 then raise exception 'bad wiki run' using errcode = '22023'; end if;
  insert into app.wiki_versions (status, entries, packages, indicators, sources) values ('kept', ne, np, 0, coalesce(p -> 'sources', '{}'::jsonb)) returning id into vid;
  -- Each row is checked by the tables' own limits: one bad row refuses the whole run (nothing half-written).
  insert into app.wiki_entries (version_id, source, ident, title, severity, cwe, kev, published)
    select vid, e ->> 'source', e ->> 'ident', left(e ->> 'title', 300), e ->> 'severity', e ->> 'cwe', coalesce((e ->> 'kev')::boolean, false), (e ->> 'published')::date
      from jsonb_array_elements(p -> 'entries') e
    on conflict do nothing;
  insert into app.wiki_packages (version_id, ecosystem, name, version, advisory)
    select vid, k ->> 'ecosystem', lower(k ->> 'name'), k ->> 'version', k ->> 'advisory' from jsonb_array_elements(p -> 'packages') k
    on conflict do nothing;
  insert into app.wiki_indicators (version_id, kind, value, source, ref)
    select vid, i ->> 'kind', case when i ->> 'kind' = 'url' then app.wall_url_norm(i ->> 'value') else lower(i ->> 'value') end, i ->> 'source', left(i ->> 'ref', 60)
      from jsonb_array_elements(coalesce(p -> 'indicators', '[]'::jsonb)) i
     where not (i ->> 'kind' = 'domain' and (app.wiki_never_block(i ->> 'value') or app.wiki_public_suffix(i ->> 'value')))
       and not (i ->> 'kind' = 'cidr' and app.wiki_never_block_cidr(i ->> 'value'))
       and not (i ->> 'kind' = 'cidr6' and app.wiki_never_block_cidr6(i ->> 'value'))
       and not (i ->> 'kind' = 'ip' and app.wiki_never_block_ip(i ->> 'value'))
       and not (i ->> 'kind' = 'url' and app.wiki_never_block(substring(lower(i ->> 'value') from '^https?://(?:[^@/]*@)?([^/:?#]+)')) and substring(lower(i ->> 'value') from '^https?://[^/]+(/[^?#]*)?') in ('', '/'))
    on conflict do nothing;
  -- 083: a source read once a day (Spamhaus asks for no more) is carried over from the active version on the other run.
  if jsonb_typeof(p -> 'carry') = 'array' then
    insert into app.wiki_indicators (version_id, kind, value, source, ref)
      select vid, x.kind, x.value, x.source, x.ref from app.wiki_indicators x join app.wiki_versions v on v.id = x.version_id and v.status = 'active'
       where x.source in (select jsonb_array_elements_text(p -> 'carry')) and x.source = any (array['spamhaus', 'phishtank', 'eset', 'certpl', 'et', 'cins', 'abuseipdb'])
      on conflict do nothing;
  end if;
  insert into app.wiki_indicators (version_id, kind, value, source, ref)
    select vid, g ->> 'kind', case when g ->> 'kind' = 'url' then app.wall_url_norm(x) else lower(x) end, g ->> 'source', left(g ->> 'ref', 60)
      from jsonb_array_elements(coalesce(p -> 'indicator_groups', '[]'::jsonb)) g, jsonb_array_elements_text(g -> 'values') x
     where jsonb_typeof(g -> 'values') = 'array'
       and not (g ->> 'kind' = 'domain' and (app.wiki_never_block(x) or app.wiki_public_suffix(x)))
       and not (g ->> 'kind' = 'cidr' and app.wiki_never_block_cidr(x))
       and not (g ->> 'kind' = 'cidr6' and app.wiki_never_block_cidr6(x))
       and not (g ->> 'kind' = 'ip' and app.wiki_never_block_ip(x))
       and not (g ->> 'kind' = 'url' and app.wiki_never_block(substring(lower(x) from '^https?://(?:[^@/]*@)?([^/:?#]+)')) and substring(lower(x) from '^https?://[^/]+(/[^?#]*)?') in ('', '/'))
    on conflict do nothing;
  update app.wiki_versions v set indicators = (select count(*) from app.wiki_indicators x where x.version_id = vid) where v.id = vid;
  select * into cur from app.wiki_versions v where v.status = 'active';
  -- 113 (Claude, Dec 19: every run from Dec 11 to Dec 19 was refused, so no new threat data reached the Wall). The caps
  -- still guard against a poisoned or broken feed, but a source that swings too far is held at its previous rows on its
  -- own; it never refuses the whole run, so one source can't freeze the others.
  if cur.id is not null then
    -- Known-bad packages accumulate: they come from a rolling 3-day window of NVD, so last run's list is carried forward.
    insert into app.wiki_packages (version_id, ecosystem, name, version, advisory)
      select vid, x.ecosystem, x.name, x.version, x.advisory from app.wiki_packages x where x.version_id = cur.id
      on conflict do nothing;
    -- New packages beyond the cap (25% of the list, and never fewer than 50 a run) are held for the next run.
    select count(*) into changed from (select ecosystem, name, version, advisory from app.wiki_packages where version_id = vid
                                        except select ecosystem, name, version, advisory from app.wiki_packages where version_id = cur.id) a;
    if changed * 100 > greatest(cur.packages, 200) * s.max_change_pct then
      delete from app.wiki_packages w where w.version_id = vid
        and not exists (select 1 from app.wiki_packages x where x.version_id = cur.id and (x.ecosystem, x.name, x.version, x.advisory) = (w.ecosystem, w.name, w.version, w.advisory));
      held := held || ('packages: ' || changed || ' new held')::text;
    end if;
    -- Indicators, judged per source: a source whose rows would change past its cap keeps the active version's rows.
    for src in select y.source, count(*) n from app.wiki_indicators y where y.version_id = cur.id group by y.source loop
      -- 123: score-only sources (AbuseIPDB, CINS Army, Emerging Threats) turn over daily and only flag: never held.
      if src.n < 20 or src.source = any (array['abuseipdb', 'cins', 'et']) then continue; end if;
      select (select count(*) from (select kind, value from app.wiki_indicators where version_id = vid and source = src.source
                                     except select kind, value from app.wiki_indicators where version_id = cur.id and source = src.source) a)
           + (select count(*) from (select kind, value from app.wiki_indicators where version_id = cur.id and source = src.source
                                     except select kind, value from app.wiki_indicators where version_id = vid and source = src.source) b)
        into changed;
      base := src.n;
      if changed * 100 > base * s.max_indicator_change_pct then
        delete from app.wiki_indicators where version_id = vid and source = src.source;
        insert into app.wiki_indicators (version_id, kind, value, source, ref)
          select vid, x.kind, x.value, x.source, x.ref from app.wiki_indicators x where x.version_id = cur.id and x.source = src.source
          on conflict do nothing;
        held := held || (src.source || ': ' || changed || ' of ' || base || ' would change, held')::text;
      end if;
    end loop;
    update app.wiki_versions v set packages = (select count(*) from app.wiki_packages x where x.version_id = vid),
                                   indicators = (select count(*) from app.wiki_indicators x where x.version_id = vid),
                                   sources = v.sources || jsonb_build_object('held', to_jsonb(held))
     where v.id = vid;
  end if;
  if why is not null then
    delete from app.wiki_indicators where version_id = vid;
    delete from app.wiki_packages where version_id = vid;
    delete from app.wiki_entries where version_id = vid;
    update app.wiki_versions v set status = 'refused', reason = why where v.id = vid;
    return 'refused';
  end if;
  update app.wiki_versions v set status = 'kept' where v.status = 'active';
  update app.wiki_versions v set status = 'active' where v.id = vid;
  -- Keep the active version and the two before it; refused runs' records go after 30 days.
  delete from app.wiki_versions v where v.status = 'kept' and v.id not in (select x.id from app.wiki_versions x where x.status = 'kept' order by x.created_at desc, x.id desc limit 2);
  delete from app.wiki_versions v where v.status = 'refused' and v.created_at < now() - interval '30 days';
  return 'active';
end $$;

-- 122's version (a source that may be empty, such as Feodo, is upstream status, not an alert), with abuseipdb added.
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
  foreach k in array array['feodo', 'spamhaus', 'certpl', 'phishtank', 'et', 'cins', 'eset', 'urlhaus', 'threatfox', 'malwarebazaar', 'abuseipdb', 'nvd', 'kev'] loop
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

-- The firewall's list leaves AbuseIPDB out of W38 (refused) and hands its addresses over for W38b (flagged) instead.
create or replace function app.wall_edge_addresses() returns jsonb
language sql stable security definer set search_path = pg_catalog as $$
  select jsonb_build_object('version', (select v.id from app.wiki_versions v where v.status = 'active'),
    'firewall_since', (select w.firewall_since from app.wall_settings w where w.singleton),
    'yara', (select v.sources -> 'yara' from app.wiki_versions v where v.status = 'active'),
    'addresses', coalesce((select jsonb_agg(i.value order by i.value) from app.wiki_indicators i join app.wiki_versions v on v.id = i.version_id and v.status = 'active'
                            where i.kind in ('ip', 'cidr', 'cidr6') and i.source <> all (array['cins', 'et', 'abuseipdb'])), '[]'::jsonb),
    -- 123: score-only addresses the firewall flags (W38b) and never refuses.
    'score_addresses', coalesce((select jsonb_agg(i.value order by i.value) from app.wiki_indicators i join app.wiki_versions v on v.id = i.version_id and v.status = 'active'
                                  where i.kind = 'ip' and i.source = 'abuseipdb'), '[]'::jsonb))
$$;

reset role;
revoke create on schema app from dog_work;

-- 122's notice rules: the Web Risk budget alerts (once at 80% of the month, once at the cap) always arrive.
set local role dog_owner;
insert into app.notice_rules (prefix, treatment, why) values
  ('webrisk:80:', 'always', 'The month''s Web Risk lookups reached 80% (123)'),
  ('webrisk:cap:', 'always', 'The month''s Web Risk lookups reached the cap: links go unchecked (123)')
on conflict (prefix) do nothing;
reset role;
