-- 113 The security wiki's update guard holds a swinging source on its own instead of refusing the whole run (Claude,
-- Dec 19, found by the security inventory: every twice-daily run from Dec 11 to Dec 19 was refused, "10 of 31
-- exact-match rows would change (cap 25%)", because known-bad npm packages come from a rolling 3-day window of NVD and
-- always change by more than 25%; so 8 days of NVD, CISA KEV, CERT Polska, CINS, Emerging Threats and YARA Forge data
-- never reached the Wall). Known-bad packages now accumulate, and each source is capped on its own.

reset role;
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
       where x.source in (select jsonb_array_elements_text(p -> 'carry')) and x.source = any (array['spamhaus', 'phishtank', 'eset', 'certpl', 'et', 'cins'])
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
      if src.n < 20 then continue; end if;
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

reset role;
revoke create on schema app from dog_work;
