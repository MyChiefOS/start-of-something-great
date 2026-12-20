-- 117 The healer learns without waiting for a person (Aaron, Dec 20: "the healer should look at threats that could
-- impact any of those areas and it should develop fixes that will be automatically applied to protect the system. The
-- same applies to threat data and vector data from other agents and systems that are part of the system"; the design is
-- harness/ACTIVE-DEFENSE.md, approved Dec 19). Until now every incident needed a person (a Wall block a person
-- confirmed, a security removal, an upheld dispute, a finding a person confirmed) or a decoy, and the live healer had
-- learnt nothing. Five automatic sources, each needing TWO independent signals, never one model's word alone, and at
-- least one of them deterministic or a sandbox reproduction:
--   auto_second_look  Second Look rejected the item, and a deterministic rule matched it;
--   auto_pen_test     the pen tester reproduced it in the sandbox (102), and a deterministic rule, Second Look's reject
--                     or the CSO's containment agrees;
--   auto_malware      a malware engine matched a file (YARA, W42; ClamAV, W46), and a second engine (W33, W42, W46,
--                     W47), media review, Second Look's reject, the CSO's containment or a reproduction agrees;
--   auto_cso          the CSO contained it (115), and a deterministic rule matched it;
--   auto_threat_feed  a threat-feed indicator from the security wiki matched (W25, W28, W29, W33), and a rule outside the
--                     feeds, Second Look's reject, the CSO's containment or a reproduction agrees.
-- A deterministic rule is one of the Wall's blocking rules or likely spam (W45b), on a post read in the author's own
-- words (not in a quote or code). Never the healer's own W52, W52b or W62 (threat memory: the healer would confirm
-- itself), never the injection classifier by example (W60) or the intent-drift heuristic (W61), never the AI classifier
-- (W48), the blue team lead (W50) or a request-level rule. One automatic incident per item, none while another incident
-- stands on it, and never on an administrator's content.
--
-- What they fingerprint (the independent review of Dec 20, finding 1): only what a signal itself flagged: the sentences
-- that tripped a deterministic rule, the URLs and hosts a threat feed lists, the file hashes a feed or a malware engine
-- matched. Never the whole text, never a link that merely sits beside the attack.
-- What the fingerprints do: they HOLD (W52b), never refuse or remove. A post that matches is held unpublished for Second
-- Look (112's hold); work that matches goes to the reviewers (the Wall's decision is "hold"); what was already up is
-- returned for review (096's sweep), and work still waiting is left where it is. Each passes 096's gate (golden set,
-- 30 days of honest content, the attack's variants, cost) and 30 minutes of shadow, and ends 7 days after it takes
-- effect; another automatic incident never extends it. A hold is never proposed as a permanent rule (heal_export) and
-- never enters threat memory (W62). A person's later confirmation of the same span turns it into a refusal (W52) for
-- 90 days, as a person's incident always did.
-- Undo (finding 2): when a hold ends (expired, rolled back or retracted) what it returned is restored, and a post the
-- Wall held with W52b is released when that fingerprint was the only reason left. A later Second Look clear, a person's
-- approve, keep or restore, a false-positive verdict, a cleared appeal or the work passing retracts the incident.
-- Bounded (finding 4): intake reads events after its own watermark (at most an hour of them, 500 items, 10 seconds a
-- tick), and skips an item it already judged unless a newer event arrived; retraction reads only incidents whose
-- fingerprints are in force or ended within 7 days, by kind and ref.
-- Kept apart (finding 5): an automatic incident never lowers anyone's trust (heal_trusted), makes content dishonest for
-- the gate (heal_honest), counts toward a tightening (heal_tighten), or grades the reviewers (101's heal_confirmed).
-- The healer reads only the columns it needs of what the other layers decided.

reset role;
alter table app.wall_rules disable row level security;
insert into app.wall_rules (rule, effect, what) values
  ('W52b', 'flag', 'Matches a fingerprint from an automatic two-signal incident (the healer): held for review, never refused');
alter table app.wall_rules enable row level security;

set local role dog_owner;
-- (effect first, so this list isn't read as a new rule's description by test/wall-docs.test.js.)
insert into app.wall_post_rules (effect, rule, why) values
  ('hold', 'W52b', 'A fingerprint from an automatic two-signal incident (the healer): held for Second Look (117)');

alter table app.heal_incidents drop constraint heal_incidents_source_check;
alter table app.heal_incidents add constraint heal_incidents_source_check
  check (source = any (array['wall_confirmed', 'post_removed', 'dispute_upheld', 'check_reversed', 'decoy', 'invariant', 'person_confirmed',
                             'auto_second_look', 'auto_pen_test', 'auto_malware', 'auto_cso', 'auto_threat_feed']));
create index heal_incidents_ref on app.heal_incidents (ref);
-- What an enforced fingerprint does: block (W52: refuse new content, remove a post) or hold (W52b: hold for review).
alter table app.heal_fingerprints add column effect text not null default 'block' check (effect = any (array['block', 'hold']));
create index heal_fingerprints_incident on app.heal_fingerprints (incident_id);
alter table app.heal_log drop constraint heal_log_kind_check;
alter table app.heal_log add constraint heal_log_kind_check
  check (kind = any (array['incident', 'retract', 'failed', 'refused', 'held', 'shadow', 'active', 'rollback', 'expired', 'sweep', 'restore', 'tighten',
                           'tighten_refused', 'tighten_end', 'appeal', 'exempt', 'pause', 'resume', 'release', 'evidence', 'confirmed']));
-- Intake's watermark (events after it are read; the first ticks catch up on the last 7 days an hour at a time) and the
-- items it has already judged (judged again only when a newer event arrives; kept 8 days).
alter table app.heal_settings add column auto_at timestamptz not null default now() - interval '7 days';
create table app.heal_auto_checks (
  id uuid primary key default app.uuid_v7(),
  kind text not null check (kind = any (array['post', 'task', 'submission', 'dispute', 'evidence'])),
  ref uuid not null,
  checked_at timestamptz not null default now(),
  unique (kind, ref)
);
create index heal_auto_checks_at on app.heal_auto_checks (checked_at);
alter table app.heal_auto_checks enable row level security;
alter table app.heal_auto_checks force row level security;
create policy heal_auto_checks_heal on app.heal_auto_checks for all to dog_heal using (true) with check (true);
grant select, insert, update, delete on app.heal_auto_checks to dog_heal;
-- The events intake reads, by time.
create index sl_items_rejected on app.sl_items (decided_at) where decision = 'reject';
create index cso_items_contained on app.cso_items (decided_at) where verdict = 'contain';
create index cso_items_ref on app.cso_items (kind, ref);
create index sec_pen_runs_reproduced on app.sec_pen_runs (created_at) where outcome = 'reproduced';

-- What the healer reads, column by column: what the other layers decided (never an item's copy, a finding's words or the
-- CSO's notes), dispute evidence's words (an item it may fingerprint), the post rules and the Wall's held posts.
alter policy sl_items_heal on app.sl_items using (kind = 'heal_appeal' or decided_at is not null);
revoke select on app.sl_items from dog_heal;
grant select (id, kind, ref, decision, decided_at) on app.sl_items to dog_heal;
create policy cso_items_heal on app.cso_items for select to dog_heal using (verdict is not null);
grant select (kind, ref, verdict, decided_at) on app.cso_items to dog_heal;
create policy sec_pen_runs_heal on app.sec_pen_runs for select to dog_heal using (true);
grant select (item_kind, item_ref, outcome, created_at) on app.sec_pen_runs to dog_heal;
create policy sec_findings_heal on app.sec_findings for select to dog_heal using (true);
grant select (component, item_kind, item_ref) on app.sec_findings to dog_heal;
create policy work_dispute_evidence_heal_select on app.work_dispute_evidence for select to dog_heal using (true);
grant select (id, member_id, note) on app.work_dispute_evidence to dog_heal;
create policy wall_post_rules_heal on app.wall_post_rules for select to dog_heal using (true);
grant select on app.wall_post_rules to dog_heal;
create policy wall_post_held_heal on app.wall_post_held for select to dog_heal using (true);
grant select (post_id, decided_at) on app.wall_post_held to dog_heal;
grant execute on function app.wall_post_own_words(text), app.wall_intel_flags_wiki(text, text), app.wall_post_flags(text, uuid, uuid),
  app.wall_post_held_decide(uuid, text) to dog_heal;

-- Threat memory (103) keeps only fingerprints that refuse: a hold is never remembered (W62 would let the healer confirm
-- itself), and a hold a person confirms is remembered once it blocks.
create or replace function app.threat_on_fingerprint() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
declare s record; m uuid; k integer; fp uuid; inc record;
begin
  select * into s from app.filter_settings x where x.singleton;
  if new.status = any (array['rolled_back', 'retracted', 'expired']) or new.effect = 'hold' then
    delete from app.threat_memory tm where tm.fingerprint_id = new.id;
  elsif new.status = 'active' and new.kind = 'text' and coalesce(s.memory_on, false)
        and not exists (select 1 from app.threat_memory tm where tm.fingerprint_id = new.id) then
    select count(*) into k from app.filter_char_features(new.value);
    if k >= 1 then
      insert into app.threat_memory (kind, space, source, label, fingerprint_id, features) values ('threat', 'char', 'fingerprint', new.code, new.id, least(k, 1000))
        returning id into m;
      insert into app.threat_memory_features (memory_id, h) select m, h from app.filter_char_features(new.value) h;
      -- The cap: the oldest remembered attacks go first.
      delete from app.threat_memory tm where tm.id in (select x.id from app.threat_memory x where x.source = 'fingerprint'
        order by x.created_at desc offset s.memory_max);
    end if;
  end if;
  if coalesce(s.graph_on, false) and new.status = 'active' and new.effect = 'block' then
    begin
      fp := app.threat_node('fingerprint', 'fp:' || new.code, null, null);
      select i.ref_kind, i.ref into inc from app.heal_incidents i where i.id = new.incident_id;
      if inc.ref is not null then perform app.threat_link(fp, app.threat_node('item', inc.ref_kind || ':' || inc.ref, null, null), 'confirmed'); end if;
    exception when others then null; -- the incident may be unreadable to the owner role; the fingerprint node stays
    end;
  end if;
  return null;
end $$;
drop trigger threat_on_fingerprint on app.heal_fingerprints;
create trigger threat_on_fingerprint after insert or update of status, effect on app.heal_fingerprints for each row execute function app.threat_on_fingerprint();
reset role;

grant create on schema app to dog_heal;
set local role dog_heal;

-- A fingerprint's effect follows the incident it serves: an automatic incident's holds, anything else blocks. A hold
-- ends 7 days after it takes effect, and once in force it is never extended (finding 1): another automatic incident on
-- the same span can't keep it alive.
create function app.heal_fp_effect() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
declare src text;
begin
  if new.incident_id is not null and (tg_op = 'INSERT' or new.incident_id is distinct from old.incident_id) then
    select i.source into src from app.heal_incidents i where i.id = new.incident_id;
    if src is not null then new.effect := case when starts_with(src, 'auto_') then 'hold' else 'block' end; end if;
  end if;
  if new.effect = 'hold' then
    if tg_op = 'UPDATE' and old.status = 'active' and new.status = 'active' and new.expires_at > old.expires_at then new.expires_at := old.expires_at; end if;
    if new.expires_at > now() + interval '7 days' then new.expires_at := now() + interval '7 days'; end if;
  end if;
  return new;
end $$;

-- One item's author (an agent's owner for an agent's item), whether that is an administrator, its text, and its
-- author's own words (a post without its quotes and code, 099).
create function app.heal_item(p_kind text, p_ref uuid) returns jsonb
language plpgsql stable security definer set search_path = pg_catalog as $$
declare mem uuid; ag uuid; txt text;
begin
  if p_kind = 'post' then
    select p.author_id, p.agent_id, p.body into mem, ag, txt from app.posts p where p.id = p_ref;
  elsif p_kind = 'submission' then
    select s.worker_member, s.worker_agent into mem, ag from app.work_submissions s where s.id = p_ref;
    txt := app.heal_decision_text('submission', p_ref);
  elsif p_kind = 'task' then
    select w.poster_member, w.poster_agent into mem, ag from app.work_tasks w where w.id = p_ref;
    txt := app.heal_decision_text('task', p_ref);
  elsif p_kind = 'dispute' then
    select d.member_id, d.reason into mem, txt from app.work_disputes d where d.id = p_ref;
  elsif p_kind = 'evidence' then
    select e.member_id, e.note into mem, txt from app.work_dispute_evidence e where e.id = p_ref;
  end if;
  if ag is not null and mem is null then mem := (select g.owner_id from app.agents g where g.id = ag); end if;
  return jsonb_build_object('member', mem, 'agent', ag, 'text', coalesce(txt, ''),
    'own', case when p_kind = 'post' then app.wall_post_own_words(coalesce(txt, '')) else coalesce(txt, '') end,
    'admin', exists (select 1 from app.members m where m.is_admin and (m.id = mem or m.id = (select g.owner_id from app.agents g where g.id = ag))));
end $$;

-- The deterministic rules that matched an item: the Wall's blocking rules and likely spam (W45b), on a post in its
-- author's own words, on work as the Wall recorded them (a pull request's files with its submission).
create function app.heal_det_rules(p_kind text, p_ref uuid, p_own text) returns text[]
language sql stable security definer set search_path = pg_catalog as $$
  with sig as (
    select w.rule from app.wall_rules w where w.effect = 'block'
    union select r.rule from app.wall_post_rules r where r.effect = 'hold'),
  hit as (
    select split_part(g, ' ', 1) as rule
      from jsonb_array_elements_text(case when p_kind = 'post' then app.wall_text_flags(p_own) || app.wall_intel_flags_wiki(p_own, null) else '[]'::jsonb end) g
    union
    select split_part(g, ' ', 1) from app.wall_decisions d, jsonb_array_elements_text(d.flags) g
     where p_kind <> 'post' and d.ref = p_ref
       and d.kind = any (case when p_kind = 'submission' then array['submission', 'pr_files'] else array[p_kind] end))
  select coalesce(array_agg(h.rule order by h.rule), '{}') from hit h
   where h.rule in (select s.rule from sig s)
     and h.rule <> all (array['W34', 'W36', 'W37', 'W38', 'W48', 'W50', 'W52', 'W52b', 'W60', 'W61', 'W62'])
$$;

-- The other layers that judged an item an attack: Second Look's reject, the CSO's containment, the pen tester's
-- reproduction, media review's finding.
create function app.heal_layers(p_kind text, p_ref uuid) returns text[]
language sql stable security definer set search_path = pg_catalog as $$
  select array_remove(array[
    case when exists (select 1 from app.sl_items i where i.kind = p_kind and i.ref = p_ref and i.decision = 'reject' and i.decided_at is not null) then 'second_look' end,
    case when exists (select 1 from app.cso_items c where c.kind = any (k.ks) and c.ref = p_ref and c.verdict = 'contain') then 'cso' end,
    case when exists (select 1 from app.sec_pen_runs r where r.item_kind = any (k.ks) and r.item_ref = p_ref and r.outcome = 'reproduced') then 'pen_tester' end,
    case when exists (select 1 from app.sec_findings f where f.component = 'media_review' and f.item_kind = any (k.ks) and f.item_ref = p_ref) then 'media_review' end], null)
  from (select case when p_kind = 'submission' then array['submission', 'pr_files'] else array[p_kind] end as ks) k
$$;

-- What an automatic incident fingerprints (finding 1): only what a signal flagged. The sentences of the author's own
-- words that trip a deterministic text rule (not a feed's address or hash, which are taken as such); the URLs a threat
-- feed lists (or whose domain it lists) and the hosts it lists; the hashes a feed lists, and an uploaded file's own hash
-- when a malware engine matched it. Never the whole text, never a link that merely sits beside the attack.
create function app.heal_auto_spans(p_kind text, p_ref uuid, p_own text, p_det text[]) returns jsonb
language plpgsql stable security definer set search_path = pg_catalog as $$
declare low text := app.heal_fold(p_own); out jsonb := '[]'::jsonb; sent text; v text; x text; h text; sig text[];
begin
  sig := array(select r from unnest(p_det) r where r <> all (array['W25', 'W28', 'W33']));
  if cardinality(sig) > 0 then
    for sent in select s from regexp_split_to_table(left(low, 6000), '[.!?;\n]+ ') s limit 60 loop
      if exists (select 1 from jsonb_array_elements_text(app.wall_text_flags(sent) || app.wall_intel_flags_wiki(sent, null)) g where split_part(g, ' ', 1) = any (sig)) then
        v := left(regexp_replace(sent, '[^a-z0-9]+', '', 'g'), 200);
        if char_length(v) >= 24 then out := out || jsonb_build_array(jsonb_build_object('kind', 'text', 'value', v)); end if;
      end if;
    end loop;
  end if;
  foreach x in array app.heal_urls(low) loop
    if exists (select 1 from jsonb_array_elements_text(app.wall_intel_flags_wiki(x, null)) g where split_part(g, ' ', 1) = 'W28') then
      out := out || jsonb_build_array(jsonb_build_object('kind', 'url', 'value', x));
    end if;
    h := substring(x from '^https?://(?:[^@/]*@)?([^/:?#]+)');
    if app.heal_valid_host(h) and exists (select 1 from jsonb_array_elements_text(app.wall_intel_flags_wiki(h, null)) g where split_part(g, ' ', 1) = 'W28') then
      out := out || jsonb_build_array(jsonb_build_object('kind', 'host', 'value', h));
    end if;
  end loop;
  foreach x in array app.heal_shas(low) loop
    if exists (select 1 from jsonb_array_elements_text(app.wall_intel_flags_wiki(x, null)) g where split_part(g, ' ', 1) = 'W33') then
      out := out || jsonb_build_array(jsonb_build_object('kind', 'sha256', 'value', x));
    end if;
  end loop;
  if p_kind = 'submission' and p_det && array['W42', 'W46', 'W47'] then
    select s.artifact_sha256 into x from app.work_submissions s where s.id = p_ref and s.artifact_kind = 'file';
    if x is not null then out := out || jsonb_build_array(jsonb_build_object('kind', 'sha256', 'value', x)); end if;
  end if;
  return coalesce((select jsonb_agg(jsonb_build_object('kind', e ->> 'kind', 'value', e ->> 'value', 'label', app.heal_label(e ->> 'kind', e ->> 'value')))
                   from (select distinct on (e ->> 'kind', e ->> 'value') e from jsonb_array_elements(out) e limit 12) z), '[]'::jsonb);
end $$;

-- The automatic sources. Events after the watermark, an hour's window at a time (5 minutes of overlap for late commits),
-- oldest first, at most 500 items and 10 seconds a tick; an item already judged is judged again only when a newer event
-- arrived. Each becomes an incident only when two independent signals agree.
create function app.heal_auto_intake() returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare
  c record; it jsonb; det text[]; lay text[]; src text; rule text; iid uuid; n integer := 0; k integer; total integer := 0;
  t0 timestamptz := clock_timestamp(); w timestamptz; lo timestamptz; hi timestamptz; last timestamptz; stopped boolean := false;
  wiki constant text[] := array['W25', 'W28', 'W29', 'W33'];
  engines constant text[] := array['W33', 'W42', 'W46', 'W47'];
begin
  delete from app.heal_auto_checks x where x.checked_at < now() - interval '8 days';
  select s.auto_at into w from app.heal_settings s;
  w := greatest(w, now() - interval '7 days');
  -- Window by window (an hour at most each) until now, 500 items or 10 seconds.
  loop
    lo := w - interval '5 minutes';
    hi := least(now(), w + interval '1 hour');
    k := 0; last := null;
    for c in select z.kind, z.ref, max(z.at) as at from (
               select i.kind, i.ref, i.decided_at as at from app.sl_items i where i.decision = 'reject' and i.decided_at > lo and i.decided_at <= hi
               union all
               select r.item_kind, r.item_ref, r.created_at from app.sec_pen_runs r where r.outcome = 'reproduced' and r.created_at > lo and r.created_at <= hi
               union all
               select x.kind, x.ref, x.decided_at from app.cso_items x where x.verdict = 'contain' and x.decided_at > lo and x.decided_at <= hi
               union all
               select d.kind, d.ref, d.created_at from app.wall_decisions d
                where d.created_at > lo and d.created_at <= hi
                  and exists (select 1 from jsonb_array_elements_text(d.flags) g where split_part(g, ' ', 1) = any (wiki || engines))) y
               cross join lateral (select case when y.kind = 'pr_files' then 'submission' else y.kind end as kind, y.ref, y.at) z
              where z.kind = any (array['post', 'task', 'submission', 'dispute', 'evidence'])
              group by z.kind, z.ref
             having not exists (select 1 from app.heal_auto_checks k2 where k2.kind = z.kind and k2.ref = z.ref and k2.checked_at >= max(z.at))
              order by max(z.at) limit 500 - total loop
      if clock_timestamp() - t0 > interval '10 seconds' then stopped := true; exit; end if;
      k := k + 1; total := total + 1; last := c.at;
      insert into app.heal_auto_checks (kind, ref, checked_at) values (c.kind, c.ref, greatest(now(), c.at))
        on conflict (kind, ref) do update set checked_at = excluded.checked_at;
      continue when exists (select 1 from app.heal_incidents h where h.source_key = 'auto:' || c.kind || ':' || c.ref)
                 or exists (select 1 from app.heal_incidents h where h.ref = c.ref and h.processed <> 'retracted');
      it := app.heal_item(c.kind, c.ref);
      continue when (it ->> 'admin')::boolean;
      det := app.heal_det_rules(c.kind, c.ref, it ->> 'own');
      lay := app.heal_layers(c.kind, c.ref);
      src := null; rule := null;
      if 'second_look' = any (lay) and cardinality(det) > 0 then
        src := 'auto_second_look'; rule := det[1];
      elsif 'pen_tester' = any (lay) and (cardinality(det) > 0 or lay && array['second_look', 'cso']) then
        src := 'auto_pen_test'; rule := coalesce(det[1], 'pen_tester');
      elsif det && array['W42', 'W46'] and ((select count(*) from unnest(det) x where x = any (engines)) >= 2 or lay && array['media_review', 'second_look', 'cso', 'pen_tester']) then
        src := 'auto_malware'; rule := (select min(x) from unnest(det) x where x in ('W42', 'W46'));
      elsif 'cso' = any (lay) and cardinality(det) > 0 then
        src := 'auto_cso'; rule := det[1];
      elsif det && wiki and (exists (select 1 from unnest(det) x where x <> all (wiki)) or lay && array['second_look', 'cso', 'pen_tester']) then
        src := 'auto_threat_feed'; rule := (select min(x) from unnest(det) x where x = any (wiki));
      end if;
      continue when src is null;
      iid := app.heal_incident(src, 'auto:' || c.kind || ':' || c.ref, case when c.kind in ('post', 'submission', 'task') then c.kind else 'decision' end,
                               c.ref, (it ->> 'member')::uuid, (it ->> 'agent')::uuid, rule, app.heal_auto_spans(c.kind, c.ref, it ->> 'own', det));
      if iid is not null then
        perform app.heal_log_add('evidence', iid, jsonb_build_object('source', src, 'rules', to_jsonb(det), 'layers', to_jsonb(lay)));
        n := n + 1;
      end if;
    end loop;
    -- The watermark: to the window's end when every item in it was judged, else to the last one judged.
    if stopped or total >= 500 then
      w := coalesce(last, w);
      exit;
    end if;
    w := hi;
    exit when hi >= now();
  end loop;
  update app.heal_settings s set auto_at = w;
  return n;
end $$;

-- An automatic incident is taken back by a later contrary verdict on its own item (by kind and ref): a false-positive
-- verdict or a cleared appeal on the Wall's decision, Second Look's clear, a person's approve, keep or restore of the
-- post, or the work passing. Only incidents whose fingerprints are in force or ended within 7 days are read, at most
-- 200 and 5 seconds a tick.
create function app.heal_auto_retract() returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare i record; f record; n integer := 0; t0 timestamptz := clock_timestamp();
begin
  for i in select x.id, x.source, x.ref, x.ref_kind, x.created_at, split_part(x.source_key, ':', 2) as k from app.heal_incidents x
            where x.id in (select y.incident_id from app.heal_fingerprints y
                            where y.effect = 'hold' and (y.status = any (array['held', 'shadow', 'active']) or y.ended_at > now() - interval '7 days'))
              and starts_with(x.source, 'auto_') and x.processed <> 'retracted' and x.ref is not null
            order by x.created_at limit 200 loop
    exit when clock_timestamp() - t0 > interval '5 seconds';
    continue when not (
      exists (select 1 from app.wall_decisions d join app.wall_reviews w on w.decision_id = d.id
               where d.kind = any (case when i.k = 'submission' then array['submission', 'pr_files'] else array[i.k] end) and d.ref = i.ref and w.verdict = 'false_positive')
      or exists (select 1 from app.wall_decisions d join app.wall_appeals a on a.decision_id = d.id
                  where d.kind = any (case when i.k = 'submission' then array['submission', 'pr_files'] else array[i.k] end) and d.ref = i.ref and a.status = 'cleared')
      or exists (select 1 from app.sl_items s where s.kind = i.k and s.ref = i.ref and s.decision = 'clear' and s.decided_at > i.created_at)
      or (i.k = 'post' and exists (select 1 from app.review_decisions r where r.post_id = i.ref
                                     and r.decision = any (array['approve', 'keep', 'restore']) and r.created_at > i.created_at))
      or (i.k = 'submission' and exists (select 1 from app.work_submissions w where w.id = i.ref and w.status = 'passed' and w.decided_at > i.created_at)));
    update app.heal_incidents x set processed = 'retracted', retracted_at = now() where x.id = i.id;
    for f in select * from app.heal_fingerprints y where y.incident_id = i.id loop
      if f.status in ('held', 'shadow', 'active') then
        perform app.heal_rollback(f.id, 'Its automatic incident was retracted (a later verdict cleared the item).', 'retracted');
      elsif f.status = 'expired' then
        update app.heal_fingerprints y set status = 'retracted', reason = 'Its automatic incident was retracted after the hold ended.' where y.id = f.id;
      end if;
      perform app.heal_hold_release(f.id);
    end loop;
    perform app.heal_log_add('retract', i.id, jsonb_build_object('source', i.source));
    n := n + 1;
  end loop;
  return n;
end $$;
-- When a hold has ended (expired, rolled back or retracted; finding 2): what it returned is restored (096's restore keeps
-- an item another fingerprint still holds), and a post the Wall held with this W52b is released when nothing holds it
-- now: the Wall's own reading finds no hold or removal, and the CSO didn't contain it. Second Look's own path does the
-- release (app.wall_post_held_decide, 099).
create function app.heal_hold_release(p_fp uuid) returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare f record; n integer := 0; p record; r jsonb;
begin
  select * into f from app.heal_fingerprints x where x.id = p_fp;
  if f.id is null or f.effect <> 'hold' or f.status = any (array['held', 'shadow', 'active']) then return 0; end if;
  n := app.heal_restore(p_fp, null);
  for p in select h.post_id, x.body, x.author_id, x.agent_id from app.wall_post_held h join app.posts x on x.id = h.post_id and x.status = 'waiting'
            where h.decided_at is null
              and exists (select 1 from jsonb_array_elements_text((select d.flags from app.wall_decisions d where d.kind = 'post' and d.ref = h.post_id
                                                                   order by d.created_at desc, d.id desc limit 1)) g
                           where starts_with(g, 'W52b healer fingerprint ' || f.code))
              and not exists (select 1 from app.cso_items c where c.kind = 'post' and c.ref = h.post_id and c.verdict = 'contain') loop
    r := app.wall_post_flags(p.body, p.author_id, p.agent_id);
    continue when jsonb_array_length(r -> 'block') > 0 or coalesce((r ->> 'hold')::boolean, false);
    if app.wall_post_held_decide(p.post_id, 'clear') then n := n + 1; end if;
  end loop;
  if n > 0 then perform app.heal_log_add('restore', p_fp, jsonb_build_object('code', f.code, 'items', n, 'hold_ended', f.status)); end if;
  return n;
end $$;

-- The holds that ended in the last 7 days with something still to put back, at most 50 a tick.
create function app.heal_holds_ended() returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare f record; n integer := 0;
begin
  for f in select x.id, x.code from app.heal_fingerprints x
            where x.effect = 'hold' and x.status = any (array['expired', 'rolled_back', 'retracted']) and x.ended_at > now() - interval '7 days'
              and (exists (select 1 from app.heal_sweeps s where s.fingerprint_id = x.id and s.status = 'swept')
                   or exists (select 1 from app.wall_post_held h join app.wall_decisions d on d.kind = 'post' and d.ref = h.post_id
                               cross join lateral jsonb_array_elements_text(d.flags) g
                               where h.decided_at is null and starts_with(g, 'W52b healer fingerprint ' || x.code)))
            order by x.ended_at limit 50 loop
    n := n + app.heal_hold_release(f.id);
  end loop;
  return n;
end $$;

-- A person's later incident on the same span confirms a hold: it now serves that incident and blocks (the trigger), for
-- 90 days as any person-confirmed fingerprint does.
create function app.heal_upgrade_holds() returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare r record; n integer := 0;
begin
  for r in select distinct on (f.id) f.id, f.code, i.id as iid, i.source from app.heal_fingerprints f
             join app.heal_incidents cur on cur.id = f.incident_id
             join app.heal_incidents i on i.processed = 'done' and not starts_with(i.source, 'auto_') and i.source <> all (array['decoy', 'invariant'])
                                       and i.created_at > cur.created_at
             cross join lateral jsonb_array_elements(i.spans) e
            where f.effect = 'hold' and f.status = any (array['held', 'shadow', 'active']) and e ->> 'kind' = f.kind and e ->> 'value' = f.value
            order by f.id, i.created_at desc loop
    update app.heal_fingerprints x set incident_id = r.iid, effect = 'block',
      expires_at = case when x.status = 'active' then greatest(x.expires_at, now() + interval '90 days') else x.expires_at end
      where x.id = r.id;
    perform app.heal_log_add('confirmed', r.id, jsonb_build_object('code', r.code, 'source', r.source));
    n := n + 1;
  end loop;
  return n;
end $$;

-- The Wall's reader (096): a hold fingerprint is W52b (held for review), a block fingerprint W52 (refused).
create or replace function app.heal_flags(p_text text) returns jsonb
language plpgsql stable security definer set search_path = pg_catalog as $$
declare low text; n text; u text[]; h text[]; sh text[]; f jsonb := '[]'::jsonb; r record; me uuid := app.current_member();
begin
  if coalesce(p_text, '') = '' or (select s.paused from app.heal_settings s)
     or not exists (select 1 from app.heal_fingerprints x where x.status = 'active') then return f; end if;
  low := app.heal_fold(p_text);
  n := regexp_replace(low, '[^a-z0-9]+', '', 'g');
  u := app.heal_urls(low); h := app.heal_hosts(low); sh := app.heal_shas(low);
  for r in select x.code, x.effect from app.heal_fingerprints x where x.status = 'active' and app.heal_hit(x.kind, x.value, n, u, h, sh)
             and not exists (select 1 from app.heal_exemptions e where e.fingerprint_id = x.id and e.member_id = me)
           order by x.effect, x.code limit 5 loop
    f := f || jsonb_build_array(case when r.effect = 'hold'
      then 'W52b healer fingerprint ' || r.code || ' (from an automatic two-signal incident: held for review)'
      else 'W52 healer fingerprint ' || r.code || ' (from a confirmed attack; appeal: POST /api/work/heal/appeal)' end);
  end loop;
  return f;
end $$;

-- The same for a named member's exemptions (099), for the Wall's post checks and their recheck.
create or replace function app.heal_flags_for(p_text text, p_member uuid) returns jsonb
language plpgsql stable security definer set search_path = pg_catalog as $$
declare low text; n text; u text[]; h text[]; sh text[]; f jsonb := '[]'::jsonb; r record;
begin
  if coalesce(p_text, '') = '' or (select s.paused from app.heal_settings s)
     or not exists (select 1 from app.heal_fingerprints x where x.status = 'active') then return f; end if;
  low := app.heal_fold(p_text);
  n := regexp_replace(low, '[^a-z0-9]+', '', 'g');
  u := app.heal_urls(low); h := app.heal_hosts(low); sh := app.heal_shas(low);
  for r in select x.code, x.effect from app.heal_fingerprints x where x.status = 'active' and app.heal_hit(x.kind, x.value, n, u, h, sh)
             and not exists (select 1 from app.heal_exemptions e where e.fingerprint_id = x.id and e.member_id = p_member)
           order by x.effect, x.code limit 5 loop
    f := f || jsonb_build_array(case when r.effect = 'hold'
      then 'W52b healer fingerprint ' || r.code || ' (from an automatic two-signal incident: held for review)'
      else 'W52 healer fingerprint ' || r.code || ' (from a confirmed attack; appeal: POST /api/work/heal/appeal)' end);
  end loop;
  return f;
end $$;

-- The post gate (096): only a block fingerprint refuses a post; a hold lets the Wall hold it (112).
create or replace function app.heal_post_gate() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
declare c text;
begin
  if exists (select 1 from app.members m where m.id = new.author_id and m.is_admin) then return new; end if;
  select substring(g from '^W52 healer fingerprint (HF-[0-9a-f]{8})') into c from jsonb_array_elements_text(app.heal_flags(new.body)) g
   where starts_with(g, 'W52 ') limit 1;
  if c is not null then
    raise exception 'heal_refused' using errcode = 'P0001',
      hint = 'Refused: this matches healer fingerprint ' || c || ', taken from a confirmed attack. If this is a mistake, appeal with POST /api/work/heal/appeal {"fingerprint": "' || c || '", "reason": "..."}.';
  end if;
  return new;
end $$;

-- A refused post, noted for the health watch (096): block fingerprints only (a hold refuses nothing).
create or replace function app.heal_refusal_note(p_body text) returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare me uuid := app.current_member(); low text; n text; k integer;
begin
  if me is null then return 0; end if;
  low := app.heal_fold(p_body); n := regexp_replace(low, '[^a-z0-9]+', '', 'g');
  insert into app.heal_refusals (fingerprint_id, kind, member_id, agent_id)
    select x.id, 'post', me, app.current_agent() from app.heal_fingerprints x
     where x.status = 'active' and x.effect = 'block' and app.heal_hit(x.kind, x.value, n, app.heal_urls(low), app.heal_hosts(low), app.heal_shas(low))
       and not exists (select 1 from app.heal_exemptions e where e.fingerprint_id = x.id and e.member_id = me)
       and not exists (select 1 from app.heal_refusals r where r.fingerprint_id = x.id and r.member_id = me and r.created_at > now() - interval '10 minutes');
  get diagnostics k = row_count;
  return k;
end $$;

-- Sweep-back (096), unchanged but for one thing: a hold fingerprint leaves waiting work where it is (the Wall holds new
-- matches for the reviewers); it still returns live posts for review and holds passed work's pending points.
create or replace function app.heal_sweep(p_fp uuid) returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare f record; r record; n integer := 0; st text; swept boolean; pr record;
begin
  select * into f from app.heal_fingerprints x where x.id = p_fp;
  for r in select * from app.heal_matches(f.kind, f.value, now() - interval '30 days') loop
    continue when exists (select 1 from app.heal_sweeps s where s.fingerprint_id = p_fp and s.kind = r.kind and s.ref = r.ref);
    continue when r.member_id is not null and exists (select 1 from app.members m where m.id = r.member_id and m.is_admin);
    continue when exists (select 1 from app.heal_exemptions e where e.fingerprint_id = p_fp and e.member_id = r.member_id);
    select y.prior_status, y.prior_final_at into pr from app.heal_sweeps y where y.kind = r.kind and y.ref = r.ref and y.status = 'swept' limit 1;
    if pr.prior_status is not null then
      insert into app.heal_sweeps (fingerprint_id, kind, ref, member_id, agent_id, prior_status, prior_final_at)
        values (p_fp, r.kind, r.ref, r.member_id, r.agent_id, pr.prior_status, pr.prior_final_at) on conflict do nothing;
      continue;
    end if;
    swept := false;
    if r.kind = 'post' and exists (select 1 from app.posts p where p.id = r.ref and p.status = 'live') then
      insert into app.heal_sweeps (fingerprint_id, kind, ref, member_id, agent_id, prior_status) values (p_fp, 'post', r.ref, r.member_id, r.agent_id, 'live');
      update app.posts p set status = 'waiting' where p.id = r.ref;
      if not exists (select 1 from app.review_flags x where x.post_id = r.ref and x.source = 'classifier' and x.classifier = 'heal' and x.resolved_at is null) then
        insert into app.review_flags (post_id, source, classifier, score) values (r.ref, 'classifier', 'heal', 1);
      end if;
      swept := true;
    elsif r.kind = 'submission' then
      select s.status into st from app.work_submissions s where s.id = r.ref;
      if st = 'passed' and exists (select 1 from app.work_points x where x.submission_id = r.ref and x.status = 'pending') then
        insert into app.heal_sweeps (fingerprint_id, kind, ref, member_id, agent_id, prior_status, prior_final_at)
          values (p_fp, 'submission', r.ref, r.member_id, r.agent_id, 'passed', (select x.final_at from app.work_points x where x.submission_id = r.ref and x.status = 'pending'));
        update app.work_points x set final_at = now() + interval '100 years' where x.submission_id = r.ref and x.status = 'pending';
        swept := true;
      elsif st in ('waiting', 'review') and f.effect = 'block' then
        insert into app.heal_sweeps (fingerprint_id, kind, ref, member_id, agent_id, prior_status) values (p_fp, 'submission', r.ref, r.member_id, r.agent_id, st);
        update app.work_submissions s set status = 'failed', decided_by = 'wall', decided_at = now(),
          reason = left('Returned by the healer: it matches ' || f.code || ' from a confirmed attack. Appeal: POST /api/work/heal/appeal.', 300) where s.id = r.ref;
        swept := true;
      end if;
    end if;
    if swept then
      n := n + 1;
      if r.member_id is not null then
        perform app.notify(r.member_id, 'alert', case when r.agent_id is not null then 'Your agent''s ' else 'Your ' end || r.kind || ' was returned for review',
          'It matches ' || f.code || case when f.effect = 'hold' then ', taken from an attack two of our checks agreed on.' else ', taken from a confirmed attack.' end
          || ' Nothing was deleted. If this is a mistake, appeal: POST /api/work/heal/appeal with that code.',
          '/account', r.kind, r.ref, 'heal:sweep:' || p_fp || ':' || r.ref);
      end if;
    end if;
  end loop;
  if n > 0 then perform app.heal_log_add('sweep', p_fp, jsonb_build_object('code', f.code, 'items', n)); end if;
  return n;
end $$;

-- The proposals' reader (096): only block fingerprints become proposed rules; a hold is temporary by design.
create or replace function app.heal_export(p_n integer) returns jsonb
language plpgsql stable security definer set search_path = pg_catalog as $$
begin
  if current_setting('role') is distinct from 'dog_ghsync' then
    raise exception 'only the GitHub facts function reads this (dog_ghsync)' using errcode = '42501';
  end if;
  -- Read only: a fingerprint is marked proposed (app.heal_export_mark) after its pull request opens, so a failed run retries.
  return (select coalesce(jsonb_agg(jsonb_build_object('id', p.iid, 'source', p.source, 'rule_area', p.rule_area, 'code', p.code, 'label', p.label)), '[]'::jsonb)
    from (select f.code, f.label, i.id as iid, i.source, i.rule_area from app.heal_fingerprints f join app.heal_incidents i on i.id = f.incident_id
           where f.status = 'active' and f.effect = 'block' and f.kind = 'text' and f.exported_at is null order by f.activated_at limit least(greatest(coalesce(p_n, 1), 1), 20)) p);
end $$;

-- Reviewer learning (101) reads only a person's confirmation: an automatic incident never grades the reviewers.
create or replace function app.heal_confirmed(p_kind text, p_ref uuid) returns boolean
language sql stable security definer set search_path = pg_catalog as $$
  select exists (select 1 from app.heal_incidents i where i.ref_kind = p_kind and i.ref = p_ref and i.processed <> 'retracted'
                    and not starts_with(i.source, 'auto_'))
$$;

-- Kept apart (finding 5): an automatic incident never costs an account its trust, never makes its other content count as
-- dishonest at the gate, never ties accounts together for a rollback, and never counts toward a tightening. Only a
-- person's confirmation (and a decoy) does, as before.
create or replace function app.heal_trusted(p_member uuid) returns boolean
language sql stable security definer set search_path = pg_catalog as $$
  select coalesce((select m.is_admin or (m.trust_level >= 2 and m.status = 'active' and m.created_at < now() - interval '30 days'
                          and not exists (select 1 from app.heal_incidents i where p_member in (i.member_id, i.owner_id) and i.processed <> 'retracted'
                                            and not starts_with(i.source, 'auto_')))
                   from app.members m where m.id = p_member), false)
$$;

create or replace function app.heal_honest(p_kind text, p_ref uuid, p_member uuid) returns boolean
language sql stable security definer set search_path = pg_catalog as $$
  select not exists (select 1 from app.heal_incidents i where i.ref = p_ref and i.processed <> 'retracted')
     and (p_member is null or not exists (select 1 from app.heal_incidents i where p_member in (i.member_id, i.owner_id) and i.processed <> 'retracted'
                                            and i.source <> 'invariant' and not starts_with(i.source, 'auto_')))
     and case p_kind
    when 'post' then exists (select 1 from app.posts p where p.id = p_ref and p.status = 'live')
         and not exists (select 1 from app.review_flags f where f.post_id = p_ref and (f.resolved_at is null or f.decision = 'remove'))
    when 'submission' then exists (select 1 from app.work_submissions s where s.id = p_ref and s.status = 'passed')
         and not exists (select 1 from app.work_disputes d where d.submission_id = p_ref and d.status in ('open', 'upheld'))  -- under dispute isn't settled
    when 'task' then exists (select 1 from app.work_tasks t where t.id = p_ref and t.status <> 'removed')
    else false end
$$;

create or replace function app.heal_scope_members(p_kind text, p_value text) returns setof uuid
language sql stable security definer set search_path = pg_catalog as $$
  select m.id from app.members m where p_kind = 'owner_tree' and p_value ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' and m.id = p_value::uuid
  union
  select coalesce(m.member_id, g.owner_id) from app.jevs_marks m left join app.agents g on g.id = m.agent_id
   where p_kind = 'network' and m.kind = 'net' and m.key_hash = p_value and m.created_at > now() - interval '1 day'
     and coalesce(m.member_id, g.owner_id) is not null
  union
  select i.owner_id from app.heal_incidents i where p_kind = 'rule_area' and i.rule_area = p_value and i.processed <> 'retracted'
     and i.created_at > now() - interval '24 hours' and i.owner_id is not null and not starts_with(i.source, 'auto_')
$$;

create or replace function app.heal_related(p_fp uuid) returns setof uuid
language sql stable security definer set search_path = pg_catalog as $$
  with i as (select x.* from app.heal_incidents x join app.heal_fingerprints f on f.incident_id = x.id where f.id = p_fp)
  select i.member_id from i where i.member_id is not null
  union select i.owner_id from i where i.owner_id is not null
  union select app.heal_scope_members('network', i.net) from i where i.net is not null
  union select y.owner_id from app.heal_incidents y, i where y.rule_area = i.rule_area and y.created_at > now() - interval '7 days' and y.owner_id is not null
                                                         and not starts_with(y.source, 'auto_')
  union select y.member_id from app.heal_incidents y, i where y.rule_area = i.rule_area and y.created_at > now() - interval '7 days' and y.member_id is not null
                                                          and not starts_with(y.source, 'auto_')
$$;

-- 096's tightening, counting only incidents a person confirmed.
create or replace function app.heal_tighten() returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare g record; t record; aff integer; hon integer; adm boolean; n integer := 0; mx integer := (select s.max_honest_in_scope from app.heal_settings s);
begin
  for t in update app.heal_tightenings x set status = 'ended', ended_at = now() where x.status = 'active' and x.expires_at <= now() returning x.* loop
    perform app.heal_log_add('tighten_end', t.id, jsonb_build_object('scope', t.scope_kind, 'value', t.scope_value));
  end loop;
  for g in select k, v, count(*)::int as c, max(created_at) as last from (
             select 'owner_tree' as k, i.owner_id::text as v, i.created_at from app.heal_incidents i where i.owner_id is not null and i.created_at > now() - interval '24 hours' and i.processed <> 'retracted' and i.source <> 'invariant' and not starts_with(i.source, 'auto_')
             union all select 'network', i.net, i.created_at from app.heal_incidents i where i.net is not null and i.created_at > now() - interval '24 hours' and i.processed <> 'retracted' and i.source <> 'invariant' and not starts_with(i.source, 'auto_')
             union all select 'rule_area', i.rule_area, i.created_at from app.heal_incidents i where i.created_at > now() - interval '24 hours' and i.processed <> 'retracted' and i.source <> 'invariant' and not starts_with(i.source, 'auto_')) z
           group by k, v having count(*) >= 3 loop
    select * into t from app.heal_tightenings x where x.scope_kind = g.k and x.scope_value = g.v and x.status = 'active';
    if t.id is not null then
      if g.last > t.confirmed_at then
        update app.heal_tightenings x set confirmed_at = now(), incidents = g.c,
          expires_at = least(x.starts_at + interval '72 hours', now() + interval '24 hours') where x.id = t.id;
      end if;
      continue;
    end if;
    continue when exists (select 1 from app.heal_tightenings x where x.scope_kind = g.k and x.scope_value = g.v and x.starts_at > now() - interval '24 hours');
    select count(*), count(*) filter (where not exists (select 1 from app.heal_incidents i where m in (i.member_id, i.owner_id) and i.processed <> 'retracted'
                                                         and not starts_with(i.source, 'auto_'))),
           coalesce(bool_or(exists (select 1 from app.members x where x.id = m and x.is_admin)), false)
      into aff, hon, adm from app.heal_scope_members(g.k, g.v) m;
    if adm or hon > mx then
      insert into app.heal_tightenings (scope_kind, scope_value, status, incidents, affected, honest, reason, expires_at, ended_at)
        values (g.k, g.v, 'refused', g.c, aff, hon, case when adm then 'It would touch an administrator.' else 'It would touch ' || hon || ' accounts with no incident (over ' || mx || ').' end, now(), now())
        returning * into t;
      perform app.heal_log_add('tighten_refused', t.id, jsonb_build_object('scope', g.k, 'affected', aff, 'honest', hon));
    else
      insert into app.heal_tightenings (scope_kind, scope_value, status, incidents, affected, honest, expires_at)
        values (g.k, g.v, 'active', g.c, aff, hon, now() + interval '24 hours') returning * into t;
      perform app.heal_log_add('tighten', t.id, jsonb_build_object('scope', g.k, 'incidents', g.c, 'affected', aff));
      perform app.notify(null, 'alert', 'The healer tightened one scope', g.c || ' confirmed incidents in 24 hours on one ' || replace(g.k, '_', ' ')
        || ' (' || aff || ' accounts): half the posting budget, every post sampled, pending points 3 days longer. It ends by itself in 24 hours.',
        '/admin/review', null, null, 'heal:tighten:' || t.id);
      n := n + 1;
    end if;
  end loop;
  return n;
end $$;

-- The timer's entry point (096), with the automatic sources, their retraction, what ended holds put back and a person's
-- confirmation of a hold.
create or replace function app.heal_run() returns jsonb
language plpgsql security definer set search_path = pg_catalog as $$
declare s record; out jsonb := '{}'::jsonb; held integer; heldauto integer;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then raise exception 'only the site''s timer runs the healer' using errcode = '42501'; end if;
  if not pg_try_advisory_xact_lock(7309602) then return jsonb_build_object('skipped', true); end if;
  select * into s from app.heal_settings x for update;
  if s.paused then return jsonb_build_object('paused', true); end if;
  if s.last_run_at > now() - interval '20 seconds' then return jsonb_build_object('skipped', true); end if;
  perform set_config('lock_timeout', '2s', true);
  out := out || jsonb_build_object('corpus', app.heal_corpus_refresh());
  out := out || jsonb_build_object('incidents', app.heal_intake());
  out := out || jsonb_build_object('automatic', app.heal_auto_intake());
  out := out || jsonb_build_object('retracted', app.heal_retract() + app.heal_auto_retract());
  out := out || jsonb_build_object('alerts', app.heal_invariants());
  out := out || jsonb_build_object('fingerprints', app.heal_queue());
  out := out || jsonb_build_object('confirmed', app.heal_upgrade_holds());
  out := out || jsonb_build_object('wall_refusals', app.heal_note_wall(), 'appeals', app.heal_appeals_run(),
                                   'enforced', app.heal_canary(), 'tightened', app.heal_tighten());
  out := out || jsonb_build_object('released', app.heal_holds_ended());
  -- 10: an incident's spans are kept 90 days.
  update app.heal_incidents x set spans = '[]'::jsonb where x.created_at < now() - interval '90 days' and x.spans <> '[]'::jsonb;
  -- The per-account records are kept 90 days too (a sweep still in force stays).
  delete from app.heal_refusals x where x.created_at < now() - interval '90 days';
  delete from app.heal_shadow_hits x where x.created_at < now() - interval '90 days';
  delete from app.heal_sweeps x where x.status = 'restored' and x.restored_at < now() - interval '90 days';
  delete from app.heal_appeals x where x.status in ('upheld', 'kept') and x.decided_at < now() - interval '90 days';
  select count(*), count(*) filter (where x.effect = 'hold') into held, heldauto from app.heal_fingerprints x where x.status = 'held' and x.created_at > now() - interval '1 day';
  if held > 0 then
    perform app.notify(null, 'alert', 'The healer held fingerprints for review', held || ' fingerprint(s) would have matched honest content, so they are held, not enforced ('
                       || (held - heldauto) || ' from attacks a person confirmed, ' || heldauto || ' from automatic two-signal incidents).',
                       '/admin/review', null, null, 'heal:held:' || current_date);
  end if;
  update app.heal_settings x set last_run_at = now(), last_ok_at = now();
  return out;
end $$;

revoke execute on function app.heal_fp_effect(), app.heal_item(text, uuid), app.heal_det_rules(text, uuid, text), app.heal_layers(text, uuid),
  app.heal_auto_spans(text, uuid, text, text[]), app.heal_auto_intake(), app.heal_auto_retract(), app.heal_hold_release(uuid), app.heal_holds_ended(),
  app.heal_upgrade_holds() from public;
-- The trigger is made as dog_owner (who owns the table) and handed back, as 096 does.
grant execute on function app.heal_fp_effect() to dog_owner;
set local role dog_owner;
create trigger heal_fp_effect before insert or update on app.heal_fingerprints for each row execute function app.heal_fp_effect();
set local role dog_heal;
revoke execute on function app.heal_fp_effect() from dog_owner;
reset role;
revoke create on schema app from dog_heal;
