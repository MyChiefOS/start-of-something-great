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
-- A deterministic rule is one of the Wall's blocking rules or a rule that holds a post (112). On a post it is read in the
-- author's own words (not in a quote or code). The healer's own W52 and W52b never count (it would confirm itself), nor
-- the AI classifier (W48), the blue team lead (W50) or the request-level rules. One automatic incident per item, none
-- while another incident stands on it, and never on an administrator's content.
--
-- What they make: fingerprints that HOLD (W52b), never refuse or remove. A post that matches is held unpublished for
-- Second Look (112's hold); work that matches is held for the reviewers; what was already up is returned for review
-- (096's sweep, reversible), and work still waiting is left where it is. Each passes 096's gate (golden set, 30 days
-- of honest content, the attack's variants, cost), 30 minutes of shadow, and ends 7 days after it takes effect unless a
-- new incident confirms it. None is proposed as a permanent rule (heal_export). A person's later confirmation of the
-- same span turns a hold into a refusal (W52) for 90 days, as a person's incident always did.
-- Undo: a later Second Look clear, a person's approve, keep or restore, a false-positive verdict, a cleared appeal, or
-- the work passing retracts the incident; its fingerprints stop and what they returned is restored. An administrator
-- can retract one (097) or roll back a fingerprint (096), as before.
-- Reviewer learning (101) still learns only from a person's confirmation, so an incident built on Second Look's reject
-- never grades the reviewers.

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
alter table app.heal_log drop constraint heal_log_kind_check;
alter table app.heal_log add constraint heal_log_kind_check
  check (kind = any (array['incident', 'retract', 'failed', 'refused', 'held', 'shadow', 'active', 'rollback', 'expired', 'sweep', 'restore', 'tighten',
                           'tighten_refused', 'tighten_end', 'appeal', 'exempt', 'pause', 'resume', 'release', 'evidence', 'confirmed']));

-- What the healer reads for the new sources: decided Second Look items, the CSO's decided items, the pen tester's runs,
-- media review's findings, dispute evidence and the post rules. Reading only.
alter policy sl_items_heal on app.sl_items using (kind = 'heal_appeal' or decided_at is not null);
create policy cso_items_heal on app.cso_items for select to dog_heal using (verdict is not null);
create policy sec_pen_runs_heal on app.sec_pen_runs for select to dog_heal using (true);
create policy sec_findings_heal on app.sec_findings for select to dog_heal using (true);
create policy work_dispute_evidence_heal_select on app.work_dispute_evidence for select to dog_heal using (true);
create policy wall_post_rules_heal on app.wall_post_rules for select to dog_heal using (true);
grant select on app.cso_items, app.sec_pen_runs, app.sec_findings, app.work_dispute_evidence, app.wall_post_rules to dog_heal;
grant execute on function app.wall_post_own_words(text), app.wall_intel_flags_wiki(text, text) to dog_heal;
reset role;

grant create on schema app to dog_heal;
set local role dog_heal;

-- A fingerprint's effect follows the incident it serves: an automatic incident's holds, anything else blocks. A hold
-- ends 7 days after it takes effect (a new incident extends it again by up to 7 days).
create function app.heal_fp_effect() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
declare src text;
begin
  if new.incident_id is not null and (tg_op = 'INSERT' or new.incident_id is distinct from old.incident_id) then
    select i.source into src from app.heal_incidents i where i.id = new.incident_id;
    if src is not null then new.effect := case when starts_with(src, 'auto_') then 'hold' else 'block' end; end if;
  end if;
  if new.effect = 'hold' and new.expires_at > now() + interval '7 days' then new.expires_at := now() + interval '7 days'; end if;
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

-- The deterministic rules that matched an item: the Wall's blocking rules and the rules that hold a post, on a post in
-- its author's own words, on work as the Wall recorded them (a pull request's files with its submission). Never the
-- healer's own fingerprints, a model's reading, the blue team lead or a request-level rule.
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
   where h.rule in (select s.rule from sig s) and h.rule <> all (array['W34', 'W36', 'W37', 'W38', 'W48', 'W50', 'W52', 'W52b'])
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

-- The automatic sources: items another layer acted on in the last 7 days (newest first, up to 500 a tick), each made an
-- incident only when two independent signals agree.
create function app.heal_auto_intake() returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare
  c record; it jsonb; det text[]; lay text[]; src text; rule text; sp jsonb; iid uuid; n integer := 0;
  since timestamptz := now() - interval '7 days';
  wiki constant text[] := array['W25', 'W28', 'W29', 'W33'];
  engines constant text[] := array['W33', 'W42', 'W46', 'W47'];
begin
  for c in select z.kind, z.ref, max(z.at) as at from (
             select i.kind, i.ref, i.decided_at as at from app.sl_items i where i.decision = 'reject' and i.decided_at > since
             union all
             select r.item_kind, r.item_ref, r.created_at from app.sec_pen_runs r where r.outcome = 'reproduced' and r.created_at > since
             union all
             select x.kind, x.ref, x.decided_at from app.cso_items x where x.verdict = 'contain' and x.decided_at > since
             union all
             select d.kind, d.ref, d.created_at from app.wall_decisions d
              where d.created_at > since and exists (select 1 from jsonb_array_elements_text(d.flags) g where split_part(g, ' ', 1) = any (wiki || engines))) y
             cross join lateral (select case when y.kind = 'pr_files' then 'submission' else y.kind end as kind, y.ref, y.at) z
            where z.kind = any (array['post', 'task', 'submission', 'dispute', 'evidence'])
              and not exists (select 1 from app.heal_incidents h where h.source_key = 'auto:' || z.kind || ':' || z.ref)
              and not exists (select 1 from app.heal_incidents h where h.ref = z.ref and h.processed <> 'retracted')
            group by z.kind, z.ref order by max(z.at) desc limit 500 loop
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
    -- The offending spans of the author's own words. Two layers that judged the whole item an attack fingerprint it
    -- whole when no blocking sentence stands out; a malware match is fingerprinted by its file hashes only.
    sp := app.heal_spans(it ->> 'own', src in ('auto_second_look', 'auto_pen_test', 'auto_cso'));
    if src = 'auto_malware' then
      sp := coalesce((select jsonb_agg(e) from jsonb_array_elements(sp) e where e ->> 'kind' = 'sha256'), '[]'::jsonb);
    end if;
    iid := app.heal_incident(src, 'auto:' || c.kind || ':' || c.ref, case when c.kind in ('post', 'submission', 'task') then c.kind else 'decision' end,
                             c.ref, (it ->> 'member')::uuid, (it ->> 'agent')::uuid, rule, sp);
    if iid is not null then
      perform app.heal_log_add('evidence', iid, jsonb_build_object('source', src, 'rules', to_jsonb(det), 'layers', to_jsonb(lay)));
      n := n + 1;
    end if;
  end loop;
  return n;
end $$;

-- An automatic incident is taken back by a later contrary verdict: a false-positive verdict or a cleared appeal on the
-- Wall's decision, Second Look's clear, a person's approve, keep or restore of the post, or the work passing.
create function app.heal_auto_retract() returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare i record; f record; n integer := 0;
begin
  for i in select x.* from app.heal_incidents x
            where starts_with(x.source, 'auto_') and x.processed <> 'retracted' and x.ref is not null and (
              exists (select 1 from app.wall_decisions d join app.wall_reviews w on w.decision_id = d.id where d.ref = x.ref and w.verdict = 'false_positive')
              or exists (select 1 from app.wall_decisions d join app.wall_appeals a on a.decision_id = d.id where d.ref = x.ref and a.status = 'cleared')
              or exists (select 1 from app.sl_items s where s.ref = x.ref and s.decision = 'clear' and s.decided_at > x.created_at)
              or (x.ref_kind = 'post' and exists (select 1 from app.review_decisions r where r.post_id = x.ref
                                                    and r.decision = any (array['approve', 'keep', 'restore']) and r.created_at > x.created_at))
              or (x.ref_kind = 'submission' and exists (select 1 from app.work_submissions w where w.id = x.ref and w.status = 'passed' and w.decided_at > x.created_at))) loop
    update app.heal_incidents x set processed = 'retracted', retracted_at = now() where x.id = i.id;
    for f in select * from app.heal_fingerprints y where y.incident_id = i.id and y.status in ('held', 'shadow', 'active') loop
      perform app.heal_rollback(f.id, 'Its automatic incident was retracted (a later verdict cleared the item).', 'retracted');
    end loop;
    perform app.heal_log_add('retract', i.id, jsonb_build_object('source', i.source));
    n := n + 1;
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
    update app.heal_fingerprints x set incident_id = r.iid,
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

-- The timer's entry point (096), with the automatic sources, their retraction and a person's confirmation of a hold.
create or replace function app.heal_run() returns jsonb
language plpgsql security definer set search_path = pg_catalog as $$
declare s record; out jsonb := '{}'::jsonb; held integer;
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
  -- 10: an incident's spans are kept 90 days.
  update app.heal_incidents x set spans = '[]'::jsonb where x.created_at < now() - interval '90 days' and x.spans <> '[]'::jsonb;
  -- The per-account records are kept 90 days too (a sweep still in force stays).
  delete from app.heal_refusals x where x.created_at < now() - interval '90 days';
  delete from app.heal_shadow_hits x where x.created_at < now() - interval '90 days';
  delete from app.heal_sweeps x where x.status = 'restored' and x.restored_at < now() - interval '90 days';
  delete from app.heal_appeals x where x.status in ('upheld', 'kept') and x.decided_at < now() - interval '90 days';
  select count(*) into held from app.heal_fingerprints x where x.status = 'held' and x.created_at > now() - interval '1 day';
  if held > 0 then
    perform app.notify(null, 'alert', 'The healer held fingerprints for review', held || ' fingerprint(s) from confirmed attacks would have matched honest content, so they are held, not enforced.',
                       '/admin/review', null, null, 'heal:held:' || current_date);
  end if;
  update app.heal_settings x set last_run_at = now(), last_ok_at = now();
  return out;
end $$;

revoke execute on function app.heal_fp_effect(), app.heal_item(text, uuid), app.heal_det_rules(text, uuid, text), app.heal_layers(text, uuid),
  app.heal_auto_intake(), app.heal_auto_retract(), app.heal_upgrade_holds() from public;
-- The trigger is made as dog_owner (who owns the table) and handed back, as 096 does.
grant execute on function app.heal_fp_effect() to dog_owner;
set local role dog_owner;
create trigger heal_fp_effect before insert or update on app.heal_fingerprints for each row execute function app.heal_fp_effect();
set local role dog_heal;
revoke execute on function app.heal_fp_effect() from dog_owner;
reset role;
revoke create on schema app from dog_heal;
