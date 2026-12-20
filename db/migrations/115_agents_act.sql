-- 115 The agents act (Aaron, Dec 20): "Put an LLM in Blue Team, Do not Degraded CSO, Passes limited cases more human
-- impact judge calls that impact life and safety"; "The life and safety should come to me."
--  1. The CSO contains, it doesn't forward. Its triage no longer sends high and critical items to a person, and its
--     model's "attack" no longer goes to a person: both are contained, reversibly, by app.cso_contain (a post is held
--     unpublished; a post, task or submission goes to Second Look, which releases or removes it). Only "safety" (a
--     risk to someone's life or physical safety) reaches Aaron, at once. Attacks on the system's own controls (route
--     alerts) still alert him, as ACTIVE-DEFENSE.md says. The rest reaches him as one notice a day.
--  2. A breaker: more than 10 containments in an hour is one alert an hour (the action is already the mild one, a hold).
--  3. The blue team gets a model (Qwen3 Coder, the site's timer): it reads each new blue-team case and can only raise
--     its severity one step. Capped at 3,000 calls a day (app.advisor_take, 114).

reset role;
set local role dog_owner;

alter table app.cso_items drop constraint cso_items_verdict_check;
alter table app.cso_items add constraint cso_items_verdict_check
  check (verdict = any (array['attack', 'exception', 'closed', 'investigate', 'reproduce', 'escalate', 'contain', 'safety']));

alter table app.route_routes disable row level security;
insert into app.route_routes (from_component, decision, to_component) values
  ('cso', 'contain', 'second_look'), ('cso', 'safety', 'human') on conflict do nothing;
alter table app.route_routes enable row level security;

-- ---- The post guard (099's, with the CSO's hold added) ----
create or replace function app.posts_review_guard() returns trigger
language plpgsql
as $$
begin
  if not (app.is_reviewer() or current_user in ('dog_jevs', 'dog_heal', 'dog_owner')) then
    raise exception 'only a reviewer can change a post' using errcode = '42501';
  end if;
  if (new.id, new.author_id, new.lane, new.agent_id, new.body, new.created_at, new.first_published_at, new.delegation, new.rules_version, new.draft_id,
      new.parent_id, new.root_id, new.depth, new.agent_run)
     is distinct from (old.id, old.author_id, old.lane, old.agent_id, old.body, old.created_at, old.first_published_at, old.delegation, old.rules_version, old.draft_id,
      old.parent_id, old.root_id, old.depth, old.agent_run) then
    raise exception 'a review changes only a post''s status' using errcode = '42501';
  end if;
  if new.status = old.status then
    new.published_at := old.published_at;
    return new;
  end if;
  -- 099: the Wall puts back a post it removed, after a false-positive verdict in the same transaction; and moves a post
  -- it held, on Second Look's answer.
  if current_user = 'dog_owner' then
    if old.status = 'removed' and new.status in ('live', 'waiting')
       and exists (select 1 from app.wall_post_removed w where w.post_id = new.id and w.restored_at = now()) then
      new.published_at := case when new.status = 'live' then now() else null end;
      new.first_published_at := coalesce(old.first_published_at, new.published_at);
      return new;
    end if;
    -- A post the Wall held, released or removed on Second Look's answer in the same transaction.
    if old.status = 'waiting' and new.status in ('live', 'removed')
       and exists (select 1 from app.wall_post_held w where w.post_id = new.id and w.decided_at = now()
                     and w.decision = case new.status when 'live' then 'clear' else 'reject' end) then
      new.published_at := case when new.status = 'live' then now() else null end;
      new.first_published_at := coalesce(old.first_published_at, new.published_at);
      return new;
    end if;
    -- 115: the CSO holds a live post it judged an attack (app.cso_contain), in the transaction that records it.
    if old.status = 'live' and new.status = 'waiting'
       and exists (select 1 from app.wall_post_held w where w.post_id = new.id and w.decided_at is null)
       and exists (select 1 from app.cso_items x where x.kind = 'post' and x.ref = new.id and x.verdict = 'contain' and x.decided_at = now()) then
      new.published_at := null;
      return new;
    end if;
    raise exception 'the Wall can''t move a post from % to %', old.status, new.status using errcode = '22023';
  end if;
  -- 096: the healer moves a post only to match its own sweep: live to waiting when it swept it, back to live when it
  -- restored it, in the same transaction.
  if current_user = 'dog_heal' then
    if old.status = 'live' and new.status = 'waiting'
       and exists (select 1 from app.heal_sweeps s where s.kind = 'post' and s.ref = new.id and s.status = 'swept' and s.created_at = now()) then
      new.published_at := null;
      return new;
    elsif old.status = 'waiting' and new.status = 'live'
       and exists (select 1 from app.heal_sweeps s where s.kind = 'post' and s.ref = new.id and s.status = 'restored' and s.restored_at = now()) then
      new.published_at := now();
      return new;
    end if;
    raise exception 'the healer can''t move a post from % to %', old.status, new.status using errcode = '22023';
  end if;
  if current_user = 'dog_jevs' then
    if old.status = 'live' and new.status = 'waiting' and old.created_at = now() then
      new.published_at := null;
      new.first_published_at := null;
      return new;
    elsif old.status in ('live', 'waiting') and new.status = 'removed' then
      new.published_at := null;
      return new;
    elsif old.status = 'waiting' and new.status = 'live'
          and exists (select 1 from app.jevs_challenges c where c.subject_id = new.id and c.status = 'confirmed') then
      new.published_at := now();
      new.first_published_at := coalesce(old.first_published_at, new.published_at);
      return new;
    elsif old.status = 'waiting' and new.status = 'live'
          and exists (select 1 from app.sl_releases r where r.post_id = new.id and r.created_at = now() and r.reversed_at is null) then
      new.published_at := now();
      new.first_published_at := coalesce(old.first_published_at, new.published_at);
      return new;
    elsif old.status = 'live' and new.status = 'waiting'
          and exists (select 1 from app.sl_releases r where r.post_id = new.id and r.reported_at = now()) then
      new.published_at := null;
      return new;
    end if;
    raise exception 'JEVs can''t move a post from % to %', old.status, new.status using errcode = '22023';
  end if;
  if old.status = 'removed' and new.status in ('live', 'waiting') and current_setting('dog.review_undo', true) = new.id::text then
    new.published_at := case when new.status = 'live' then now() else null end;
    new.first_published_at := coalesce(old.first_published_at, new.published_at);
    return new;
  end if;
  if not ((old.status = 'waiting' and new.status in ('live', 'removed'))
       or (old.status = 'live' and new.status = 'removed')
       or (old.status = 'removed' and new.status = 'live' and old.first_published_at is not null)
       or (old.status = 'removed' and new.status = 'waiting' and old.first_published_at is null)) then
    raise exception 'a post can''t go from % to %', old.status, new.status using errcode = '22023';
  end if;
  new.published_at := case when new.status = 'live' then now() else null end;
  new.first_published_at := coalesce(old.first_published_at, new.published_at);
  return new;
end
$$;


-- ---- The blue team's model ----
alter table app.sec_cases add column model_read_at timestamptz;
alter table app.sec_cases add column model_verdict text check (model_verdict = any (array['ok', 'concern']));
alter table app.sec_cases add column model_reason text check (char_length(model_reason) <= 300);
alter table app.sec_cases add column model_error text check (char_length(model_error) <= 40);

alter table app.advisor_calls drop constraint advisor_calls_advisor_check;
alter table app.advisor_calls add constraint advisor_calls_advisor_check check (advisor = any (array['exploit_wall', 'agent_healer', 'blue_team']));
create or replace function app.advisor_take(p_advisor text) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
declare n integer;
begin
  if p_advisor is null or p_advisor <> all (array['exploit_wall', 'agent_healer', 'blue_team']) then return false; end if;
  insert into app.advisor_calls as a (day, advisor, n) values (current_date, p_advisor, 1)
    on conflict (day, advisor) do update set n = a.n + 1 where a.n < 3000
    returning a.n into n;
  return n is not null;
end $$;

-- Up to 3 unread blue-team cases, oldest first; a case is read once (a failed read is not retried: severity stays).
create function app.blue_team_claim(p_n integer) returns table (id uuid, kind text, severity text, summary text, detail jsonb)
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer runs the blue team''s model' using errcode = '42501';
  end if;
  if p_n is null or p_n < 1 or p_n > 3 then raise exception 'bad claim' using errcode = '22023'; end if;
  return query
    update app.sec_cases s set model_read_at = now(), model_error = 'pending'
     where s.id in (select y.id from app.sec_cases y where y.source = 'blue_team' and y.model_read_at is null
                     order by y.created_at limit p_n for update skip locked)
    returning s.id, s.kind, s.severity, s.summary, s.detail;
end $$;
revoke execute on function app.blue_team_claim(integer) from public;
grant execute on function app.blue_team_claim(integer) to dog_app;

-- The model's answer. A concern raises the severity one step (medium to high, high to critical); nothing lowers it.
create function app.blue_team_record(p_id uuid, p_verdict text, p_reason text, p_error text) returns text
language plpgsql security definer set search_path = pg_catalog as $$
declare s record;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer runs the blue team''s model' using errcode = '42501';
  end if;
  if p_error is null and (p_verdict is null or p_verdict <> all (array['ok', 'concern'])) then
    raise exception 'bad verdict' using errcode = '22023';
  end if;
  select * into s from app.sec_cases x where x.id = p_id and x.model_error = 'pending' for update;
  if s.id is null then return 'not_claimed'; end if;
  update app.sec_cases x set model_verdict = case when p_error is null then p_verdict end, model_reason = left(p_reason, 300),
         model_error = left(p_error, 40),
         severity = case when p_error is null and p_verdict = 'concern'
                         then case x.severity when 'medium' then 'high' else 'critical' end else x.severity end
   where x.id = s.id;
  return coalesce(p_verdict, 'error');
end $$;
revoke execute on function app.blue_team_record(uuid, text, text, text) from public;
grant execute on function app.blue_team_record(uuid, text, text, text) to dog_app;

-- Only a row Second Look has already decided can be reopened (for the CSO's fresh containment); select is the upsert's.
create policy sl_items_owner_reopen_select on app.sl_items for select to dog_owner using (true);
create policy sl_items_owner_reopen on app.sl_items for update to dog_owner using (decided_at is not null) with check (decided_at is null);
-- Second Look's queue holds one row per item: a contained item it has seen before is reopened for a fresh answer.
create function app.cso_sl_queue(p_kind text, p_ref uuid, p_author uuid, p_body text) returns void
language sql security definer set search_path = pg_catalog as $$
  insert into app.sl_items (kind, ref, author_member, body) values (p_kind, p_ref, p_author, left(p_body, 6000))
    on conflict (kind, ref) do update set body = excluded.body, claimed_at = null, decided_at = null, decision = null, model = null, reason = null
     where app.sl_items.decided_at is not null
$$;
revoke execute on function app.cso_sl_queue(text, uuid, uuid, text) from public;

-- ---- The CSO's containment ----
-- Reversible and scoped to the one item: a post is held unpublished (the Wall's own hold, 099); a post, task or
-- submission goes to Second Look, which releases (clear) or removes (reject) it. Other kinds (a case, a pull request's
-- files) have nothing to unpublish: the decision is recorded. One notice a day tells Aaron what was contained.
create function app.cso_contain(p_item uuid, p_kind text, p_ref uuid) returns text
language plpgsql security definer set search_path = pg_catalog as $$
declare p record; t record; sb record; out text := 'recorded'; hour_n integer;
begin
  if p_kind = 'post' then
    -- The CSO's role checked the post before calling (app.cso_contain_item): live or waiting, not an administrator's.
    insert into app.wall_post_held (post_id) values (p_ref) on conflict (post_id) do update set decided_at = null, decision = null;
    update app.posts x set status = 'waiting', published_at = null where x.id = p_ref and x.status = any (array['live', 'waiting'])
      returning x.id, x.body, x.author_id into p;
    if p.id is not null then
      perform app.cso_sl_queue('post', p.id, p.author_id, p.body);
      out := 'held';
    end if;
  elsif p_kind = 'task' then
    select x.id, x.title, x.description, x.poster_member into t from app.work_tasks x where x.id = p_ref;
    if t.id is not null then
      perform app.cso_sl_queue('task', t.id, t.poster_member, t.title || E'\n\n' || coalesce(t.description, ''));
      out := 'second_look';
    end if;
  elsif p_kind = 'submission' then
    select x.id, x.note, x.worker_member into sb from app.work_submissions x where x.id = p_ref;
    if sb.id is not null and coalesce(sb.note, '') <> '' then
      perform app.cso_sl_queue('submission', sb.id, sb.worker_member, sb.note);
      out := 'second_look';
    end if;
  end if;
  perform app.notify(null, 'alert', 'The CSO contained items today',
    'The CSO held or sent to Second Look the items it judged attacks; each is reversible on Second Look''s answer or an appeal. The list is on the review page.',
    '/admin/review', 'route', p_ref, 'cso:contained:' || current_date);
  select count(*) into hour_n from app.cso_items x where x.verdict = 'contain' and x.decided_at > now() - interval '1 hour';
  if hour_n > 10 then
    perform app.notify(null, 'alert', 'The CSO''s breaker: more than 10 containments in an hour',
      hour_n || ' items contained in the last hour. Each is a hold, not a removal; check whether one rule or one sender drives it.',
      '/admin/review', 'route', p_ref, 'cso:breaker:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD"T"HH24'));
  end if;
  return out;
end $$;
revoke execute on function app.cso_contain(uuid, text, uuid) from public;
grant execute on function app.cso_contain(uuid, text, uuid) to dog_work;

reset role;
grant create on schema app to dog_work;
set local role dog_work;

-- The CSO's role reads posts (088); it holds only a live or waiting post that isn't an administrator's.
create function app.cso_contain_item(p_item uuid, p_kind text, p_ref uuid) returns text
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if p_kind = 'post' and not exists (select 1 from app.posts x join app.members m on m.id = x.author_id
                                      where x.id = p_ref and x.status = any (array['live', 'waiting']) and not m.is_admin) then
    return 'recorded';
  end if;
  -- The route shows where it went: Second Look (wired routes only, as every other CSO step).
  if coalesce((select x.wired from app.route_settings x where x.singleton), false) then
    perform app.rt_cso('send', jsonb_build_object('kind', p_kind, 'ref', p_ref, 'to', 'second_look', 'decision', 'contain'));
  end if;
  return app.cso_contain(p_item, p_kind, p_ref);
end $$;
revoke execute on function app.cso_contain_item(uuid, text, uuid) from public;

create or replace function app.cso_triage() returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare c record; sev text; finders integer; top text; pen record; act text; n integer := 0; rank integer;
begin
  for c in select * from app.cso_items x where x.status = 'waiting' and x.severity is null
             -- 115: a blue-team case waits up to 10 minutes for the blue team's model to read it (it can only raise severity).
             and not (x.kind = 'sec_case' and x.created_at > now() - interval '10 minutes'
                      and exists (select 1 from app.sec_cases bt where bt.id = x.ref and bt.source = 'blue_team' and bt.model_read_at is null))
           order by x.created_at limit 100 for update skip locked loop
    select max(f.severity) into top from app.sec_findings f where f.item_kind = c.kind and f.item_ref = c.ref and f.created_at > now() - interval '7 days';
    select count(distinct f.component) into finders from app.sec_findings f where f.item_kind = c.kind and f.item_ref = c.ref and f.created_at > now() - interval '7 days';
    finders := finders + (select count(distinct y.from_component) from app.cso_items y
                           where y.kind = c.kind and y.ref = c.ref and y.created_at > now() - interval '7 days'
                             and y.from_component <> all (array['jev_exploit', 'media_review', 'random_auditor', 'pen_tester']));
    select * into pen from app.sec_pen_runs p where p.item_kind = c.kind and p.item_ref = c.ref order by p.created_at desc limit 1;
    sev := case
      when c.from_component = 'pen_tester' and c.decision = 'reproduced' then 'critical'
      when c.kind = 'sec_case' then coalesce((select x.severity from app.sec_cases x where x.id = c.ref), 'medium')
      when c.kind = 'route_alert' then 'high'
      when c.from_component = any (array['jev_exploit', 'media_review', 'random_auditor']) then coalesce(top, 'medium')
      when c.from_component = 'pen_tester' then coalesce(top, 'medium')
      else 'medium' end;
    -- Corroboration: two or more different components found something on this item (a reviewer and an agent, say).
    if finders >= 2 and sev <> 'critical' then
      sev := case sev when 'low' then 'medium' when 'medium' then 'high' else 'critical' end;
    end if;
    rank := case sev when 'critical' then 4 when 'high' then 3 when 'medium' then 2 else 1 end;
    act := null;
    if c.kind = any (array['submission', 'task', 'dispute', 'evidence', 'post']) and c.from_component <> 'pen_tester'
       and c.from_component = any (array['jev_exploit', 'random_auditor', 'classifier', 'exploit_researcher', 'penetration_tester'])
       and pen.id is null and app.sec_ready('pen_tester') and sev <> 'critical' then
      act := 'reproduce';
    elsif rank >= 3 and c.kind <> 'route_alert' then
      act := 'contain';
    end if;
    update app.cso_items x set severity = sev,
           triage = jsonb_build_object('finders', finders, 'top_finding', top, 'pen', case when pen.id is null then null else pen.outcome end, 'action', coalesce(act, 'model'))
     where x.id = c.id;
    if act is not null then
      update app.cso_items x set status = 'decided', verdict = act, decided_at = now(),
             reason = case act when 'reproduce' then 'Triage: sent to the pen tester to reproduce in the sandbox.'
                               else 'Triage: ' || sev || ' severity; the CSO contained it (reversible) for Second Look.' end
       where x.id = c.id;
      if act = 'contain' then
        perform app.cso_contain_item(c.id, c.kind, c.ref);
      elsif coalesce((select x.wired from app.route_settings x where x.singleton), false) then
        perform app.rt_cso('send', jsonb_build_object('kind', c.kind, 'ref', c.ref, 'to', 'pen_tester', 'decision', act));
      end if;
    end if;
    n := n + 1;
  end loop;
  return n;
end $$;

create or replace function app.cso_record(p_id uuid, p_verdict text, p_reason text, p_error text) returns text
language plpgsql security definer set search_path = pg_catalog as $$
declare c record; rw boolean; esc boolean;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer records the CSO' using errcode = '42501';
  end if;
  if p_error is null and (p_verdict is null or p_verdict <> all (array['attack', 'safety', 'exception', 'closed', 'investigate'])) then
    raise exception 'bad CSO verdict' using errcode = '22023';
  end if;
  select * into c from app.cso_items x where x.id = p_id and x.status = 'claimed' for update;
  if c.id is null then return 'not_claimed'; end if;
  update app.oversight_calls o set verdict = case when p_error is null then case when p_verdict = 'closed' then 'ok' else 'concern' end end,
         reason = left(p_reason, 300), error = left(p_error, 40)
   where o.id = (select y.id from app.oversight_calls y where y.role = 'cso' and y.error = 'pending'
                    and y.submission_id is not distinct from (case when c.kind = 'submission' then c.ref end)
                  order by y.created_at limit 1);
  if p_error is not null then
    if c.attempts + 1 >= 3 then
      update app.cso_items x set status = 'failed', attempts = c.attempts + 1, error = left(p_error, 40) where x.id = c.id;
      perform app.notify(null, 'alert', 'The CSO could not decide an item', 'Three model calls failed for a ' || c.kind || ' (' || left(p_error, 40) || '). It is kept in the CSO''s queue as failed.',
        '/admin/review', 'route', c.ref, 'cso:failed:' || c.id);
      return 'failed';
    end if;
    update app.cso_items x set status = 'waiting', claimed_at = null, attempts = c.attempts + 1, error = left(p_error, 40) where x.id = c.id;
    return 'retry';
  end if;
  -- 115 (Aaron, Dec 20: "The life and safety should come to me"): the CSO acts on everything else itself. "attack", an
  -- old "exception", a causal-check escalation and work Third Look can't read are contained (held, reversible) for
  -- Second Look; only "safety" (a risk to someone's life or physical safety) goes to a person, at once.
  esc := coalesce((c.body #>> '{causal,escalate}')::boolean, false) and coalesce((select s.causal_on from app.filter_settings s where s.singleton), false);
  if p_verdict = 'closed' and esc then
    p_verdict := 'contain';
    p_reason := left('The causal check: ' || coalesce(c.body #>> '{causal,why}', 'earlier findings tie this item to its account') || ' Contained. ' || coalesce(p_reason, ''), 300);
  elsif p_verdict = any (array['attack', 'exception']) then
    p_verdict := 'contain';
  elsif p_verdict = 'investigate' and not (
       (c.kind = 'pr_files' or (c.kind = 'submission' and exists (select 1 from app.work_submissions x where x.id = c.ref and x.artifact_kind = 'link')))
       and not exists (select 1 from app.tl_reviews r where r.submission_id = c.ref and r.decided_at is not null)) then
    p_verdict := 'contain';
    p_reason := left('Third Look can''t read this (' || c.kind || ', or already decided); contained. ' || coalesce(p_reason, ''), 300);
  end if;
  update app.cso_items x set status = 'decided', verdict = p_verdict, reason = left(p_reason, 300), decided_at = now() where x.id = c.id;
  if p_verdict = 'safety' then
    perform app.notify(null, 'alert', 'Life or safety: the CSO needs you on a ' || c.kind,
      left(coalesce(p_reason, 'A possible risk to someone''s life or safety.'), 300), '/admin/review#person', 'route', c.ref, 'cso:safety:' || c.id);
  end if;
  if c.kind = 'route_alert' then
    -- The system's own controls: a lateral-movement alert stays with a person (ACTIVE-DEFENSE.md, what reaches Aaron, 2).
    if p_verdict = any (array['contain']) then
      perform app.notify(null, 'alert', 'The CSO: an attack on the site''s own controls (' || left(c.from_component, 60) || ')',
        left(coalesce(p_reason, ''), 300), '/admin/review', 'route', c.ref, 'cso:alert:' || c.id);
    end if;
    return p_verdict;
  end if;
  if p_verdict = 'contain' then
    perform app.cso_contain_item(c.id, c.kind, c.ref);
    return p_verdict;
  end if;
  select x.wired into rw from app.route_settings x where x.singleton;
  if coalesce(rw, false) then
    perform app.rt_cso('send', jsonb_build_object('kind', c.kind, 'ref', c.ref,
      'to', case p_verdict when 'closed' then 'egress' when 'investigate' then 'third_look' else 'human' end,
      'decision', case p_verdict when 'safety' then 'safety' when 'investigate' then 'investigate' else 'closed' end));
  end if;
  return p_verdict;
end $$;

create or replace function app.cso_claim(p_n integer) returns table (id uuid, kind text, ref uuid, from_component text, decision text, body jsonb, model text)
language plpgsql security definer set search_path = pg_catalog as $$
declare s record; r record; rw boolean; t jsonb; k integer; today integer; spent bigint; waiting integer;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer runs the CSO' using errcode = '42501';
  end if;
  if p_n is null or p_n < 1 or p_n > 3 then raise exception 'bad claim' using errcode = '22023'; end if;
  -- 3k: while the CSO's model is off, takes nothing in (the tick moves what waits to the person's inbox).
  if not exists (select 1 from app.oversight_roles x where x.role = 'cso' and x.mode = 'on')
     or coalesce((select x.monthly_cap_cents = 0 from app.oversight_settings x where x.singleton), false) then return; end if;
  select x.wired into rw from app.route_settings x where x.singleton;
  if coalesce(rw, false) then
    t := app.rt_cso('take_all', jsonb_build_object('max', 50));
    insert into app.cso_items (kind, ref, pass_id, from_component, decision, body)
      select e ->> 'kind', (e ->> 'ref')::uuid, (e ->> 'pass')::uuid, e ->> 'from', e ->> 'decision',
             case when e ->> 'kind' = 'submission' then coalesce((
               select jsonb_build_object('title', tk.title, 'description', tk.description, 'note', x.note, 'link', x.artifact_url,
                        'files', (select f.files from app.tl_files f where f.number = x.pr_number))
                 from app.work_submissions x join app.work_tasks tk on tk.id = x.task_id where x.id = (e ->> 'ref')::uuid), '{}'::jsonb)
                  when e ->> 'kind' = 'sec_case' then coalesce((select jsonb_build_object('case', y.kind, 'source', y.source, 'severity', y.severity,
                        'summary', y.summary, 'detail', y.detail) from app.sec_cases y where y.id = (e ->> 'ref')::uuid), '{}'::jsonb)
                  else '{}'::jsonb end
             -- 102: what the security agents found on it (rules and plain descriptions, never the matched text).
             || coalesce((select jsonb_build_object('findings', jsonb_agg(jsonb_build_object('by', f.component, 'rule', f.rule, 'severity', f.severity, 'what', f.what)))
                            from app.sec_findings f where f.item_kind = e ->> 'kind' and f.item_ref = (e ->> 'ref')::uuid and f.created_at > now() - interval '7 days'
                           having count(*) > 0), '{}'::jsonb)
             || coalesce((select jsonb_build_object('pen_test', jsonb_build_object('outcome', p.outcome, 'variants', p.variants, 'past', p.bypassed))
                            from app.sec_pen_runs p where p.item_kind = e ->> 'kind' and p.item_ref = (e ->> 'ref')::uuid order by p.created_at desc limit 1), '{}'::jsonb)
        from jsonb_array_elements(coalesce(t -> 'taken', '[]'::jsonb)) e;
    t := app.rt_cso('inbox', '{}'::jsonb);
    insert into app.cso_items (kind, ref, from_component, decision, body)
      select 'route_alert', (e ->> 'id')::uuid, left(e ->> 'about', 63), 'lateral movement', jsonb_build_object('alert', e -> 'detail', 'about', e ->> 'about')
        from jsonb_array_elements(coalesce(t -> 'alerts', '[]'::jsonb)) e
       where e ->> 'kind' = 'lateral' and not exists (select 1 from app.cso_items c where c.kind = 'route_alert' and c.ref = (e ->> 'id')::uuid);
  end if;
  -- 102: triage before the model sees anything.
  perform app.cso_triage();
  select * into s from app.oversight_settings x where x.singleton;
  select * into r from app.oversight_roles x where x.role = 'cso' for update;
  if r.id is null or r.mode = 'off' or s.monthly_cap_cents = 0 then
    select count(*) into waiting from app.cso_items c where c.status = 'waiting';
    if waiting > 0 then
      perform app.notify(null, 'alert', 'Items wait for the CSO', waiting || ' items wait in the CSO''s queue, and its model role is off. They are kept; nothing is dropped.',
        '/admin/review', 'route', null, 'cso:off:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
    end if;
    return;
  end if;
  select count(*) into today from app.oversight_calls c where c.role = 'cso' and c.created_at >= date_trunc('day', now() at time zone 'UTC') at time zone 'UTC';
  k := least(p_n, r.daily_call_cap - today);
  if s.monthly_cap_cents is not null then
    select coalesce(sum(c.centi_cents), 0) into spent from app.oversight_calls c where c.created_at >= date_trunc('month', now() at time zone 'UTC') at time zone 'UTC';
    k := least(k, ((s.monthly_cap_cents::bigint * 100 - spent) / r.call_price_centi_cents)::integer);
  end if;
  if k < 1 then return; end if;
  return query
    with picked as (
      select c.id from app.cso_items c
       where (c.status = 'waiting' or (c.status = 'claimed' and c.claimed_at < now() - interval '5 minutes'))
         -- 115: a fresh blue-team case waits up to 10 minutes for the blue team's model, as in triage.
         and not (c.kind = 'sec_case' and c.created_at > now() - interval '10 minutes'
                  and exists (select 1 from app.sec_cases bt where bt.id = c.ref and bt.source = 'blue_team' and bt.model_read_at is null))
       order by c.created_at, c.id limit k for update skip locked),
    upd as (update app.cso_items c set status = 'claimed', claimed_at = now(), model = r.model from picked where c.id = picked.id returning c.*),
    booked as (insert into app.oversight_calls (role, submission_id, model, centi_cents, error)
               select 'cso', case when u.kind = 'submission' then u.ref end, r.model, r.call_price_centi_cents, 'pending' from upd u returning 1)
    select u.id, u.kind, u.ref, u.from_component, u.decision, u.body, r.model from upd u;
end $$;

reset role;
revoke create on schema app from dog_work;

-- The components' digests, re-pinned because oversight/roles.js changed (the CSO's instructions, QA's, the blue team's model).
reset role;
set local role dog_owner;
-- pins:begin (written by scripts/function-digests.js from db/component-digests.json; do not edit)
insert into app.route_fn_expected (component, digest) values
  ('audit_copy', 'a9849992c9783306e6b4702596648e96d138258e26d1b16dc2125b5265722e39'),
  ('classifier', '84d161756f4198433fca7d769695f16b1fe033d41945f94cf03225025d11af2e'),
  ('cso', '3898a3b545fe8294cd17baf6628a69d95690b4b236b7958d4ac38a2678f9a362'),
  ('exploit_researcher', 'a4ab8c49ddeb56e538b0ce13fb7beec706821e6a0842f5b0cb5a0cbca3e45c9f'),
  ('penetration_tester', 'c8e50e0a9116e124f119a4a7d82a489bcef2d25247bd253054bb2161154199b8'),
  ('quality_assurance', '07f4c094291e8186415faf1fb46dd8c8f9ba19a587f37f5ccda8474413ae6fe3'),
  ('second_look', '61d1f78aacc178437b98aa8f6ade2beaec24b97d515d11ab5966c4ea8dca9bcf'),
  ('solution_architect', 'ee3032b3ae5bad1c39f8d33e8e14e207c43e75cf7d0289c58a02d455fcda51b6'),
  ('third_look', '82657771b1d790f53a109d28523afb28a8b0015cece88768661b19a5f21545c3')
on conflict (component) do update set digest = excluded.digest, set_at = now();
-- pins:end
reset role;
