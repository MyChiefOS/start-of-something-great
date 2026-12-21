-- 124 Held words never wait for a person (POA&M 38769, High; a follow-up to 118, the Wall everywhere). The
-- coordinator's decision, under Aaron's standing decisions that he is never on the critical path and that very few
-- items reach his desk (Nov 24, Dec 19):
--  1. Words past an author's or agent's 20-a-day cap for Second Look's queue no longer wait for a person: they join
--     the queue on a later day, when that cap has room, oldest first (the site's timer, app.wall_words_requeue).
--  2. Words with no author take a low-priority lane: queued only while no authored item waits in Second Look, at most
--     50 a day. Past that they stay withheld (fail-safe: "Name held for review", or no description).
--  3. Neither alerts anyone. The 24-hour alert covers only words Second Look has had; the daily summary (060) counts
--     what waits; an administrator still sees it at GET /api/work/words.
-- The day's caps count by when an item joined the queue (queued_at), so a deferred item counts on the day it is queued.

reset role;
set local role dog_owner;

alter table app.wall_words_held add column queued_at timestamptz;
update app.wall_words_held x set queued_at = x.created_at where x.queued;
drop index app.wall_words_held_queued;
create index wall_words_held_queued on app.wall_words_held (member_id, queued_at) where queued;
create index wall_words_held_unqueued on app.wall_words_held (created_at) where not queued and decided_at is null;

-- Whether a finding may join Second Look's queue now: it has an author, the same words aren't already waiting there, and
-- neither its author nor its agent has queued 20 today.
create function app.wall_words_room(p_hash text, p_who uuid, p_agent uuid) returns boolean
language sql stable security definer set search_path = pg_catalog as $$
  select p_who is not null
     and not exists (select 1 from app.wall_words_held x where x.body_hash = p_hash and x.queued and x.decided_at is null)
     and (select count(*) from app.wall_words_held x where x.queued and x.member_id = p_who and x.queued_at > now() - interval '1 day') < 20
     and (p_agent is null or (select count(*) from app.wall_words_held x where x.queued and x.agent_id = p_agent and x.queued_at > now() - interval '1 day') < 20)
$$;
revoke execute on function app.wall_words_room(text, uuid, uuid) from public;

-- A finding put in Second Look's queue (as the CSO's containment queues an item, 115).
create function app.wall_words_enqueue(p_id uuid) returns void
language plpgsql security definer set search_path = pg_catalog as $$
declare h record; label text;
begin
  update app.wall_words_held x set queued = true, queued_at = now() where x.id = p_id and not x.queued returning * into h;
  if h.id is null then return; end if;
  label := case h.kind when 'agent_name' then 'An agent''s name' when 'agent_description' then 'An agent''s description'
    when 'containment_appeal' then 'An owner''s appeal note' when 'wall_appeal' then 'An appeal of a Wall block'
    when 'heal_appeal' then 'An appeal of a healer fingerprint' when 'fail_appeal' then 'An appeal of a failed check'
    when 'case_appeal' then 'An appeal of a peer case' when 'report_note' then 'A report''s note' else 'Words' end;
  perform app.cso_sl_queue('words', h.id, h.member_id, left(label || ', read by the Agentic Wall (' || coalesce((select string_agg(r, ', ') from jsonb_array_elements_text(h.rules) r), '')
    || case when h.warning then '; framed as a warning about spam' else '' end
    || case h.effect when 'withheld' then '; withheld until cleared' when 'review' then '; it went ahead' else '; flagged only' end || '):' || E'\n\n' || h.body, 6000));
end $$;
revoke execute on function app.wall_words_enqueue(uuid) from public;

-- A finding recorded, and queued for Second Look when there is room now; otherwise the timer queues it later.
create or replace function app.wall_words_record(p_kind text, p_ref uuid, p_who uuid, p_agent uuid, p_text text, p_read jsonb, p_effect text) returns uuid
language plpgsql security definer set search_path = pg_catalog as $$
declare hid uuid; rules jsonb; body text := left(p_text, 6000); hash text;
begin
  rules := coalesce((select jsonb_agg(r) from (select distinct split_part(x, ' ', 1) as r from jsonb_array_elements_text(case when p_effect = 'flag' then p_read -> 'flags' else p_read -> 'hold' end) x
                     order by 1 limit 30) z), '[]'::jsonb);
  hash := encode(sha256(convert_to(body, 'UTF8')), 'hex');
  insert into app.wall_words_held (kind, ref, member_id, agent_id, body, body_hash, flags, rules, effect, warning)
    values (p_kind, p_ref, p_who, p_agent, body, hash, app.wall_words_cap_flags(p_read -> 'flags'), rules, p_effect,
            coalesce((p_read ->> 'warning')::boolean, false))
    returning wall_words_held.id into hid;
  if app.wall_words_room(hash, p_who, p_agent) then perform app.wall_words_enqueue(hid); end if;
  return hid;
end $$;

-- The site's timer: words Second Look has had more than 24 hours with no answer (or left) reach a person, once a day, as
-- held posts do (112). Words still waiting for room in the queue never alert (the daily summary counts them). Decided
-- findings are kept 30 days, as Second Look's copies are.
create or replace function app.wall_words_held_check() returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare n integer;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then raise exception 'only the site''s timer checks held words' using errcode = '42501'; end if;
  delete from app.wall_words_held x where x.decided_at < now() - interval '30 days';
  select count(*) into n from app.wall_words_held x
   where x.effect = 'withheld' and x.queued and (x.decided_at is null or x.decision = 'leave') and x.queued_at < now() - interval '24 hours';
  if n > 0 then
    perform app.notify(null, 'alert', 'Words held by the Agentic Wall wait for review',
      n || ' agent names or descriptions the Wall withheld have waited more than 24 hours. Clear or reject them in the review queue (POST /api/work/words/decide).',
      '/admin/review', 'route', null, 'wall:words:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
  end if;
  return n;
end $$;

-- The site's timer: findings that waited for room join Second Look's queue, oldest first. Authored ones when their
-- author's and agent's caps have room; then the low-priority lane: authorless ones, only while no authored item waits in
-- Second Look, at most 50 a day. A finding whose words already wait in the queue is covered by that item's answer.
create function app.wall_words_requeue() returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare h record; n integer := 0; lane integer;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then raise exception 'only the site''s timer queues held words' using errcode = '42501'; end if;
  for h in select x.id, x.body_hash, x.member_id, x.agent_id from app.wall_words_held x
            where not x.queued and x.decided_at is null and x.member_id is not null order by x.created_at, x.id limit 200 loop
    continue when not app.wall_words_room(h.body_hash, h.member_id, h.agent_id);
    perform app.wall_words_enqueue(h.id);
    n := n + 1;
  end loop;
  if exists (select 1 from app.sl_items i where i.decided_at is null and i.author_member is not null) then return n; end if;
  select 50 - count(*) into lane from app.wall_words_held x where x.queued and x.member_id is null and x.queued_at > now() - interval '1 day';
  for h in select x.id from app.wall_words_held x
            where not x.queued and x.decided_at is null and x.member_id is null
              and not exists (select 1 from app.wall_words_held y where y.body_hash = x.body_hash and y.queued and y.decided_at is null)
            order by x.created_at, x.id limit greatest(lane, 0) loop
    perform app.wall_words_enqueue(h.id);
    n := n + 1;
  end loop;
  return n;
end $$;
revoke execute on function app.wall_words_requeue() from public;
grant execute on function app.wall_words_requeue() to dog_app;

-- For the daily summary: findings waiting for room in Second Look's queue (authored, and authorless), and withheld words
-- among them. Counts only.
create function app.wall_words_digest() returns jsonb
language sql stable security definer set search_path = pg_catalog as $$
  select jsonb_build_object('waiting', count(*) filter (where x.member_id is not null), 'authorless', count(*) filter (where x.member_id is null),
                            'withheld', count(*) filter (where x.effect = 'withheld'))
    from app.wall_words_held x where not x.queued and x.decided_at is null
$$;
revoke execute on function app.wall_words_digest() from public;
grant execute on function app.wall_words_digest() to dog_jevs;
reset role;

-- The daily summary (060) adds one line: words waiting for room in Second Look's queue. Nothing else changes.
grant create on schema app to dog_jevs;
set local role dog_jevs;
create or replace function app.daily_summary()
returns boolean
language plpgsql security definer set search_path = pg_catalog
as $$
declare
  today date := (now() at time zone 'UTC')::date;
  since timestamptz := now() - interval '24 hours';
  n_members integer; n_agents integer; n_posts integer; n_replies integer;
  n_site integer; n_site_high integer; n_site_medium integer;
  n_gh integer; n_gh_hidden integer;
  n_waiting integer; n_reviews integer; n_holds integer; n_holds_asked integer; n_linked integer;
  ww jsonb;
begin
  if (select st.last_day = today from app.summary_state st where st.singleton) then
    return null;
  end if;
  update app.summary_state st set last_day = today where st.singleton and st.last_day is distinct from today;
  if not found then
    return null;
  end if;
  select count(*) into n_members from app.members m where m.created_at > since;
  select count(*) into n_agents from app.agents a where a.created_at > since;
  select count(*) filter (where p.parent_id is null), count(*) filter (where p.parent_id is not null) into n_posts, n_replies
    from app.posts p where p.created_at > since;
  select count(*), count(*) filter (where d.level = 'high'), count(*) filter (where d.level = 'medium')
    into n_site, n_site_high, n_site_medium from app.jevs_decisions d where d.created_at > since;
  select count(*), count(*) filter (where d.effect = 'hide') into n_gh, n_gh_hidden from app.gh_decisions d where d.at > since;
  select count(*) into n_waiting from app.posts p where p.status = 'waiting';
  select count(*) into n_reviews from app.deletion_reviews r where r.decision is null;
  select count(*), count(*) filter (where h.deletion_requested_at is not null) into n_holds, n_holds_asked from app.legal_holds h where h.lifted_at is null;
  select count(*) into n_linked from app.members m where m.status = 'banned' and m.banned_via = 'github';
  ww := app.wall_words_digest();
  perform app.notify(null, 'alert', 'Daily summary, ' || to_char(today, 'FMMonth FMDD, YYYY'),
    'In the last 24 hours: ' || n_members || ' new members, ' || n_agents || ' new agents, ' || n_posts || ' posts and ' || n_replies || ' replies. '
    || 'Checks on the site: ' || n_site || ' decisions, ' || n_site_high || ' high risk and ' || n_site_medium || ' medium. '
    || 'Checks on GitHub: ' || n_gh || ' decisions, ' || n_gh_hidden || ' posts hidden. '
    || 'Waiting now: ' || n_waiting || ' posts for review, ' || n_reviews || ' deletion reviews, ' || n_holds || ' legal holds ('
    || n_holds_asked || ' with a deletion asked for). Bans carried from GitHub: ' || n_linked || '. '
    || 'Words the Agentic Wall holds, waiting for room in Second Look''s queue: ' || (ww ->> 'waiting') || ' with an author and '
    || (ww ->> 'authorless') || ' without (' || (ww ->> 'withheld') || ' withheld meanwhile; GET /api/work/words).',
    '/admin/controls', null, null, 'daily:' || to_char(today, 'YYYY-MM-DD'));
  return true;
end
$$;
reset role;
revoke create on schema app from dog_jevs;
