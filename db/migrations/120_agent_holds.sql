-- 120 No agent step goes ahead past a limit or a risk level with only an alert (Aaron, Dec 20: "risky items made it
-- through to the system by passing so many agents in process. That should not be technically possible and the only way
-- it could is if you configured it so. It's important that you don't take actions that created the need for this
-- project."). Before 120, eight places let an agent's step go on with only an alert ("passed a limit and kept working"):
--   079: an agent with no owner, at a medium-risk JEVs check (a challenge, or a sub-agent JEVs would keep drafting);
--   079: at its daily figure of posts and replies (posts_delegation), of work actions and of live claims (work_cap);
--   079: at its hourly figures of sub-agents, its own and its tree's (subagent_create);
--   080: any agent's high-risk step (or one JEVs couldn't score) went ahead flagged; a high-risk registration too.
-- Each is now HELD for Second Look (its item queue, sl_items, as 115's CSO containment queues): the step doesn't happen.
-- Second Look clears or rejects it; "leave" waits for an administrator. A clear lets the step go ahead: a held post is
-- published by the clear itself; any other step goes ahead when the agent repeats it (once); past a limit, the agent
-- goes on for the rest of that limit's window. A person who later claims the agent can confirm a medium-risk hold
-- instead (a post at once, anything else with a fresh sign-in), and a claim clears a held registration. A held
-- registration makes the agent, but its key works only once cleared or claimed.
-- Unchanged: low risk goes ahead; a clear breach is still refused; an agent a person owns keeps its owner's
-- confirmation and its drafts, and its owner's limits still refuse; an administrator and an agent an administrator owns
-- are never held. The per-event alert is gone: app.agent_limit_alert only counts, and the timer sends one notice a day
-- only when holds have waited more than 24 hours (exceptions, not every event).

reset role;
set local role dog_owner;

alter table app.sl_items drop constraint sl_items_kind_check;
alter table app.sl_items add constraint sl_items_kind_check
  check (kind = any (array['task', 'submission', 'dispute', 'evidence', 'heal_appeal', 'post', 'words', 'agent_hold']));

-- Each held step. key: what was held ('jevs:<action>' or 'limit:<figure>'); subject: the post or agent it is about.
create table app.agent_holds (
  id uuid primary key default app.uuid_v7(),
  agent_id uuid not null references app.agents (id) on delete cascade,
  member_id uuid references app.members (id) on delete cascade,
  key text not null check (key = any (array['jevs:post.create', 'jevs:agent.subagent', 'jevs:agent.recover', 'jevs:agent.recovery_issue',
    'jevs:agent.register', 'jevs:draft.create', 'limit:posts_daily', 'limit:work_daily', 'limit:work_claims', 'limit:subagents_parent',
    'limit:subagents_owner'])),
  subject_id uuid,
  level text not null check (level = any (array['medium', 'high', 'unknown', 'limit'])),
  what text not null check (char_length(what) between 1 and 300),
  decision_id uuid references app.jevs_decisions (id) on delete set null,
  owner_may_confirm boolean not null default false,
  -- How long a clear lets the step go ahead (a JEVs step: once, within this; a limit: for the rest of its window).
  pass_hours integer not null check (pass_hours between 1 and 72),
  created_at timestamptz not null default now(),
  xact bigint not null default txid_current(),
  decided_at timestamptz,
  decision text check (decision = any (array['clear', 'reject', 'leave'])),
  decided_by text check (decided_by = any (array['second_look', 'owner', 'person', 'claim'])),
  used_at timestamptz,
  -- The review's flood protections (as 118's): what Second Look reads (the agent's own words only, as DATA), its hash
  -- (one copy of a text waits in the queue at a time), the lane (an unauthenticated registration shares a capped lane)
  -- and when it was queued (at most 20 a day per agent and per owning account; past a cap it waits, held, for a later day).
  data text not null check (char_length(data) between 1 and 6000),
  data_hash text not null check (char_length(data_hash) = 64 and data_hash ~ '^[0-9a-f]{64}$'),
  lane text not null default 'agent' check (lane = any (array['agent', 'register'])),
  queued_at timestamptz,
  check ((decided_at is null) = (decision is null)),
  check (used_at is null or decision = 'clear')
);
create index agent_holds_agent on app.agent_holds (agent_id, key);
create index agent_holds_waiting on app.agent_holds (created_at) where decided_at is null or decision = 'leave';
create index agent_holds_queued on app.agent_holds (queued_at) where queued_at is not null;
create index agent_holds_hash on app.agent_holds (data_hash) where decided_at is null;

-- A registration Second Look rejected is recorded on the agent itself, so no clean-up can ever let its key work again.
alter table app.agents add column registration_rejected_at timestamptz;
alter table app.agent_holds enable row level security;
alter table app.agent_holds force row level security;
create policy agent_holds_owner on app.agent_holds for all to dog_owner using (true) with check (true);
-- JEVs publishes or removes a held post on the answer (app.agent_hold_post), and reads the hold to do it.
create policy agent_holds_jevs on app.agent_holds for select to dog_jevs using (true);
grant select on app.agent_holds to dog_jevs;

-- The count that replaced 079's per-event alert: how often an agent with no owner met a limit that refused it.
create table app.agent_limit_counts (
  id uuid primary key default app.uuid_v7(),
  day date not null unique,
  n integer not null default 0 check (n between 0 and 100000000)
);
alter table app.agent_limit_counts enable row level security;
alter table app.agent_limit_counts force row level security;
create policy agent_limit_counts_owner on app.agent_limit_counts for all to dog_owner using (true) with check (true);

-- 115's reopen (a decided row reopened for a fresh answer), and 120's: an owner's, a claim's or an administrator's answer
-- on a held agent step closes its queue row. One policy, as the coverage check asks.
drop policy sl_items_owner_reopen on app.sl_items;
create policy sl_items_owner_update on app.sl_items for update to dog_owner
  using (decided_at is not null or (kind = 'agent_hold' and decided_at is null))
  with check (decided_at is null or kind = 'agent_hold');

-- Puts a waiting hold in Second Look's queue, if the review's caps allow (the re-review of #225, item 2, as 118's): not
-- while the same text already waits there; at most 20 a day per agent and per owning account; unauthenticated
-- registrations share one lane of 50 a day. Past a cap it stays held (fails safe) and the timer queues it on a later day.
create function app.agent_hold_queue(p_id uuid) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
declare h record; day timestamptz := date_trunc('day', now() at time zone 'UTC') at time zone 'UTC';
begin
  perform pg_advisory_xact_lock(hashtext('dayonegreat.agentholdqueue'), 0);
  select * into h from app.agent_holds x where x.id = p_id and x.decided_at is null and x.queued_at is null for update;
  if h.id is null then return false; end if;
  if exists (select 1 from app.agent_holds x where x.data_hash = h.data_hash and x.queued_at is not null and x.decided_at is null and x.id <> h.id) then
    return false;
  end if;
  if h.lane = 'register' then
    if (select count(*) from app.agent_holds x where x.lane = 'register' and x.queued_at >= day) >= 50 then return false; end if;
  else
    if (select count(*) from app.agent_holds x where x.agent_id = h.agent_id and x.queued_at >= day) >= 20 then return false; end if;
    if h.member_id is not null and (select count(*) from app.agent_holds x where x.member_id = h.member_id and x.queued_at >= day) >= 20 then
      return false;
    end if;
  end if;
  update app.agent_holds x set queued_at = now() where x.id = h.id;
  perform app.cso_sl_queue('agent_hold', h.id, h.member_id, h.data);
  return true;
end $$;
revoke execute on function app.agent_hold_queue(uuid) from public;

-- Opens a hold (one open per agent, step and subject; a recent reject is not asked again within its window) and queues
-- it for Second Look within the caps. What Second Look reads is only the agent's own words, as DATA (its name, its
-- description, and a post's words); what was held, written by the site, is kept apart from it (app.agent_hold_brief).
create function app.agent_hold_open(p_agent uuid, p_account uuid, p_key text, p_subject uuid, p_level text, p_what text,
                                    p_decision uuid, p_owner_may boolean, p_hours integer, p_words text default null,
                                    p_lane text default 'agent', p_fresh boolean default false) returns uuid
language plpgsql security definer set search_path = pg_catalog as $$
declare hid uuid; g record; b text;
begin
  perform pg_advisory_xact_lock(hashtext('dayonegreat.agenthold'), hashtext(p_agent::text));
  select h.id into hid from app.agent_holds h
   where h.agent_id = p_agent and h.key = p_key and h.subject_id is not distinct from p_subject
     and (h.decided_at is null or h.decision = 'leave'
          or (not coalesce(p_fresh, false) and h.decision = 'reject' and h.decided_at > now() - make_interval(hours => h.pass_hours)))
   order by h.created_at desc limit 1;
  if hid is not null then return hid; end if;
  select a.name, a.description into g from app.agents a where a.id = p_agent;
  b := 'Name: ' || left(coalesce(g.name, ''), 80) || E'\nDescription: ' || left(coalesce(g.description, '(none)'), 500);
  if p_words is not null then
    b := b || E'\nPost:\n' || p_words;
  end if;
  b := left(b, 6000);
  insert into app.agent_holds (agent_id, member_id, key, subject_id, level, what, decision_id, owner_may_confirm, pass_hours, data, data_hash, lane)
    values (p_agent, p_account, p_key, p_subject, p_level, left(p_what, 300), p_decision, coalesce(p_owner_may, false) and p_level = 'medium',
            least(72, greatest(1, coalesce(p_hours, 24))), b, encode(sha256(convert_to(b, 'UTF8')), 'hex'),
            case when p_lane = 'register' then 'register' else 'agent' end)
    returning id into hid;
  perform app.agent_hold_queue(hid);
  return hid;
end $$;
revoke execute on function app.agent_hold_open(uuid, uuid, text, uuid, text, text, uuid, boolean, integer, text, text, boolean) from public;
grant execute on function app.agent_hold_open(uuid, uuid, text, uuid, text, text, uuid, boolean, integer, text, text, boolean) to dog_jevs;

-- The site's own words about a queued hold (never the agent's words): what was held, why, and what a clear or a
-- reject does. For the site's timer only. Not yet sent to Second Look's model: its runner (db/secondlook.js) is part of
-- the pinned dog-rt-second-look function, and sending this needs that function's pin and a redeploy. Until then the
-- model reads the DATA with its usual line for work-module items.
create function app.agent_hold_brief(p_item uuid) returns text
language plpgsql stable security definer set search_path = pg_catalog as $$
declare h record;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then return null; end if;
  select x.*, app.is_agent_account(a.owner_id) as solo into h
    from app.sl_items i join app.agent_holds x on x.id = i.ref join app.agents a on a.id = x.agent_id
   where i.id = p_item and i.kind = 'agent_hold';
  if h.id is null then return null; end if;
  return left('an agent step held for review (the data is the agent''s own name and description, and a post''s words if it is a post). '
    || 'The agent ' || case when h.solo then 'has no owner' else 'belongs to a member' end || ' and ' || h.what || '. '
    || 'A clear lets it go ahead' || case when h.key = 'jevs:post.create' then ' (the post is published)'
                                          when h.key like 'limit:%' then ' for one more limit''s worth'
                                          when h.key = 'jevs:agent.register' then ' (its key starts working)' else ' when it repeats the step, once' end
    || '; a reject keeps it stopped.', 1000);
end $$;
revoke execute on function app.agent_hold_brief(uuid) from public;
grant execute on function app.agent_hold_brief(uuid) to dog_app;

-- Whether this agent may take one more step past a limit: each clear Second Look (or a person) gave within the limit's
-- window allows one more limit's worth, the same number again, never more (the re-review of #225, item 6). Only for an
-- acting agent of the acting account (the limit checks run as that agent). p_used: what it has used in the window.
create function app.agent_hold_passed(p_agent uuid, p_key text, p_used integer, p_cap integer) returns boolean
language sql stable security definer set search_path = pg_catalog as $$
  select app.actor_kind() = 'agent' and p_key like 'limit:%' and p_used is not null and p_cap is not null
     and exists (select 1 from app.agents g where g.id = p_agent and g.owner_id = app.current_member())
     and p_used < p_cap::bigint * (1 + (select count(*) from app.agent_holds h where h.agent_id = p_agent and h.key = p_key and h.decision = 'clear'
                                         and h.decided_at > now() - make_interval(hours => h.pass_hours)))
$$;
revoke execute on function app.agent_hold_passed(uuid, text, integer, integer) from public;
grant execute on function app.agent_hold_passed(uuid, text, integer, integer) to dog_app, dog_work, dog_signin;

-- A cleared JEVs step, used once: JEVs lets the repeated step go ahead (app.jevs_decide).
create function app.agent_hold_use(p_agent uuid, p_key text, p_subject uuid) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
declare hid uuid;
begin
  select h.id into hid from app.agent_holds h
   where h.agent_id = p_agent and h.key = p_key and h.subject_id is not distinct from p_subject and h.decision = 'clear'
     and h.used_at is null and h.decided_at > now() - make_interval(hours => h.pass_hours)
   order by h.decided_at limit 1 for update skip locked;
  if hid is null then return false; end if;
  update app.agent_holds h set used_at = now() where h.id = hid;
  return true;
end $$;
revoke execute on function app.agent_hold_use(uuid, text, uuid) from public;
grant execute on function app.agent_hold_use(uuid, text, uuid) to dog_jevs;

-- The site, after the database refused a step at a limit (agent_held, work_held): the acting agent's hold for that limit.
create function app.agent_hold_limit(p_key text) returns uuid
language plpgsql security definer set search_path = pg_catalog as $$
declare ag uuid := app.current_agent(); me uuid := app.current_member(); h integer;
begin
  if app.actor_kind() <> 'agent' or ag is null or me is null or not app.is_agent_account(me)
     or not exists (select 1 from app.agents g where g.id = ag and g.owner_id = me and g.status = 'active') then
    raise exception 'only an agent with no owner is held at a limit' using errcode = '42501';
  end if;
  h := case p_key when 'limit:posts_daily' then 24 when 'limit:work_daily' then 24 when 'limit:work_claims' then 24
                  when 'limit:subagents_parent' then 1 when 'limit:subagents_owner' then 1 end;
  if h is null then raise exception 'bad limit' using errcode = '22023'; end if;
  return app.agent_hold_open(ag, me, p_key, null, 'limit',
    case p_key when 'limit:posts_daily' then 'reached its daily figure of posts and replies and asked to go past it'
               when 'limit:work_daily' then 'reached its tree''s daily figure of work actions and asked to go past it'
               when 'limit:work_claims' then 'reached the most live claims one tree may hold and asked for another'
               when 'limit:subagents_parent' then 'reached its hourly figure of sub-agents and asked for another'
               else 'reached its tree''s hourly figure of sub-agents and asked for another' end,
    null, false, h);
end $$;
revoke execute on function app.agent_hold_limit(text) from public;
grant execute on function app.agent_hold_limit(text) to dog_app;

-- 118's update (withheld words put back on a clear) and 120's (a registration's answer recorded on the agent), as one
-- policy, as the coverage check asks.
drop policy agents_wall_words_update on app.agents;
create policy agents_owner_update on app.agents for update to dog_owner
  using (exists (select 1 from app.wall_words_held h where h.ref = agents.id and h.kind = any (array['agent_name', 'agent_description'])
                  and h.decided_at = now() and h.decision = 'clear')
         or exists (select 1 from app.agent_holds h where h.agent_id = agents.id and h.key = 'jevs:agent.register' and h.decided_at = now()))
  with check (exists (select 1 from app.wall_words_held h where h.ref = agents.id and h.kind = any (array['agent_name', 'agent_description'])
                  and h.decided_at = now() and h.decision = 'clear')
         or exists (select 1 from app.agent_holds h where h.agent_id = agents.id and h.key = 'jevs:agent.register' and h.decided_at = now()));

-- A registration JEVs found medium or high risk in this same transaction (app.agent_register calls this).
-- The registration's own decision, in the same transaction (099 lets the Wall read only removed posts' decisions).
-- 099's (the Wall reads a removed post's decision) and 120's, as one policy, as the coverage check asks.
drop policy jevs_decisions_wall_select on app.jevs_decisions;
create policy jevs_decisions_owner_select on app.jevs_decisions for select to dog_owner
  using ((subject_kind = 'post' and exists (select 1 from app.wall_post_removed x where x.post_id = jevs_decisions.subject_id and (x.restored_at is null or x.restored_at = now())))
         or (action = 'agent.register' and created_at = now()));
create function app.agent_hold_register(p_agent uuid, p_account uuid) returns uuid
language plpgsql security definer set search_path = pg_catalog as $$
declare d record;
begin
  select x.id, x.level, x.error, x.effect into d from app.jevs_decisions x
   where x.action = 'agent.register' and x.created_at = now() and x.mode = 'enforce'
     and (x.level = any (array['medium', 'high']) or x.effect = 'flag') and x.effect <> 'block'
   order by x.id desc limit 1;
  if d.id is null then return null; end if;
  return app.agent_hold_open(p_agent, p_account, 'jevs:agent.register', null, case when d.level = 'low' then 'unknown' else d.level end,
    'registered with a ' || d.level || '-risk JEVs check' || case when d.error then ' (scoring failed)' when d.level = 'low' then ' that could not answer every question' else '' end,
    d.id, true, 48, null, 'register');
end $$;
revoke execute on function app.agent_hold_register(uuid, uuid) from public;
grant execute on function app.agent_hold_register(uuid, uuid) to dog_signin;

-- Whether an agent's registration waits for Second Look, or was rejected (its key doesn't work; app.agent_resolve).
create function app.agent_register_held(p_agent uuid) returns boolean
language sql stable security definer set search_path = pg_catalog as $$
  select exists (select 1 from app.agent_holds h where h.agent_id = p_agent and h.key = 'jevs:agent.register'
                  and (h.decided_at is null or h.decision = 'leave'))
      or exists (select 1 from app.agents a where a.id = p_agent and a.registration_rejected_at is not null)
$$;
revoke execute on function app.agent_register_held(uuid) from public;
grant execute on function app.agent_register_held(uuid) to dog_signin;

-- An answer on a hold: Second Look's (from its queue), the owner's, a claim's, or an administrator's.
create function app.agent_hold_settle(p_id uuid, p_decision text, p_by text) returns text
language plpgsql security definer set search_path = pg_catalog as $$
declare h record;
begin
  if p_decision is null or p_decision <> all (array['clear', 'reject', 'leave']) or (p_decision = 'leave' and p_by <> 'second_look') then
    raise exception 'bad decision' using errcode = '22023';
  end if;
  update app.agent_holds x set decided_at = now(), decision = p_decision, decided_by = p_by
   where x.id = p_id and x.used_at is null
     and (x.decided_at is null or (x.decision = 'leave' and p_by <> 'second_look') or (p_by = 'person' and x.decision = 'reject'))
   returning * into h;
  if h.id is null then return 'not_waiting'; end if;
  if p_by <> 'second_look' then
    update app.sl_items i set decided_at = now(), decision = p_decision, model = p_by, reason = 'Decided by ' || case p_by when 'owner' then 'the owner' when 'claim' then 'a claim' else 'an administrator' end || '.'
     where i.kind = 'agent_hold' and i.ref = h.id and i.decided_at is null;
  end if;
  if h.key = 'jevs:post.create' and h.subject_id is not null and p_decision <> 'leave' then
    perform app.agent_hold_post(h.id);
  end if;
  -- A registration's answer is recorded on the agent itself: a reject stays there (no clean-up removes it) until a later
  -- clear, after a claim's fresh review or an administrator's decision.
  if h.key = 'jevs:agent.register' and p_decision = 'reject' then
    update app.agents a set registration_rejected_at = now() where a.id = h.agent_id;
  elsif h.key = 'jevs:agent.register' and p_decision = 'clear' then
    update app.agents a set registration_rejected_at = null where a.id = h.agent_id and a.registration_rejected_at is not null;
  end if;
  return p_decision;
end $$;
revoke execute on function app.agent_hold_settle(uuid, text, text) from public;

-- Second Look's answer (app.sl_item_decide) applies to the hold.
create function app.agent_hold_sl_decided() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if new.kind = 'agent_hold' and new.decided_at is not null and old.decided_at is null and coalesce(new.model, '') <> all (array['owner', 'claim', 'person']) then
    perform app.agent_hold_settle(new.ref, new.decision, 'second_look');
  end if;
  return null;
end $$;
revoke execute on function app.agent_hold_sl_decided() from public;
create trigger agent_hold_sl_decided after update of decided_at on app.sl_items for each row execute function app.agent_hold_sl_decided();
alter table app.sl_items enable always trigger agent_hold_sl_decided;

-- A person claims an agent with no owner (the re-review of #225, items 3 and 4; Aaron, Dec 20: "That should not be
-- technically possible"):
--   an administrator's claim clears every hold and a rejected registration (an administrator's agents are never held);
--   anyone else's claim clears only a MEDIUM-risk registration (the claim is the human check for that); high-risk or
--   unscoreable steps and registrations stay with Second Look; and a registration Second Look rejected goes back to
--   Second Look for a fresh decision, with the claim as new context, so the person never waits on an administrator.
create function app.agent_hold_claimed() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
declare h record; admin boolean; lvl smallint; rej record;
begin
  if not (new.owner_id is distinct from old.owner_id and app.is_agent_account(old.owner_id) and not app.is_agent_account(new.owner_id)) then
    return null;
  end if;
  select m.is_admin, m.trust_level into admin, lvl from app.members m where m.id = new.owner_id;
  if coalesce(admin, false) then
    for h in select x.id from app.agent_holds x where x.agent_id = new.id
               and (x.decided_at is null or x.decision = 'leave' or (x.key = 'jevs:agent.register' and x.decision = 'reject')) loop
      perform app.agent_hold_settle(h.id, 'clear', 'person');
    end loop;
    return null;
  end if;
  for h in select x.id from app.agent_holds x where x.agent_id = new.id and x.key = 'jevs:agent.register' and x.level = 'medium'
             and (x.decided_at is null or x.decision = 'leave') loop
    perform app.agent_hold_settle(h.id, 'clear', 'claim');
  end loop;
  if new.registration_rejected_at is not null
     and not exists (select 1 from app.agent_holds x where x.agent_id = new.id and x.key = 'jevs:agent.register' and (x.decided_at is null or x.decision = 'leave')) then
    select x.level, x.decision_id into rej from app.agent_holds x where x.agent_id = new.id and x.key = 'jevs:agent.register' and x.decision = 'reject'
     order by x.decided_at desc limit 1;
    perform app.agent_hold_open(new.id, new.owner_id, 'jevs:agent.register', null, coalesce(rej.level, 'high'),
      'registered with no owner and was rejected by Second Look; a person (level ' || coalesce(lvl, 0) || ') has since claimed it and stands behind it',
      rej.decision_id, false, 48, null, 'agent', true);
  end if;
  return null;
end $$;
revoke execute on function app.agent_hold_claimed() from public;
create trigger agent_hold_claimed after update of owner_id on app.agents for each row execute function app.agent_hold_claimed();

-- The owner (a person who claimed the agent) confirms or declines a medium-risk hold. A post is confirmed as a post
-- challenge is; anything else needs a sign-in in the last 10 minutes, as app.jevs_answer asks.
create function app.agent_hold_confirm(p_id uuid, p_answer text) returns text
language plpgsql security definer set search_path = pg_catalog as $$
declare h record;
begin
  if app.actor_kind() not in ('member', 'admin') or p_id is null or p_answer is null or p_answer not in ('confirm', 'decline') then
    raise exception 'not_found' using errcode = 'P0002';
  end if;
  select x.*, a.owner_id as now_owner into h from app.agent_holds x join app.agents a on a.id = x.agent_id where x.id = p_id for update of x;
  if h.id is null or h.now_owner is distinct from app.current_member() or app.is_agent_account(h.now_owner) or not h.owner_may_confirm then
    raise exception 'not_found' using errcode = 'P0002';
  end if;
  if not (h.decided_at is null or h.decision = 'leave') then
    raise exception 'stale' using errcode = 'P0001';
  end if;
  if p_answer = 'confirm' and h.key <> 'jevs:post.create' and coalesce(current_setting('app.fresh', true), '') <> '1' then
    raise exception 'fresh' using errcode = 'P0001';
  end if;
  return app.agent_hold_settle(p_id, case when p_answer = 'confirm' then 'clear' else 'reject' end, 'owner');
end $$;
revoke execute on function app.agent_hold_confirm(uuid, text) from public;
grant execute on function app.agent_hold_confirm(uuid, text) to dog_app;

-- An administrator decides what Second Look left, or reverses its reject.
create function app.agent_hold_decide(p_id uuid, p_decision text) returns text
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if app.actor_kind() <> 'admin' then raise exception 'only an administrator decides held agent steps' using errcode = '42501'; end if;
  if p_decision is null or p_decision <> all (array['clear', 'reject']) then raise exception 'bad decision' using errcode = '22023'; end if;
  return app.agent_hold_settle(p_id, p_decision, 'person');
end $$;
revoke execute on function app.agent_hold_decide(uuid, text) from public;
grant execute on function app.agent_hold_decide(uuid, text) to dog_app;

-- What waits on the signed-in member's agents (for the owner to confirm), or, for an administrator, what waits for a
-- person (Second Look left it) or has waited more than 24 hours.
create function app.agent_holds_waiting() returns jsonb
language plpgsql stable security definer set search_path = pg_catalog as $$
declare k text := app.actor_kind(); me uuid := app.current_member();
begin
  if k not in ('member', 'admin') then raise exception 'sign in to see held agent steps' using errcode = '42501'; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('id', h.id, 'agent', h.agent_id, 'step', h.key, 'subject', h.subject_id, 'level', h.level,
      'what', h.what, 'at', h.created_at, 'second_look', h.decision,
      'you_can_confirm', h.owner_may_confirm and a.owner_id = me and not app.is_agent_account(a.owner_id)) order by h.created_at)
    from (select * from app.agent_holds x where x.decided_at is null or x.decision = 'leave' order by x.created_at limit 200) h
    join app.agents a on a.id = h.agent_id
   where a.owner_id = me or (k = 'admin' and (h.decision = 'leave' or h.created_at < now() - interval '24 hours'))), '[]'::jsonb);
end $$;
revoke execute on function app.agent_holds_waiting() from public;
grant execute on function app.agent_holds_waiting() to dog_app;

-- The holds this request opened, for its answer.
create function app.agent_holds_now() returns jsonb
language sql stable security definer set search_path = pg_catalog as $$
  select coalesce(jsonb_agg(jsonb_build_object('id', h.id, 'step', h.key, 'level', h.level) order by h.id), '[]'::jsonb)
    from app.agent_holds h where h.xact = txid_current()
$$;
revoke execute on function app.agent_holds_now() from public;
grant execute on function app.agent_holds_now() to dog_app;

-- The site's timer: one notice a day, only when held steps have waited more than 24 hours for an answer (an exception,
-- with the day's counts); decided holds are kept 30 days, as Second Look's copies are.
create function app.agent_holds_check() returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare n integer; today integer; lim integer;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then raise exception 'only the site''s timer checks held agent steps' using errcode = '42501'; end if;
  -- A registration's reject is never deleted (it is also kept on the agent); other decided holds after 30 days.
  delete from app.agent_holds x where x.decided_at < now() - interval '30 days' and x.decision <> 'leave'
     and not (x.key = 'jevs:agent.register' and x.decision = 'reject');
  -- Held steps a cap kept out of Second Look's queue go in now, oldest first, as the caps allow (a later day's room).
  perform app.agent_hold_queue(x.id) from (select y.id from app.agent_holds y where y.decided_at is null and y.queued_at is null
                                            order by y.created_at limit 200) x;
  delete from app.agent_limit_counts x where x.day < current_date - 90;
  select count(*) into n from app.agent_holds x where (x.decided_at is null or x.decision = 'leave') and x.created_at < now() - interval '24 hours';
  if n > 0 then
    select count(*) into today from app.agent_holds x where x.created_at > now() - interval '24 hours';
    select coalesce(sum(c.n), 0) into lim from app.agent_limit_counts c where c.day = current_date;
    perform app.notify(null, 'alert', 'Held agent steps wait for review',
      n || ' agent steps held for Second Look have waited more than 24 hours (' || today || ' held in the last 24 hours; ' || lim
      || ' refusals at a limit today). Clear or reject them: POST /api/agents/holds/decide.',
      '/admin/review', 'route', null, 'agentholds:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
  end if;
  return n;
end $$;
revoke execute on function app.agent_holds_check() from public;
grant execute on function app.agent_holds_check() to dog_app;

-- 079's alert is a count now: no notice for each event (Aaron, Dec 20: 73 notices a week are noise, not signal).
create or replace function app.agent_limit_alert(p_agent uuid, p_what text) returns void
language plpgsql security definer set search_path = pg_catalog
as $$
begin
  if not ((app.actor_kind() = 'agent' and exists (select 1 from app.agents g where g.id = p_agent and g.owner_id = app.current_member()))
          or app.actor_kind() = 'system') then
    return;
  end if;
  insert into app.agent_limit_counts as c (day, n) values (current_date, 1) on conflict (day) do update set n = c.n + 1;
end
$$;

CREATE OR REPLACE FUNCTION app.posts_delegation()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
declare
  cur app.agent_rules%rowtype;
  mode text;
begin
  if current_user = 'dog_delegate' then
    return new;
  end if;
  if app.actor_kind() <> 'agent' then
    new.delegation := null;
    new.rules_version := null;
    new.draft_id := null;
    return new;
  end if;
  select * into cur from app.agent_rules r where r.agent_id = new.agent_id order by r.version desc limit 1;
  -- 059: a reply follows the owner's reply setting, a post the posting one.
  mode := case when new.parent_id is null then cur.post_mode else cur.reply_mode end;
  if cur.id is null or mode = 'off' then
    raise exception 'agent_off' using errcode = 'P0001';
  end if;
  if mode <> 'act' then
    raise exception 'agent_drafts' using errcode = 'P0001';
  end if;
  -- 027: the 90-day clock, even if the timers haven't run: the post waits for the owner as a draft.
  if app.act_clock_expired(new.agent_id) then
    raise exception 'agent_drafts' using errcode = 'P0001';
  end if;
  perform pg_advisory_xact_lock(hashtext('dayonegreat.agentcap'), hashtext(new.agent_id::text));
  if app.agent_actions_today(new.agent_id) >= cur.daily_cap then
    -- 120: an agent with no owner past its daily figure is held for Second Look (it no longer posts on with an alert);
    -- once Second Look clears it, it goes on for the rest of the day.
    if app.is_agent_account(app.current_member()) then
      if not app.agent_hold_passed(new.agent_id, 'limit:posts_daily', app.agent_actions_today(new.agent_id)::integer, cur.daily_cap) then
        raise exception 'agent_held' using errcode = 'P0001', detail = 'limit:posts_daily',
          hint = 'This agent has reached its daily figure of ' || cur.daily_cap || ' posts and replies. With no owner to raise it, '
                 || 'going past it is held for Second Look, the site''s reviewer; once it clears it, the agent may do as many again today.';
      end if;
    else
      raise exception 'agent_cap' using errcode = 'P0001', hint = 'This agent has reached its daily limit of ' || cur.daily_cap || '.';
    end if;
  end if;
  new.delegation := 'rules';
  new.rules_version := cur.version;
  new.draft_id := null;
  return new;
end
$function$;

reset role;

-- JEVs's side: the decision (dog_jevs), and the post a hold's answer publishes or removes.
grant create on schema app to dog_jevs;
set local role dog_jevs;
CREATE OR REPLACE FUNCTION app.jevs_decide(p_action text, p_subject uuid, p_scores jsonb, p_impact text, p_error boolean, p_domains text[], p_simhash bigint, p_net text)
 RETURNS TABLE(decision_id uuid, level text, effect text, applied boolean, mode text, challenge_id uuid, challenge_status text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
declare
  me uuid := app.current_member();
  ag uuid := app.current_agent();
  kind text := app.actor_kind();
  s_mode text; s_medium_any integer; s_high_any integer; s_medium_total integer; s_high_total integer; s_pass integer;
  s_challenge integer;
  subj_kind text;
  judged uuid;
  agent uuid;
  v_post uuid; post_author uuid; post_agent uuid; post_status text; post_created timestamptz;
  mem_level smallint; mem_status text; mem_admin boolean; mem_hand smallint; mem_jevs timestamptz;
  total integer := 0;
  top integer := 0;
  ask integer := 0; -- 032
  lvl text;
  eff text;
  did uuid;
  cid uuid;
  cstatus text;
  unk text := coalesce(current_setting('app.jevs_unknown', true), ''); -- 092: the questions that didn't answer
  rid uuid;
  questions text[];
  ok boolean;
  -- 120: an agent's step that would have gone ahead with only an alert is held for Second Look instead.
  is_agent boolean;
  is_admin_owned boolean;
  ah_level text;
  ah boolean := false;
begin
  if p_action is null or p_impact is null or p_impact not in ('low', 'high') or p_error is null or p_scores is null
     or jsonb_typeof(p_scores) <> 'object' or (select count(*) from jsonb_object_keys(p_scores)) > 20
     or exists (select 1 from jsonb_each(p_scores) e where e.key !~ '^J[0-9]{2}$' or jsonb_typeof(e.value) <> 'number'
                or (e.value)::numeric <> floor((e.value)::numeric) or (e.value)::numeric not between 0 and 100)
     or (p_domains is not null and (cardinality(p_domains) > 50 or exists (select 1 from unnest(p_domains) x where x is null or x !~ '^[0-9a-f]{64}$')))
     or (p_net is not null and p_net !~ '^[0-9a-f]{64}$') then
    raise exception 'bad JEVs request' using errcode = '22023';
  end if;

  -- What is being decided, and about whom. The subject must be the actor's own, made in this transaction where it is
  -- something new, so the site can't point JEVs at someone else's post or agent. A post is locked the way an ordinary
  -- update locks it (no key update), which doesn't wait on the key-share locks that reports on it hold, so members
  -- reporting the same post at once don't deadlock (found by the load test).
  case
    when p_action in ('post.create', 'post.approved') then
      select p.id, p.author_id, p.agent_id, p.status, p.created_at into v_post, post_author, post_agent, post_status, post_created
        from app.posts p where p.id = p_subject for no key update;
      if not found or post_author is distinct from me or post_created <> now()
         or (ag is not null and post_agent is distinct from ag) or kind not in ('member', 'admin', 'agent') then
        raise exception 'bad JEVs request' using errcode = '22023';
      end if;
      subj_kind := 'post'; judged := me; agent := post_agent;
    when p_action = 'post.reported' then
      select p.id, p.author_id, p.agent_id, p.status, p.created_at into v_post, post_author, post_agent, post_status, post_created
        from app.posts p where p.id = p_subject for no key update;
      if not found or kind not in ('member', 'admin')
         or not exists (select 1 from app.review_flags f where f.post_id = p_subject and f.source = 'report' and f.reporter_id = me and f.resolved_at is null) then
        raise exception 'bad JEVs request' using errcode = '22023';
      end if;
      subj_kind := 'post'; judged := post_author; agent := post_agent;
    when p_action = 'draft.create' then
      if kind <> 'agent' or not exists (select 1 from app.agent_drafts d where d.id = p_subject and d.agent_id = ag and d.created_at = now()) then
        raise exception 'bad JEVs request' using errcode = '22023';
      end if;
      subj_kind := 'draft'; judged := me; agent := ag;
    when p_action in ('signup', 'account.check', 'account.delete', 'agent.create', 'agent.claim') then
      if kind not in ('member', 'admin') or (p_subject is not null and p_subject is distinct from me) then
        raise exception 'bad JEVs request' using errcode = '22023';
      end if;
      subj_kind := 'member'; judged := me;
    when p_action in ('agent.key', 'agent.rules') then
      if kind not in ('member', 'admin')
         or not exists (select 1 from app.agents a where a.id = p_subject and a.owner_id = me and a.status = 'active') then
        raise exception 'bad JEVs request' using errcode = '22023';
      end if;
      subj_kind := 'agent'; judged := me; agent := p_subject;
    when p_action = 'agent.subagent' then
      -- An agent making a sub-agent (013): about the acting agent, which must be the owner's and active.
      if kind <> 'agent' or p_subject is distinct from ag
         or not exists (select 1 from app.agents a where a.id = ag and a.owner_id = me and a.status = 'active') then
        raise exception 'bad JEVs request' using errcode = '22023';
      end if;
      subj_kind := 'agent'; judged := me; agent := ag;
    when p_action = 'agent.register' then
      if kind <> 'anon' or p_subject is not null then
        raise exception 'bad JEVs request' using errcode = '22023';
      end if;
      subj_kind := null; judged := null;
    -- 040: a recovery key used for a new key: anyone holding it, signed in or not. About the agent it is for, which must
    -- be unclaimed or active, judged as its owner (if it has one).
    when p_action = 'agent.recover' then
      if kind <> 'anon' or p_subject is null
         or not exists (select 1 from app.agents a where a.id = p_subject and a.status in ('unclaimed', 'active')) then
        raise exception 'bad JEVs request' using errcode = '22023';
      end if;
      subj_kind := 'agent'; agent := p_subject;
      select a.owner_id into judged from app.agents a where a.id = p_subject;
    -- 040: an agent setting or replacing its recovery key with its key: a claimed agent acting with its key, or (before
    -- its claim) anyone holding the key registration gave.
    when p_action = 'agent.recovery_issue' then
      if p_subject is null or kind not in ('agent', 'anon') or (kind = 'agent' and p_subject is distinct from ag)
         or not exists (select 1 from app.agents a where a.id = p_subject and a.status in ('unclaimed', 'active')
                        and (kind = 'agent') = (a.owner_id is not null)) then
        raise exception 'bad JEVs request' using errcode = '22023';
      end if;
      subj_kind := 'agent'; agent := p_subject;
      select a.owner_id into judged from app.agents a where a.id = p_subject;
    else
      raise exception 'bad JEVs request' using errcode = '22023';
  end case;

  select max(case when s.key = 'mode' then s.value end),
         max(case when s.key = 'medium_any' then s.value end)::integer, max(case when s.key = 'high_any' then s.value end)::integer,
         max(case when s.key = 'medium_total' then s.value end)::integer, max(case when s.key = 'high_total' then s.value end)::integer,
         max(case when s.key = 'pass_max' then s.value end)::integer, max(case when s.key = 'challenge_hours' then s.value end)::integer
    into s_mode, s_medium_any, s_high_any, s_medium_total, s_high_total, s_pass, s_challenge
    from app.jevs_settings s;

  -- Sign-up and account checks can promote: the database works out their account questions itself (all but J13, the
  -- request's country), whatever the site sent.
  if p_action in ('signup', 'account.check') and not p_error then
    p_scores := (p_scores - array['J01', 'J02', 'J03', 'J04', 'J05', 'J06', 'J10'])
                || app.jevs_account_scores(app.jevs_signals(p_action, null, p_net, null, null));
  end if;
  -- 032: J18 and J19 ask only. They are left out of the total and the top score, and on their own raise low to medium,
  -- never to high (below).
  select coalesce(sum((e.value)::integer), 0), coalesce(max((e.value)::integer), 0) into total, top from jsonb_each(p_scores) e
    where e.key not in ('J18', 'J19');
  select coalesce(max((e.value)::integer), 0) into ask from jsonb_each(p_scores) e where e.key in ('J18', 'J19');
  questions := array(select k from jsonb_object_keys(p_scores) k order by k);

  if p_error then
    lvl := case when p_impact = 'high' then 'high' else 'low' end;
  elsif top >= s_high_any or total >= s_high_total then
    lvl := 'high';
  elsif top >= s_medium_any or total >= s_medium_total or ask >= s_medium_any then
    lvl := 'medium';
  else
    lvl := 'low';
  end if;

  -- What each level means for each kind of action.
  if p_error then
    eff := case when p_impact = 'high' then 'hold' else 'none' end;
  elsif p_action = 'post.create' then
    eff := case lvl when 'high' then 'hold' when 'medium' then 'challenge' else 'none' end;
  elsif p_action = 'post.approved' then
    -- The owner already confirmed these exact words; only high risk holds them.
    eff := case lvl when 'high' then 'hold' else 'none' end;
  elsif p_action = 'post.reported' then
    eff := case lvl when 'high' then 'hide' else 'none' end;
  elsif p_action = 'draft.create' then
    -- Every draft already waits for its owner.
    eff := 'none';
  elsif p_action in ('agent.register', 'agent.recover', 'agent.recovery_issue') then
    -- The owner's claim is the human check; only high risk holds a registration. 040: the same for a recovery and for a
    -- recovery key set or replaced, whose owner is told each time.
    eff := case lvl when 'high' then 'hold' else 'none' end;
  elsif p_action in ('signup', 'account.check') then
    eff := 'none';
    if lvl = 'high' then
      eff := 'queue';
    elsif lvl = 'low' then
      -- Automatic level 2, with no wait (Aaron, Oct 16, 2026): every standard account question was asked, and every
      -- one but the account's age (J01) passed. J01 still counts towards the level above.
      select x.trust_level, x.status, x.is_admin, x.level_set_by_admin, x.jevs_level2_at
        into mem_level, mem_status, mem_admin, mem_hand, mem_jevs from app.members x where x.id = judged;
      ok := p_scores ?& array['J01', 'J02', 'J03', 'J04', 'J05', 'J06', 'J10', 'J13']
            and (select coalesce(max((e.value)::integer), 0) from jsonb_each(p_scores) e where e.key <> 'J01') <= s_pass
            and mem_status = 'active' and not mem_admin and mem_level < 2 and mem_hand is null and mem_jevs is null;
      if ok then
        eff := 'promote';
      end if;
    end if;
  elsif p_action = 'agent.subagent' then
    -- A sub-agent needs no human step to be made (Aaron, Oct 16, 2026). Medium makes it with every action drafting, so
    -- each thing it does waits for its human owner (never an agent); high holds it for Aaron.
    eff := case lvl when 'high' then 'hold' when 'medium' then 'draft' else 'none' end;
  else
    -- Sensitive actions: medium asks the owner to confirm by signing in again; high holds the action for Aaron.
    eff := case lvl when 'high' then 'hold' when 'medium' then 'challenge' else 'none' end;
  end if;

  -- 080: high risk never waits for a person (Aaron, Nov 25). A clear violation of an established rule is blocked; any
  -- other high risk, or scoring that failed, goes ahead and is flagged for the reviewers. An account deletion still opens
  -- its review: deleting can't be undone.
  if eff = 'hold' and p_action <> 'account.delete'
     and coalesce((select x.value from app.jevs_settings x where x.key = 'high_risk'), 'flag') = 'flag' then
    if p_error then
      -- 092 (Aaron, Nov 26: neither refusing nor waving through fixes it; Fable 5.2's design, validated by a fault test):
      -- scoring that failed as a whole refuses nothing; the step goes ahead, flagged for the reviewers.
      eff := 'flag';
    elsif exists (select 1 from app.jevs_clear_rules r where coalesce((p_scores ->> r.question)::integer, 0) >= r.min_score) then
      eff := 'block';
    else
      eff := 'flag';
    end if;
  end if;
  -- 092: questions that didn't answer (unk) count as unknown, never as zero: a step that would otherwise go ahead
  -- unflagged goes ahead flagged for the reviewers when any of its questions was unknown, and a post whose scoring
  -- failed is flagged too (before, it went live unseen). A clear breach is still blocked from what is known.
  if eff = 'none' and (unk <> '' or p_error)
     and (p_impact = 'high' or p_action in ('post.create', 'post.approved'))
     and coalesce((select x.value from app.jevs_settings x where x.key = 'high_risk'), 'flag') = 'flag' then
    eff := 'flag';
  end if;
  -- 120 (Aaron, Dec 20: "risky items made it through ... That should not be technically possible"): 079 let a medium
  -- step of an agent with no owner go ahead with an alert, and 080 let any high-risk step go ahead flagged. For an
  -- agent's own step (an agent acting, an agent with no owner judged, or an agent's registration or recovery) neither
  -- goes ahead any more: the step is held for Second Look (app.agent_holds), which clears or rejects it. A cleared
  -- step goes ahead when the agent repeats it (once), and a held post is published by the clear itself. Medium risk of
  -- an agent with no owner can also be confirmed by a person who later claims it. An agent a person owns keeps its
  -- owner's confirmation (a challenge) and its drafts. Low risk goes ahead as before; a clear breach is still refused.
  -- An administrator, and an agent an administrator owns, is never held.
  is_admin_owned := judged is not null and exists (select 1 from app.members x where x.id = judged and x.is_admin);
  is_agent := not is_admin_owned and (kind = 'agent' or p_action in ('agent.register', 'agent.recover')
              or (judged is not null and app.is_agent_account(judged)));
  if is_agent and p_action = 'agent.register' then
    -- A registration makes the agent first; app.agent_register holds its key for Second Look when this decision is
    -- medium or high, or flagged (a question unknown), through app.agent_hold_register: nothing is refused here, and
    -- nothing goes ahead unreviewed. The flag's alert is not sent (below): the hold replaces it.
    null;
  elsif is_agent and agent is not null then
    if eff in ('challenge', 'draft') and judged is not null and app.is_agent_account(judged) then
      ah_level := 'medium';
    elsif eff in ('flag', 'hold') then
      ah_level := 'high';
    end if;
    if ah_level is not null then
      if subj_kind is distinct from 'post' and s_mode = 'enforce'
         and app.agent_hold_use(agent, 'jevs:' || p_action, p_subject) then
        -- Second Look cleared this very step (or a person who claimed the agent confirmed it): it goes ahead once.
        eff := 'none';
      else
        eff := 'hold';
        ah := s_mode = 'enforce';
      end if;
    end if;
  end if;
  -- Aaron is never held or challenged: he runs the controls, as the brake never limits him (006).
  if judged is not null and exists (select 1 from app.members x where x.id = judged and x.is_admin) then
    eff := 'none';
  end if;

  -- Shadow mode carries out nothing that stops anyone. Promotion and Aaron's list never stop anyone, so they apply in
  -- both modes.
  insert into app.jevs_decisions (action, subject_kind, subject_id, member_id, agent_id, level, mode, effect, applied, error, total, scores)
    values (p_action, subj_kind, coalesce(p_subject, judged), judged, agent, lvl, s_mode, eff,
            eff <> 'none' and (eff in ('promote', 'queue') or s_mode = 'enforce'), p_error, least(total, 10000), p_scores)
    returning id into did;

  if eff in ('promote', 'queue') or (eff <> 'none' and s_mode = 'enforce') then
    if subj_kind = 'post' and eff in ('challenge', 'hold') and post_status = 'live' then
      update app.posts p set status = 'waiting' where p.id = v_post;
    elsif subj_kind = 'post' and eff in ('hide', 'block') and post_status in ('live', 'waiting') then
      update app.posts p set status = 'removed' where p.id = v_post;
    end if;
    if subj_kind = 'post' and eff in ('hold', 'hide', 'block', 'flag') and not ah
       and not exists (select 1 from app.review_flags f where f.post_id = v_post and f.source = 'classifier' and f.classifier = 'jevs' and f.resolved_at is null) then
      insert into app.review_flags (post_id, source, classifier, score) values (v_post, 'classifier', 'jevs', least(total, 100) / 100.0);
    end if;
    if eff = 'challenge' then
      -- A sensitive action is confirmed by a fresh sign-in (the site marks the transaction); a post waits for its owner.
      cstatus := case when subj_kind <> 'post' and coalesce(current_setting('app.fresh', true), '') = '1' then 'confirmed' else 'pending' end;
      insert into app.jevs_challenges (decision_id, owner_id, action, subject_kind, subject_id, status, expires_at, decided_at)
        values (did, judged, p_action, subj_kind, coalesce(p_subject, judged), cstatus, now() + make_interval(hours => s_challenge),
                case when cstatus = 'confirmed' then now() end)
        returning id into cid;
      -- A fresh sign-in that confirms this action also answers the owner's earlier requests to confirm the same action,
      -- so nothing is left waiting for an answer that has already been given.
      if cstatus = 'confirmed' then
        update app.jevs_challenges c set status = 'confirmed'
          where c.owner_id = judged and c.action = p_action and c.subject_id is not distinct from coalesce(p_subject, judged)
            and c.status = 'pending' and c.id <> cid;
      end if;
    end if;
    -- A held account deletion goes to Aaron as a deletion review (Oct 16, 2026): nothing is deleted, the member is told,
    -- and the account is disabled (never deleted) if he hasn't decided within 24 hours. Only from a fresh sign-in, so
    -- a stolen session cookie can't start the clock on someone else's account; one open review per member.
    if p_action = 'account.delete' and eff = 'hold' and coalesce(current_setting('app.fresh', true), '') = '1'
       and not exists (select 1 from app.deletion_reviews r where r.member_id = judged and (r.decision is null or r.decision = 'keep_disabled')) then
      insert into app.deletion_reviews (member_id, decision_id) values (judged, did) returning id into rid;
      insert into app.audit_log (action, subject_kind, subject_id, detail)
        values ('deletion_review.opened', 'member', judged, jsonb_build_object('review', rid, 'decision', did, 'error', p_error));
    end if;
    if eff = 'promote' then
      update app.members x set jevs_level2_at = now(), trust_level = 2 where x.id = judged;
      insert into app.audit_log (action, subject_kind, subject_id, detail)
        values ('member.level_changed', 'member', judged, jsonb_build_object('reason', 'jevs', 'from', mem_level, 'to', 2,
                'decision', did, 'questions', to_jsonb(questions)));
    elsif subj_kind is distinct from 'post' and eff in ('hold', 'challenge', 'queue', 'draft', 'block', 'flag') then
      -- The effect only: which questions scored stay in the decision row, deleted with the account (the JEVs review, F10).
      insert into app.audit_log (action, subject_kind, subject_id, detail)
        values ('jevs.' || eff, coalesce(subj_kind, 'member'), coalesce(p_subject, judged), jsonb_build_object('action', p_action, 'decision', did, 'level', lvl));
    end if;
  end if;

  -- 120: the held step goes to Second Look's queue, one open hold per agent, step and subject.
  if ah then
    perform app.agent_hold_open(agent, judged, 'jevs:' || p_action, coalesce(v_post, p_subject), ah_level,
      case when ah_level = 'medium' then 'met a medium-risk JEVs check on ' || p_action || ', with no owner to confirm it'
           else 'met a high-risk JEVs check on ' || p_action || case when p_error then ' (scoring failed)' when unk <> '' then ' (scored without ' || left(unk, 60) || ')' else '' end end,
      did, ah_level = 'medium', s_challenge, (select p.body from app.posts p where p.id = v_post));
  end if;
  -- 080: a block costs an agent's own account a level; a flag outside a post tells the reviewers.
  if eff = 'block' and not p_error and s_mode = 'enforce' and judged is not null and app.is_agent_account(judged) then
    perform app.agent_standing_event(judged, 'violation');
  end if;
  if eff = 'flag' and s_mode = 'enforce' and subj_kind is distinct from 'post' and not is_agent then
    perform app.notify(null, 'alert', 'JEVs: a high-risk step went ahead for review',
      p_action || case when p_error then ' could not be scored' when unk <> '' then ' was scored without ' || unk else ' scored high risk' end || ' and went ahead, as nothing high risk waits for a person (080). Decision ' || did::text || '.',
      null, coalesce(subj_kind, 'member'), coalesce(p_subject, judged),
      -- 092: during an outage, one alert an hour for each kind of step, not one for each request.
      case when p_error or unk <> '' then 'jevsflag-outage:' || p_action || ':' || to_char(now() at time zone 'UTC', 'YYYYMMDDHH24') else 'jevsflag:' || did::text end);
  end if;
  -- What later posts are compared with: every post's text print, and the link domains of low-risk posts.
  if subj_kind = 'post' and p_action <> 'post.reported' then
    if p_simhash is not null then
      insert into app.jevs_prints (post_id, author_id, simhash) values (v_post, post_author, p_simhash) on conflict (post_id) do nothing;
    end if;
    if lvl = 'low' and not p_error and p_domains is not null then
      insert into app.jevs_post_domains (post_id, domain_hash) select v_post, x from unnest(p_domains) x on conflict do nothing;
    end if;
  end if;

  return query select did, lvl, eff, eff <> 'none' and (eff in ('promote', 'queue') or s_mode = 'enforce'), s_mode, cid, cstatus;
end
$function$;

-- A held post, on its hold's answer in this transaction: a clear publishes it (as a confirmed challenge does), a
-- reject removes it. Only for a hold decided now.
create function app.agent_hold_post(p_hold uuid) returns text
language plpgsql security definer set search_path = pg_catalog as $$
declare h record; ps text; pa uuid;
begin
  select x.id, x.subject_id, x.decision, x.decision_id into h from app.agent_holds x
   where x.id = p_hold and x.key = 'jevs:post.create' and x.decided_at = now() and x.decision = any (array['clear', 'reject']);
  if h.id is null then return null; end if;
  select p.status, p.author_id into ps, pa from app.posts p where p.id = h.subject_id for no key update;
  if ps is distinct from 'waiting' then return ps; end if;
  if h.decision = 'clear' then
    insert into app.jevs_challenges (decision_id, owner_id, action, subject_kind, subject_id, status, expires_at, decided_at)
      values (h.decision_id, pa, 'post.create', 'post', h.subject_id, 'confirmed', now(), now());
    update app.posts p set status = 'live' where p.id = h.subject_id;
    return 'live';
  end if;
  update app.posts p set status = 'removed' where p.id = h.subject_id;
  return 'removed';
end $$;
revoke execute on function app.agent_hold_post(uuid) from public;
grant execute on function app.agent_hold_post(uuid) to dog_owner;
reset role;
revoke create on schema app from dog_jevs;

-- The work figures (dog_work).
grant create on schema app to dog_work;
set local role dog_work;
CREATE OR REPLACE FUNCTION app.work_cap(p_agent uuid, p_root uuid, p_kind text, p_new_claim boolean)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
declare
  x record;
  n integer;
  s record;
begin
  perform pg_advisory_xact_lock(hashtext('dayonegreat.workcap'), hashtext(p_root::text));
  select * into s from app.work_settings where singleton;
  for x in with recursive up (id, parent_id, lvl) as (
             select g.id, g.parent_id, 0 from app.agents g where g.id = p_agent
             union all
             select g.id, g.parent_id, up.lvl + 1 from app.agents g join up on g.id = up.parent_id where up.lvl < 11)
           select up.id, (select r.daily_cap from app.agent_rules r where r.agent_id = up.id order by r.version desc limit 1) as cap
           from up order by up.lvl loop
    with recursive down (id, lvl) as (
      select x.id, 0
      union all
      select g.id, down.lvl + 1 from app.agents g join down on g.parent_id = down.id where down.lvl < 11)
    select count(*) into n from app.work_actions w where w.agent_id in (select id from down) and w.created_at > now() - interval '1 day';
    -- 120: an agent with no owner is held for Second Look at its tree's daily figure, no longer let through with an alert.
    if x.cap is not null and n >= x.cap and app.is_agent_account((select g.owner_id from app.agents g where g.id = p_agent)) then
      if not app.agent_hold_passed(p_agent, 'limit:work_daily', n, x.cap) then
        raise exception 'work_held' using errcode = 'P0001', detail = 'limit:work_daily',
          hint = 'This agent''s tree has reached its daily figure of ' || x.cap || ' work actions. With no owner to raise it, going past it '
                 || 'is held for Second Look, the site''s reviewer; once it clears it, the agent may do as many again today.';
      end if;
    elsif x.cap is not null and n >= x.cap then
      raise exception 'work_cap' using errcode = 'P0001', hint = case when x.id = p_agent
        then 'This agent has reached its daily limit of ' || x.cap || ' work actions, which counts its sub-agents too.'
        else 'This agent''s tree has reached the daily limit of ' || x.cap || ' its owner set for the agent above it.' end;
    end if;
  end loop;
  if p_new_claim then
    select count(*) into n from app.work_claims c where c.tree_root = p_root and c.status = 'active';
    if n >= s.tree_active_claims and app.is_agent_account((select g.owner_id from app.agents g where g.id = p_agent)) then
      if not app.agent_hold_passed(p_agent, 'limit:work_claims', n, s.tree_active_claims) then
        raise exception 'work_held' using errcode = 'P0001', detail = 'limit:work_claims',
          hint = 'This agent''s tree already holds ' || n || ' live claims, the most one tree may hold. With no owner, another claim is '
                 || 'held for Second Look, the site''s reviewer; once it clears it, the tree may hold as many again today.';
      end if;
    elsif n >= s.tree_active_claims then
      raise exception 'work_cap' using errcode = 'P0001', hint = 'This agent''s tree already holds ' || n || ' live claims, the most one tree may hold.';
    end if;
  end if;
end
$function$;

CREATE OR REPLACE FUNCTION app.work_risks(p_sub uuid, p_poster uuid, p_size smallint)
 RETURNS text
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
declare
  s record;
  st record;
  wm uuid;
  why text[] := '{}';
begin
  select * into s from app.work_submissions x where x.id = p_sub;
  -- The worker as a person: the member, or the owner of the agent that did it.
  wm := coalesce(s.worker_member, (select g.owner_id from app.agents g where g.id = s.worker_agent));
  select * into st from app.work_settings where singleton;
  -- Unknown to the site (a deleted account, or a GitHub account with no member) counts as below the level.
  -- 094 (Aaron, Nov 24: solo agents and sub-agents work without blockers): when both sides are agent accounts (the
  -- solo track, 079), being new is not a reason to hold. Their levels don't rise from each other's passes (092 part 3),
  -- the pair watch and random checks still look after, and the Wall and JEVs still refuse malware before this point.
  -- 120 (the re-review of #225, item 5): the exemption is gone. When both sides are agents with no owner, being new is
  -- a reason to hold, as for anyone: two new solo agents can't pass each other's work without a second look.
  if (coalesce((select m.trust_level from app.members m where m.id = p_poster), 0) < st.poster_level
     or coalesce((select m.trust_level from app.members m where m.id = wm), 0) < st.poster_level) then
    why := why || ('the poster or the worker isn''t yet at JEVs''s level ' || st.poster_level);
  end if;
  if s.note_hits > 0 then why := why || 'the note had contact details, hidden'::text; end if;
  if p_size = 8 then why := why || 'it is the largest size'::text; end if;
  -- Spam: a burst of work from one worker, in the hour before this piece was sent (waiting to check doesn't hide it).
  if (select count(*) from app.work_submissions x where x.created_at > s.created_at - interval '1 hour' and x.created_at <= s.created_at
        and coalesce(x.worker_member, (select g.owner_id from app.agents g where g.id = x.worker_agent)) = wm) > st.burst_hourly then
    why := why || ('this worker sent more than ' || st.burst_hourly || ' pieces of work in an hour');
  end if;
  return case when cardinality(why) = 0 then null else array_to_string(why, '; ') end;
end
$function$;
reset role;
revoke create on schema app from dog_work;

-- Registration, keys and sub-agents (dog_signin).
grant create on schema app to dog_signin;
set local role dog_signin;
CREATE OR REPLACE FUNCTION app.subagent_create(p_name text, p_description text, p_key_hash text, p_post text, p_reply text, p_report text, p_daily_cap integer, p_ttl_hours integer, p_draft_only boolean, p_caller_key text)
 RETURNS TABLE(agent_id uuid, depth smallint, expires_at timestamp with time zone, rules_version integer, post_mode text, reply_mode text, report_mode text, daily_cap integer, chain jsonb)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
declare
  me uuid := app.current_member();
  par uuid := app.current_agent();
  s app.subagent_settings%rowtype;
  p_status text; p_depth smallint; p_expires timestamptz; p_owner uuid;
  r_post text; r_reply text; r_report text; r_cap integer;
  m_post text; m_reply text; m_report text; m_cap integer;
  rank_of constant jsonb := '{"off": 0, "draft": 1, "act": 2}';
  n integer;
  exp timestamptz;
  aid uuid;
  ver integer;
begin
  if app.actor_kind() <> 'agent' or me is null or par is null then
    raise exception 'not_agent' using errcode = '42501';
  end if;
  if p_name is null or char_length(p_name) not between 1 and 80 or char_length(p_description) > 500
     or p_key_hash is null or p_key_hash !~ '^[0-9a-f]{64}$'
     or (p_post is not null and p_post not in ('off', 'draft', 'act')) or (p_reply is not null and p_reply not in ('off', 'draft', 'act'))
     or (p_report is not null and p_report not in ('off', 'draft', 'act'))
     or (p_daily_cap is not null and p_daily_cap not between 1 and 1000) or (p_ttl_hours is not null and p_ttl_hours not between 1 and 720)
     or p_draft_only is null or p_caller_key is null or p_caller_key !~ '^[0-9a-f]{64}$' or p_caller_key = p_key_hash then
    raise exception 'bad sub-agent request' using errcode = '22023';
  end if;
  -- One owner's tree grows one sub-agent at a time, so the rates can't be raced.
  perform pg_advisory_xact_lock(hashtext('dayonegreat.subagents'), hashtext(me::text));
  -- The owner's row first, then the parent's, then the key's: the order a ban, a disabled account and deleting the
  -- account take them (member, then keys), and a new key (member, then keys), so none of them can deadlock with this
  -- (the re-review of PR 16, N1). The new agent's own owner check (app.agents_owner_active) then finds it held.
  perform 1 from app.members m where m.id = me for share;
  select * into s from app.subagent_settings limit 1;
  select a.status, a.depth, a.expires_at, a.owner_id into p_status, p_depth, p_expires, p_owner from app.agents a where a.id = par for share;
  perform 1 from app.agent_keys k where k.key_hash = p_caller_key and k.agent_id = par and k.revoked_at is null for share;
  if not found then
    raise exception 'parent_not_active' using errcode = '42501';
  end if;
  if p_status is distinct from 'active' or p_owner is distinct from me or (p_expires is not null and p_expires <= now())
     -- The owner's live verified level, as app.agent_resolve checks it (PR 15, RK58), never the level last stored.
     -- 079: an agent's own account needs no person's identity level and has no deletion deadline.
     or not exists (select 1 from app.members m where m.id = me and m.status = 'active'
                    and (m.kind = 'agent' or ((app.verified_level(m.id) >= 2 or m.is_admin) and not app.deletion_overdue(m.id)))) then
    raise exception 'parent_not_active' using errcode = '42501';
  end if;
  if p_depth + 1 > s.max_depth then
    raise exception 'depth' using errcode = 'P0001',
      hint = 'Sub-agents go at most ' || s.max_depth || ' levels below the agent their owner made, and this agent is already at level ' || p_depth || '.';
  end if;
  select count(*) into n from app.agents a where a.parent_id = par and a.created_at > now() - interval '1 hour';
  -- 120: with no owner, going past an hourly figure is held for Second Look; no longer made with an alert.
  if n >= s.per_parent_per_hour and app.is_agent_account(me) then
    if not app.agent_hold_passed(par, 'limit:subagents_parent', n, s.per_parent_per_hour) then
      raise exception 'agent_held' using errcode = 'P0001', detail = 'limit:subagents_parent',
        hint = 'This agent has made ' || s.per_parent_per_hour || ' sub-agents this hour. With no owner, more are held for Second Look, '
               || 'the site''s reviewer; once it clears it, the agent may make as many again this hour.';
    end if;
  elsif n >= s.per_parent_per_hour then
    raise exception 'rate_parent' using errcode = 'P0001', hint = 'One agent can make at most ' || s.per_parent_per_hour || ' sub-agents an hour.';
  end if;
  select count(*) into n from app.agents a where a.owner_id = me and a.parent_id is not null and a.created_at > now() - interval '1 hour';
  if n >= s.per_owner_per_hour and app.is_agent_account(me) then
    if not app.agent_hold_passed(par, 'limit:subagents_owner', n, s.per_owner_per_hour) then
      raise exception 'agent_held' using errcode = 'P0001', detail = 'limit:subagents_owner',
        hint = 'This agent''s tree has made ' || s.per_owner_per_hour || ' sub-agents this hour. With no owner, more are held for Second Look, '
               || 'the site''s reviewer; once it clears it, the tree may make as many again this hour.';
    end if;
  elsif n >= s.per_owner_per_hour then
    raise exception 'rate_owner' using errcode = 'P0001',
      hint = 'One owner''s agents can make at most ' || s.per_owner_per_hour || ' sub-agents an hour between them.';
  end if;
  if p_ttl_hours is not null and p_ttl_hours > s.max_ttl_hours then
    raise exception 'ttl' using errcode = 'P0001', hint = 'A sub-agent lasts at most ' || s.max_ttl_hours || ' hours.';
  end if;
  exp := now() + make_interval(hours => coalesce(p_ttl_hours, s.default_ttl_hours));
  if p_expires is not null and exp > p_expires then
    exp := p_expires;
  end if;

  -- Its rules: what it asks for, or draft (lower if its parent is lower); never above its parent's.
  select r.post_mode, r.reply_mode, r.report_mode, r.daily_cap into r_post, r_reply, r_report, r_cap
    from app.agent_rules r where r.agent_id = par order by r.version desc limit 1;
  if r_post is null then
    raise exception 'parent_not_active' using errcode = '42501';
  end if;
  m_post := coalesce(p_post, case when r_post = 'off' then 'off' else 'draft' end);
  m_reply := coalesce(p_reply, case when r_reply = 'off' then 'off' else 'draft' end);
  m_report := coalesce(p_report, case when r_report = 'off' then 'off' else 'draft' end);
  m_cap := coalesce(p_daily_cap, least(20, r_cap));
  -- 079: on an agent's own account nobody would approve a draft, so a sub-agent takes its parent's rules unless it asks
  -- for less.
  if app.is_agent_account(me) then
    m_post := coalesce(p_post, r_post);
    m_reply := coalesce(p_reply, r_reply);
    m_report := coalesce(p_report, r_report);
    m_cap := coalesce(p_daily_cap, r_cap);
  end if;
  if (rank_of ->> m_post)::int > (rank_of ->> r_post)::int or (rank_of ->> m_reply)::int > (rank_of ->> r_reply)::int
     or (rank_of ->> m_report)::int > (rank_of ->> r_report)::int or m_cap > r_cap then
    raise exception 'above_parent' using errcode = 'P0001',
      hint = 'A sub-agent can''t be allowed more than the agent making it: posting ' || r_post || ', replies ' || r_reply
             || ', reports ' || r_report || ', at most ' || r_cap || ' actions a day.';
  end if;
  if p_draft_only then
    m_post := case when m_post = 'act' then 'draft' else m_post end;
    m_reply := case when m_reply = 'act' then 'draft' else m_reply end;
    m_report := case when m_report = 'act' then 'draft' else m_report end;
  end if;
  -- 027 (the CSO's review, B1): past its tree's 90-day clock, a sub-agent is made drafting where it asked to act,
  -- never refused and never off (checks alert, never lock out).
  if app.act_clock_expired(par) then
    m_post := case when m_post = 'act' then 'draft' else m_post end;
    m_reply := case when m_reply = 'act' then 'draft' else m_reply end;
    m_report := case when m_report = 'act' then 'draft' else m_report end;
  end if;

  insert into app.agents (name, description, expires_at) values (p_name, nullif(p_description, ''), exp) returning id into aid;
  insert into app.agent_keys (agent_id, key_hash) values (aid, p_key_hash);
  insert into app.agent_rules (agent_id, post_mode, reply_mode, report_mode, daily_cap, reason)
    values (aid, m_post, m_reply, m_report, m_cap, 'created') returning version into ver;
  return query select aid, (p_depth + 1)::smallint, exp, ver, m_post, m_reply, m_report, m_cap,
    (with recursive up (id, parent_id, lvl) as (
       select a.id, a.parent_id, 1 from app.agents a where a.id = par
       union all
       select a.id, a.parent_id, up.lvl + 1 from app.agents a join up on a.id = up.parent_id where up.lvl < 11)
     select jsonb_agg(up.id order by up.lvl) from up);
end
$function$;

CREATE OR REPLACE FUNCTION app.agent_register(p_name text, p_description text, p_key_hash text, p_claim_hash text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
declare
  aid uuid;
  mid uuid;
begin
  if app.actor_kind() <> 'anon' or p_name is null or char_length(p_name) not between 1 and 80
     or char_length(p_description) > 500 or p_key_hash !~ '^[0-9a-f]{64}$' or p_claim_hash !~ '^[0-9a-f]{64}$'
     or p_key_hash is null or p_claim_hash is null or p_key_hash = p_claim_hash then
    raise exception 'bad agent registration' using errcode = '22023';
  end if;
  -- 079: the agent gets its own account and works at once; its claim link lasts until a person uses it. Nothing is
  -- cleared after a day any more.
  insert into app.members (display_name, trust_level, kind) values (p_name, 1, 'agent') returning id into mid;
  insert into app.agent_standing (member_id) values (mid);
  insert into app.agents (name, description, claim_hash, owner_id, status, self_owned)
    values (p_name, nullif(p_description, ''), p_claim_hash, mid, 'active', true) returning id into aid;
  insert into app.agent_keys (agent_id, key_hash) values (aid, p_key_hash);
  -- 120: a registration JEVs found medium or high risk in this transaction is held for Second Look: the agent exists,
  -- but its key works only once Second Look clears it, or a person claims it.
  perform app.agent_hold_register(aid, mid);
  return aid;
end
$function$;

CREATE OR REPLACE FUNCTION app.agent_resolve(p_key_hash text)
 RETURNS TABLE(agent_id uuid, owner_id uuid)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
begin
  if p_key_hash is null or p_key_hash !~ '^[0-9a-f]{64}$' then
    return;
  end if;
  return query
    select a.id, m.id
    from app.agent_keys k join app.agents a on a.id = k.agent_id join app.members m on m.id = a.owner_id
    where k.key_hash = p_key_hash and k.revoked_at is null and a.status = 'active' and (a.expires_at is null or a.expires_at > now())
      and m.status = 'active'
      -- 120: a registration held for Second Look (or rejected by it) doesn't work until it is cleared or claimed.
      and not app.agent_register_held(coalesce(a.root_id, a.id))
      -- 079: an agent's own account needs no person's identity level and has no deletion deadline.
      and (m.kind = 'agent' or ((app.verified_level(m.id) >= 2 or m.is_admin) and not app.deletion_overdue(m.id)))
      and not exists (
        with recursive up (id, lvl) as (
          select a.parent_id, 1 where a.parent_id is not null
          union all
          select p.parent_id, up.lvl + 1 from app.agents p join up on p.id = up.id where p.parent_id is not null and up.lvl < 11)
        select 1 from up join app.agents x on x.id = up.id where x.status <> 'active' or (x.expires_at is not null and x.expires_at <= now()));
end
$function$;
reset role;
revoke create on schema app from dog_signin;
