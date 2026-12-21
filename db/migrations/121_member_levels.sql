-- 121 A level nobody gave: the rule counts the agent track, and the system corrects what it finds (Aaron, Dec 20: the
-- system acts, it doesn't send notices). 032's rule b ("no active member's level is above what an approved path gives")
-- predates 079, where an agent registering on its own account gets level 1 and earns more through app.agent_standing.
-- The rule left that path out, so every agent account at its earned level was reported every day (16 on Dec 20, all at
-- level 1 with standing 1; checked read-only on production) and nothing was changed.
--   Now: app.member_level_allowed is the one place that says what the approved paths give (verified methods, automatic
-- level 2, an agent account's standing, an administrator's setting, a buyer's cap of 1), and the hourly check brings any
-- active member above it down to it, writing member.level_corrected to the audit log with the old level so it can be
-- undone. Bounds (harness/ACTIVE-DEFENSE.md): an administrator is never lowered (reported instead); more than 10 in one
-- run changes none and reports (the breaker); a correction on an account that stood at level 3 is told within its hour
-- (one notice per hour, invariant:b3:YYYYMMDDHH).
-- Sign-in is never touched: only the level comes down.

reset role;
set local role dog_owner;

-- ---- 1. What the approved paths give, and the correction (sign-in's role sets levels: 002, 079, 080) ----
grant create on schema app to dog_signin;
set local role dog_signin;

create function app.member_level_allowed(p_member uuid)
returns smallint
language sql stable security definer set search_path = pg_catalog
as $$
  select (case when exists (select 1 from app.identities i where i.member_id = m.id and i.provider = 'buyer') then least(x.v, 1)
               else x.v end)::smallint
  from app.members m
  cross join lateral (select coalesce(m.level_set_by_admin::integer, greatest(
      (select coalesce(max(i.level), 0)::integer from app.identities i where i.member_id = m.id),
      case when m.jevs_level2_at is not null then 2 else 0 end,
      -- 079: an agent account starts at 1 and earns more through its standing; the account's scale stops at 3.
      case when m.kind = 'agent' then least(coalesce((select s.level::integer from app.agent_standing s where s.member_id = m.id), 1), 3)
           else 0 end)) as v) x
  where m.id = p_member
$$;
revoke execute on function app.member_level_allowed(uuid) from public;

-- Brings every active member who isn't an administrator down to what the approved paths give, at most p_cap of them in
-- one call (more changes none: r_tripped). Returns how many were over, how many it corrected, how many of those stood at
-- level 3, and how many administrators were over (never changed).
create function app.member_levels_correct(p_cap integer)
returns table (r_over integer, r_corrected integer, r_trusted integer, r_admins integer, r_tripped boolean)
language plpgsql security definer set search_path = pg_catalog
as $$
declare
  x record;
  n_over integer;
  n_admin integer;
  n_fix integer := 0;
  n_trust integer := 0;
begin
  select count(*) filter (where not m.is_admin), count(*) filter (where m.is_admin) into n_over, n_admin
  from app.members m where m.status = 'active' and m.trust_level > app.member_level_allowed(m.id);
  if n_over > greatest(coalesce(p_cap, 0), 0) then
    return query select n_over, 0, 0, n_admin, true;
    return;
  end if;
  for x in select m.id, m.trust_level as was, app.member_level_allowed(m.id) as allowed from app.members m
           where m.status = 'active' and not m.is_admin and m.trust_level > app.member_level_allowed(m.id)
           order by m.id for update of m loop
    update app.members m set trust_level = x.allowed where m.id = x.id and m.trust_level = x.was and not m.is_admin;
    if found then
      n_fix := n_fix + 1;
      if x.was >= 3 then
        n_trust := n_trust + 1;
      end if;
      insert into app.audit_log (action, subject_kind, subject_id, detail)
        values ('member.level_corrected', 'member', x.id, jsonb_build_object('from', x.was, 'to', x.allowed,
                'rule', 'invariant:b', 'why', 'no approved path gives this level (121)'));
    end if;
  end loop;
  return query select n_over, n_fix, n_trust, n_admin, false;
end
$$;
revoke execute on function app.member_levels_correct(integer) from public;
grant execute on function app.member_levels_correct(integer) to dog_jevs;

reset role;
set local role dog_owner;
revoke create on schema app from dog_signin;

-- ---- 2. The hourly rule checks: 032's function, unchanged but for rule b ----
grant create on schema app to dog_jevs;
set local role dog_jevs;
create or replace function app.invariants_check()
returns boolean
language plpgsql security definer set search_path = pg_catalog
as $$
declare
  s record;
  lv record;
  n integer;
  st text;
  today text := to_char(now() at time zone 'UTC', 'YYYYMMDD');
begin
  -- At most once an hour, one run at a time; anyone may ask (the timer route is open), so asking costs one row read.
  select t.last_at into s from app.invariant_slot t where t.singleton for update skip locked;
  if not found or (s.last_at is not null and s.last_at > now() - interval '55 minutes') then
    return false;
  end if;
  update app.invariant_slot set last_at = now() where singleton;
  begin
    -- a. Every administrator was made one through a recorded promotion.
    select count(*) into n from app.members m
    where m.is_admin and m.status = 'active'
      and not exists (select 1 from app.audit_log l where l.action = 'admin.set' and l.subject_kind = 'member' and l.subject_id = m.id);
    if n > 0 then
      perform app.notify(null, 'alert', 'A rule that must never break: an administrator nobody promoted',
        n || ' active administrator account(s) have no recorded promotion in the audit log. Every legitimate way of making '
        || 'an administrator records one. Check who it is on /controls. Nothing was changed.', '/controls', null, null, 'invariant:a:' || today);
    end if;
    -- b (121). No active member's level is above what an approved path gives: a verified method (counted at its full
    --    level here; the stored level only comes down at the member's next request), automatic level 2, an agent
    --    account's own earned standing (079), or an administrator's setting. 032 left the agent track out, so every
    --    agent account at its earned level 1 was reported each day. A level no path gives is now brought down to the
    --    level the paths give, at once, and recorded (app.member_levels_correct). Only what it did not correct is
    --    reported: an administrator (never lowered automatically), or more than 10 in one run (the breaker: a jump
    --    that size more likely means this rule is wrong, so nothing is changed). A correction on an account that stood
    --    at level 3 is told the same hour (harness/ACTIVE-DEFENSE.md, what reaches Aaron, item 4).
    select * into lv from app.member_levels_correct(10);
    if lv.r_admins > 0 or lv.r_tripped then
      perform app.notify(null, 'alert', 'A rule that must never break: a level nobody gave',
        case when lv.r_tripped then lv.r_over || ' active member(s) have a level above what their sign-in methods, automatic level 2, '
          || 'their agent standing or your own setting give: more than the 10 the check corrects on its own in one run, so it '
          || 'changed none (a jump that size more likely means the rule is wrong). ' else '' end
        || case when lv.r_admins > 0 then lv.r_admins || ' administrator account(s) have a level above what an approved path gives; '
          || 'an administrator is never lowered automatically. ' else '' end
        || 'Check who it is on /controls.', '/controls', null, null, 'invariant:b:' || today);
    end if;
    if lv.r_trusted > 0 then
      perform app.notify(null, 'alert', 'A level nobody gave was corrected on a trusted account',
        lv.r_trusted || ' account(s) at level 3 had a level no approved path gives, and were brought down to the level their '
        || 'paths give. Each change is in the audit log (member.level_corrected) with its old level, so it can be undone.',
        -- Keyed by the hour (UTC), not the day, so a correction in a later hour is told too. A notice key takes no
        -- spaces (011's check), hence YYYYMMDDHH24.
        '/controls', null, null, 'invariant:b3:' || to_char(now() at time zone 'UTC', 'YYYYMMDDHH24'));
    end if;
    -- c. A sub-agent has its parent's owner and a daily cap no higher than its parent's.
    select count(*) into n from app.agents c join app.agents p on p.id = c.parent_id
    where c.status = 'active' and p.status = 'active'
      and (c.owner_id is distinct from p.owner_id
           or (select r.daily_cap from app.agent_rules r where r.agent_id = c.id order by r.version desc limit 1)
              > (select r.daily_cap from app.agent_rules r where r.agent_id = p.id order by r.version desc limit 1));
    if n > 0 then
      perform app.notify(null, 'alert', 'A rule that must never break: a sub-agent outside its parent''s limits',
        n || ' active sub-agent(s) have another owner than their parent, or a higher daily cap than their parent. '
        || 'Nothing was changed.', '/controls', null, null, 'invariant:c:' || today);
    end if;
    -- d. No session lasts more than 30 days.
    select count(*) into n from app.sessions x where x.expires_at > now() and x.expires_at - x.created_at > interval '30 days 1 hour';
    if n > 0 then
      perform app.notify(null, 'alert', 'A rule that must never break: a session longer than 30 days',
        n || ' live session(s) last more than 30 days. Nothing was changed.', '/controls', null, null, 'invariant:d:' || today);
    end if;
    -- e. No agent sent more posts and drafts in the last 24 hours than the highest daily cap it had in that time
    --    (counted as app.agent_actions_today counts, 008).
    with sent as (
      select x.agent_id, count(*) as k from (
        select p.agent_id from app.posts p where p.agent_id is not null and p.delegation = 'rules' and p.created_at > now() - interval '1 day'
        union all
        select d.agent_id from app.agent_drafts d where d.created_at > now() - interval '1 day') x
      group by x.agent_id)
    select count(*) into n from sent
    where sent.k > greatest(
      (select coalesce(max(r.daily_cap), 0) from app.agent_rules r where r.agent_id = sent.agent_id and r.created_at > now() - interval '1 day'),
      coalesce((select r.daily_cap from app.agent_rules r where r.agent_id = sent.agent_id and r.created_at <= now() - interval '1 day'
                order by r.version desc limit 1), 0));
    if n > 0 then
      perform app.notify(null, 'alert', 'A rule that must never break: an agent over its daily cap',
        n || ' agent(s) sent more posts and drafts in the last 24 hours than their daily cap allowed. Nothing was changed.',
        '/controls', null, null, 'invariant:e:' || today);
    end if;
    -- f. JEVs's settings are complete and ordered.
    select count(*) into n from (
      select max(case when s2.key = 'mode' then s2.value end) as mode,
             max(case when s2.key = 'medium_any' then s2.value end)::integer as ma, max(case when s2.key = 'high_any' then s2.value end)::integer as ha,
             max(case when s2.key = 'medium_total' then s2.value end)::integer as mt, max(case when s2.key = 'high_total' then s2.value end)::integer as ht
      from app.jevs_settings s2) z
    where z.mode is null or z.ma is null or z.ha is null or z.mt is null or z.ht is null or z.ma >= z.ha or z.mt >= z.ht;
    if n > 0 then
      perform app.notify(null, 'alert', 'A rule that must never break: JEVs''s settings',
        'JEVs''s settings are incomplete or out of order (a setting missing, or a medium threshold not below its high one). Nothing was changed.',
        '/controls', null, null, 'invariant:f:' || today);
    end if;
    update app.invariant_slot set last_ok_at = now(), failures = 0 where singleton;
  exception when query_canceled or others then
    -- The checks' alerts are undone; the slot stays taken (above), so a failing check runs again in an hour, not every
    -- minute. A statement-timeout cancel (57014) is caught by name, since "others" leaves it out.
    get stacked diagnostics st = returned_sqlstate;
    update app.invariant_slot set failures = failures + 1, last_failure_state = left(st, 5) where singleton;
    perform app.notify(null, 'alert', 'The hourly rule checks failed',
      'The checks of the rules that must never break failed (error ' || coalesce(left(st, 5), 'unknown') || '). They run again '
      || 'in an hour. Nothing was stopped.', '/controls', null, null, 'invariant:failed:' || today);
  end;
  return true;
end
$$;
revoke execute on function app.invariants_check() from public;
grant execute on function app.invariants_check() to dog_app;

set local role dog_owner;
revoke create on schema app from dog_jevs;
reset role;
