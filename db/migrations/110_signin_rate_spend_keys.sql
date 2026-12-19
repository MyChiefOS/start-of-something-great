-- 110 Three measurements and one check from the remaining-work inventory (Aaron, Dec 18: "I want a full inventory of
-- what is remaining. I want a large PR that addresses it all.").
--
--   1. The sign-in rate (Aaron, Oct 30: "we need to know that 99.8% of people can login correctly"). Each step of the
--      three ways in is counted by day: counts only, no person, no address, no hash. The site counts each request's
--      outcome (signin/flow.js); a code claimed on GitHub is counted here, by a trigger, when the gate claims it.
--      app.signin_rate reads the last days back for /admin/controls and /api/ready, each lane's rate with its 95%
--      lower bound. It counts attempts, not people: someone who mistypes and then signs in counts one of each.
--   2. Model spend per role a month (harness/FACTS.md, Nov 6: Third Look's model use was inferred and never measured).
--      From what the site already records: the reviewers' calls (app.oversight_calls, each at its role's price when it
--      was booked, 077), and Third and Second Look's answered calls (app.tl_reviews, app.sl_decisions) at a stated
--      price per call (app.model_call_prices, an upper bound from Vercel's list prices, checked Dec 18). For the
--      administrator on /admin/controls. No new account, no new service.
--   3. The GitHub gate's check for our own agent keys (guardrails round 2; harness/FACTS.md, Oct 30: "on GitHub our
--      own unique catch is dayonegreat agent keys"). The gate sends the SHA-256 of every dogk_ key in a post; for each
--      that is live, the agent's owner is told to replace it and the administrator gets an alert. Nothing is revoked:
--      the owner decides (checks alert, never lock out). One step further, stated plainly (the security review of
--      4dd89d7, S3): in enforce mode the gate also hides the GitHub comment that holds the live key (reason
--      key_posted), because the key is public there and hiding it protects the owner; in shadow mode nothing is hidden.
--      A discussion can't be hidden, so it alerts. Claude's choice, which Aaron can reverse (harness/PLAN.md). The
--      post's title is scanned as well as its body.
--   4. The digests main's component functions answer with (107's way), since this PR changes every component's
--      function (each now reports requests off its outbound allowlist).

set local role dog_owner;

-- ---- 1. Sign-in steps ----
create table app.signin_steps (
  id uuid primary key default app.uuid_v7(),
  day date not null,
  lane text not null check (lane = any (array['code', 'key_file', 'browser'])),
  step text not null check (step = any (array['started', 'issued', 'claimed', 'finished', 'bad_username', 'no_file', 'pin_format',
    'rate_limited', 'expired', 'no_match', 'wrong_pin', 'paused', 'locked', 'start_again', 'confirm_pin', 'weak_pin', 'bad_proof',
    'no_key', 'cancelled', 'refused', 'declined', 'error'])),
  n integer not null default 0 check (n >= 0),
  -- One of 8 rows per day, lane and step, chosen at random by each write, so busy sign-ins don't all wait on one row
  -- (the security review of 4dd89d7, minor c). Readers sum them.
  shard smallint not null default 0 check (shard between 0 and 7),
  unique (day, lane, step, shard)
);
alter table app.signin_steps enable row level security;
alter table app.signin_steps force row level security;
create policy signin_steps_owner on app.signin_steps for all to dog_owner using (true) with check (true);

-- One request's steps, counted for today (UTC). Unknown lanes or steps are refused by the table's checks. Counts kept
-- 400 days.
create function app.signin_step(p_lane text, p_steps text[])
returns void
language plpgsql security definer set search_path = pg_catalog as $$
declare d date := (now() at time zone 'UTC')::date;
begin
  if p_steps is null or cardinality(p_steps) not between 1 and 3 then raise exception 'bad sign-in step' using errcode = '22023'; end if;
  insert into app.signin_steps as s (day, lane, step, shard, n)
    select d, p_lane, x, floor(random() * 8)::smallint, 1 from (select distinct x from unnest(p_steps) x) y
    on conflict (day, lane, step, shard) do update set n = s.n + 1;
  if extract(minute from now()) = 0 then delete from app.signin_steps s where s.day < d - 400; end if;
end
$$;

-- A code claimed on GitHub (the gate, through app.code_claim): counted once, when it leaves "waiting".
create function app.signin_steps_claimed()
returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
begin
  perform app.signin_step('code', array['claimed']);
  return new;
end
$$;
create trigger code_signins_claimed after update of status on app.code_signins
  for each row when (old.status = 'waiting' and new.status = 'claimed') execute function app.signin_steps_claimed();

-- The last p_days days (1 to 90), today included: each lane's steps, its started and finished attempts, the rate and its
-- 95% lower bound (Wilson), and for codes the two places people stop: before posting the code, and after it was
-- claimed. Counts only; public (/api/ready shows it).
create function app.signin_rate(p_days integer)
returns jsonb
language plpgsql stable security definer set search_path = pg_catalog as $$
declare
  d0 date := (now() at time zone 'UTC')::date - (least(greatest(coalesce(p_days, 30), 1), 90) - 1);
  out jsonb := '{}'::jsonb;
  ln text;
  steps jsonb;
  st bigint; fin bigint; iss bigint; cl bigint;
  all_st bigint := 0; all_fin bigint := 0;
  wilson numeric;
begin
  foreach ln in array array['code', 'key_file', 'browser'] loop
    select coalesce(jsonb_object_agg(s.step, s.n), '{}'::jsonb) into steps
      from (select x.step, sum(x.n)::bigint as n from app.signin_steps x where x.lane = ln and x.day >= d0 group by x.step) s;
    -- A code's attempt starts when it is issued; the other lanes' at each try.
    st := coalesce((steps ->> case when ln = 'code' then 'issued' else 'started' end)::bigint, 0);
    fin := coalesce((steps ->> 'finished')::bigint, 0);
    out := out || jsonb_build_object(ln, jsonb_build_object('steps', steps, 'started', st, 'finished', fin,
      'rate', case when st > 0 then round(least(fin, st)::numeric / st, 4) end,
      'lower_95', case when st > 0 then app.signin_wilson(least(fin, st), st) end));
    if ln = 'code' then
      iss := st; cl := coalesce((steps ->> 'claimed')::bigint, 0);
      out := jsonb_set(out, '{code,stopped_before_posting}', to_jsonb(greatest(iss - cl, 0)));
      out := jsonb_set(out, '{code,stopped_after_claim}', to_jsonb(greatest(cl - fin, 0)));
    end if;
    all_st := all_st + st; all_fin := all_fin + least(fin, st);
  end loop;
  return out || jsonb_build_object('days', least(greatest(coalesce(p_days, 30), 1), 90), 'since', d0,
    'all', jsonb_build_object('started', all_st, 'finished', all_fin,
      'rate', case when all_st > 0 then round(all_fin::numeric / all_st, 4) end,
      'lower_95', case when all_st > 0 then app.signin_wilson(all_fin, all_st) end),
    -- With no failure at all, the fewest finished attempts whose 95% lower bound reaches 99.8% (Wilson): 1,917.
    'target', 0.998, 'attempts_needed_with_no_failure', 1917);
end
$$;

-- The Wilson score interval's lower bound at 95% (z = 1.96) for k successes in n tries, to 4 places.
create function app.signin_wilson(k bigint, n bigint)
returns numeric
language sql immutable set search_path = pg_catalog as $$
  select case when n is null or n <= 0 then null else round(
    ((k::numeric / n) + 1.9208 / n - 1.96 * sqrt(greatest((k::numeric / n) * (1 - k::numeric / n) / n + 0.9604 / (n::numeric * n), 0)))
    / (1 + 3.8416 / n), 4) end
$$;

revoke execute on function app.signin_step(text, text[]), app.signin_steps_claimed(), app.signin_rate(integer),
  app.signin_wilson(bigint, bigint) from public;
grant execute on function app.signin_step(text, text[]), app.signin_rate(integer) to dog_app;

-- ---- 2. Model spend per role a month ----
-- The price of one call for the two roles that don't book their calls in app.oversight_calls, in hundredths of a cent.
-- Changed only by a migration, like 077's prices.
create table app.model_call_prices (
  id uuid primary key default app.uuid_v7(),
  role text not null unique check (role = any (array['third_look', 'second_look'])),
  model text not null check (char_length(model) <= 80),
  centi_cents integer not null check (centi_cents between 1 and 100000),
  basis text not null check (char_length(basis) <= 400)
);
alter table app.model_call_prices enable row level security;
alter table app.model_call_prices force row level security;
create policy model_call_prices_owner on app.model_call_prices for all to dog_owner using (true) with check (true);
insert into app.model_call_prices (role, model, centi_cents, basis) values
  ('third_look', 'mistral/ministral-14b', 22,
   'An upper bound: at most 40,000 characters read (about 10,500 tokens with the questions) and 200 out, at $0.20 a million tokens each way (Vercel AI Gateway list price, checked Dec 18, 2026)'),
  ('second_look', 'mistral/ministral-3b', 1,
   'An upper bound: at most 5,000 characters of post and context (about 2,000 tokens) and a short answer, at $0.10 a million tokens each way (Vercel AI Gateway list price, checked Dec 18, 2026), about 0.2 hundredths of a cent, counted as 1');
-- Reading Third and Second Look's records for the count, as their owner (FORCE ROW LEVEL SECURITY binds the owner).
create policy tl_reviews_owner_read on app.tl_reviews for select to dog_owner using (true);
create policy sl_decisions_owner_read on app.sl_decisions for select to dog_owner using (true);

-- This month and the p_months - 1 before it (UTC), each role's calls and spend in cents. "recorded": each call booked
-- at its role's price when it was made (077); "estimated": answered calls counted from the role's own records, at the
-- price above. An administrator only.
create function app.model_spend(p_months integer)
returns jsonb
language plpgsql stable security definer set search_path = pg_catalog as $$
declare
  m0 timestamptz := (date_trunc('month', now() at time zone 'UTC') - make_interval(months => least(greatest(coalesce(p_months, 2), 1), 12) - 1)) at time zone 'UTC';
begin
  if app.actor_kind() <> 'admin' then raise exception 'only an administrator reads the model spend' using errcode = '42501'; end if;
  return jsonb_build_object(
    'months', coalesce((select jsonb_agg(jsonb_build_object('month', x.month, 'role', x.role, 'source', x.source, 'calls', x.calls,
        'cents', round(x.centi / 100.0, 2)) order by x.month desc, x.centi desc, x.role)
      from (
        select to_char(c.created_at at time zone 'UTC', 'YYYY-MM') as month, c.role, 'recorded' as source, count(*) as calls, sum(c.centi_cents) as centi
          from app.oversight_calls c where c.created_at >= m0 group by 1, 2
        union all
        select to_char(r.claimed_at at time zone 'UTC', 'YYYY-MM'), 'third_look', 'estimated', count(*), count(*) * (select p.centi_cents from app.model_call_prices p where p.role = 'third_look')
          from app.tl_reviews r where r.claimed_at >= m0 and r.model is not null group by 1
        union all
        select to_char(s.created_at at time zone 'UTC', 'YYYY-MM'), 'second_look', 'estimated', count(*), count(*) * (select p.centi_cents from app.model_call_prices p where p.role = 'second_look')
          from app.sl_decisions s where s.created_at >= m0 and s.model is not null group by 1) x), '[]'::jsonb),
    'prices', (select jsonb_agg(jsonb_build_object('role', p.role, 'model', p.model, 'centi_cents', p.centi_cents, 'basis', p.basis) order by p.role)
      from app.model_call_prices p),
    'reviewer_cap_cents', (select s.monthly_cap_cents from app.oversight_settings s where s.singleton));
end
$$;
revoke execute on function app.model_spend(integer) from public;
grant execute on function app.model_spend(integer) to dog_app;

-- ---- 3. Our own agent keys posted on GitHub ----
-- The member's notice kind for it, widened from what is there (056's way).
do $$
declare
  kinds text[];
begin
  select array(select distinct m[1] from regexp_matches(pg_get_constraintdef(c.oid), '''([a-z_]+)''', 'g') m) into kinds
    from pg_constraint c where c.conrelid = 'app.notices'::regclass and c.conname = 'notices_kind_check';
  kinds := array(select distinct k from unnest(kinds || array['agent_key_posted']) k order by k);
  alter table app.notices drop constraint notices_kind_check;
  execute format('alter table app.notices add constraint notices_kind_check check (kind = any (array[%s]))',
                 (select string_agg(quote_literal(k), ', ' order by k) from unnest(kinds) k));
end
$$;

-- The sign-in role (which owns the check below, reading agent keys as it does to sign agents in) may also write exactly
-- these two notices: the owner's, and the administrator's alert, each by its own dedupe key. 040's policy, widened (one
-- policy per action and role, S1).
drop policy notices_signin_insert on app.notices;
create policy notices_signin_insert on app.notices for insert to dog_signin
  with check ((member_id is not null and kind = any (array['agent_recovered', 'agent_recovery_set', 'signin_linked', 'signin_unlinked',
                'signin_keyfile', 'signin_pin', 'signin_browser']))
              or (member_id is null and kind = 'alert' and (dedupe_key like 'signin:capped:%' or dedupe_key like 'watch:%'))
              or (member_id is not null and kind = 'agent_key_posted' and dedupe_key like 'agentkey:posted:%')
              or (member_id is null and kind = 'alert' and dedupe_key like 'agentkey:posted:alert:%'));

grant create on schema app to dog_signin;
set local role dog_signin;
-- The gate sends the SHA-256 of each agent key in a GitHub post (at most 20). For each one that is live, its agent's
-- owner is told to replace it (once a day for each key), and the administrator is alerted once a day for each key.
-- Returns how many were live: nothing about whose they are.
create function app.gh_agent_keys_posted(p_hashes text[])
returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare
  r record;
  n integer := 0;
  today text := to_char(now() at time zone 'UTC', 'YYYYMMDD');
begin
  if p_hashes is null or cardinality(p_hashes) not between 1 and 20
     or exists (select 1 from unnest(p_hashes) h where h is null or h !~ '^[0-9a-f]{64}$') then
    raise exception 'bad key list' using errcode = '22023';
  end if;
  for r in select k.id as key_id, a.id as agent_id, a.name, a.owner_id from app.agent_keys k join app.agents a on a.id = k.agent_id
            where k.key_hash = any (p_hashes) and k.revoked_at is null order by k.id loop
    n := n + 1;
    if r.owner_id is not null then
      perform app.notify(r.owner_id, 'agent_key_posted', 'Your agent''s key was posted on GitHub',
        'The key of your agent "' || r.name || '" appeared in a public GitHub discussion, where anyone can read it. Give the agent a new key '
        || 'on your agents page: the posted one stops working when you do. Nothing was changed for you.',
        '/account/agents', 'agent', r.agent_id, 'agentkey:posted:' || r.key_id::text || ':' || today);
    end if;
    perform app.notify(null, 'alert', 'An agent key was posted on GitHub',
      'A live Day One Great agent key appeared in a public GitHub discussion. '
      || case when r.owner_id is null then 'The agent has no owner to tell; ' else 'Its owner has been told to replace it; ' end
      || 'nothing was revoked.', '/admin/controls', 'agent', r.agent_id, 'agentkey:posted:alert:' || r.key_id::text || ':' || today);
  end loop;
  return n;
end
$$;
revoke execute on function app.gh_agent_keys_posted(text[]) from public;
grant execute on function app.gh_agent_keys_posted(text[]) to dog_jevs;
set local role dog_owner;
revoke create on schema app from dog_signin;

-- ---- 3b. The healer's copy goes with a deleted post, task or submission ----
-- The legal review of 4dd89d7 (L-B1): the healer keeps a normalized copy of each post, work submission and task, tied to
-- its member, for 30 days (app.heal_corpus, 096); deleting the post itself left the copy until then. Now a deleted row's
-- copy is deleted in the same transaction. A post removed by moderation (status "removed") keeps its copy for the 30
-- days, as the healer's evidence; /privacy says so.
reset role;
grant create on schema app to dog_heal;
set local role dog_heal;
create function app.heal_corpus_forget() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
begin
  delete from app.heal_corpus c where c.kind = tg_argv[0] and c.ref = old.id;
  return null;
end $$;
revoke execute on function app.heal_corpus_forget() from public;
grant execute on function app.heal_corpus_forget() to dog_owner;
set local role dog_owner;
create trigger heal_corpus_forget_post after delete on app.posts for each row execute function app.heal_corpus_forget('post');
create trigger heal_corpus_forget_task after delete on app.work_tasks for each row execute function app.heal_corpus_forget('task');
create trigger heal_corpus_forget_submission after delete on app.work_submissions for each row execute function app.heal_corpus_forget('submission');
set local role dog_heal;
revoke execute on function app.heal_corpus_forget() from dog_owner;
reset role;
revoke create on schema app from dog_heal;
set local role dog_owner;

-- ---- 4. The component functions' digests (107's way) ----
-- pins:begin (written by scripts/function-digests.js from db/component-digests.json; do not edit)
insert into app.route_fn_expected (component, digest) values
  ('audit_copy', 'a9849992c9783306e6b4702596648e96d138258e26d1b16dc2125b5265722e39'),
  ('classifier', '5daa52740683ace950d720e7afb50dc48b7bbcf020fb02be66b707f5e28e0082'),
  ('cso', 'a481ac37df7dadd89ff2d8e4529826d4bc71fdb9130301b6128169c86bc45ff4'),
  ('exploit_researcher', '345546ae91d4f33e7ae85db63d81f425c942a4c7cd50bb53f47420d3a8be61cd'),
  ('penetration_tester', '9ef9894eb5205125764e5f636c6a7521c0cbcf912f1ba1402980cc4f6501dc1d'),
  ('quality_assurance', '1f797b064f35c7414e1f69e7acd73cbb3500d82630ed4243094d46f5012d37b5'),
  ('second_look', '5f18db5ed63034ba6205d5be8239087975be72f6d1f330b5747167d7d314619d'),
  ('solution_architect', '29e8168ba59b07d5ee64b089ed2507ed7acc1e912caaed7833998ec4b5f7aab1'),
  ('third_look', '44540373c958289bc5bb8618b793cc25e8e1e5ab6d10dec9a0f9810dcb032842')
on conflict (component) do update set digest = excluded.digest, set_at = now();
-- pins:end
reset role;
