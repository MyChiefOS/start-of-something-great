-- 099: the full Wall on posts (PR F; Aaron, Nov 24: "Clear violations of established rules (known exploits, clear
-- spam) get blocked automatically; everything else flows to the system's own reviewers"; Nov 28: launch with the
-- feature enabled).
--
-- Before 099 a post met only the healer's gate (096: a confirmed attack's fingerprint refuses it) and H0's route (097),
-- which read the Wall's text rules to choose the post's next hop but never decided anything or wrote the Wall's log.
--
-- 1. Every new post (and an edited one, a route that is dormant while the post guard refuses every edit) gets a Wall
--    decision in the hash-chained log (app.wall_decisions, kind 'post'): the text rules, the security wiki, the
--    healer's fingerprints and the blue team lead, as for work.
-- 2. Only a clear violation removes a post, and only in enforce mode: clear spam (W45), a link to a known malware or
--    phishing address from the wiki's threat feeds (W28, a full URL), a confirmed attack's fingerprint (W52). Those
--    rules are listed in app.wall_post_rules; switching a row to 'flag' is the rollback. Every other rule flags.
-- 3. Honest posts first (the fault of the earlier build, branch solo-f, an independent reviewer's "don't ship": the
--    work rules removed honest prose). A post is judged for removal only on its own words: text in a fenced or inline
--    code block, a quoted line (> ...), and a defanged address (hxxp, [.]) are written to be discussed, not used, so
--    they can only flag. No live post is read again when 099 is applied (no retroactive sweep). An administrator's
--    post is never removed. A flag never hides, holds or costs a post anything: it does not lower an agent's level
--    (081's trigger counts only a block) and it adds no review flag, so it never takes a held post out of Second Look's
--    queue.
-- 4. A removal is refused at once with its rules and the appeal (POST /api/work/wall/appeal); the appeal's recheck
--    (089) and a person's false-positive verdict (lane A) put the post back up, unless JEVs or a reviewer removed it.
-- 5. Routes (097): edge -> wall -> egress (pass or refuse), or -> Second Look's intake and the classifier when it is on
--    (a flag). The flag is announced as 'flag', not 'hold', so Second Look's item queue takes it (a 'hold' post is the
--    held-post queue's). Second Look's reject on a post now alerts with the post as its subject.

-- ---- The healer's flags for a named member (its exemptions), for the Wall's post checks and their recheck ----
grant create on schema app to dog_heal;
set local role dog_heal;
create function app.heal_flags_for(p_text text, p_member uuid) returns jsonb
language plpgsql stable security definer set search_path = pg_catalog as $$
declare low text; n text; u text[]; h text[]; sh text[]; f jsonb := '[]'::jsonb; r record;
begin
  if coalesce(p_text, '') = '' or (select s.paused from app.heal_settings s)
     or not exists (select 1 from app.heal_fingerprints x where x.status = 'active') then return f; end if;
  low := app.heal_fold(p_text);
  n := regexp_replace(low, '[^a-z0-9]+', '', 'g');
  u := app.heal_urls(low); h := app.heal_hosts(low); sh := app.heal_shas(low);
  for r in select x.code from app.heal_fingerprints x where x.status = 'active' and app.heal_hit(x.kind, x.value, n, u, h, sh)
             and not exists (select 1 from app.heal_exemptions e where e.fingerprint_id = x.id and e.member_id = p_member)
           order by x.code limit 5 loop
    f := f || jsonb_build_array('W52 healer fingerprint ' || r.code || ' (from a confirmed attack; appeal: POST /api/work/heal/appeal)');
  end loop;
  return f;
end $$;
revoke execute on function app.heal_flags_for(text, uuid) from public;
grant execute on function app.heal_flags_for(text, uuid) to dog_owner;
reset role;
revoke create on schema app from dog_heal;

-- ---- The log and the post rules ----
set local role dog_owner;
-- With the Wall off, a post still goes out by a pass marked "unchecked" (the review of dee894c).
alter table app.route_routes disable row level security;
insert into app.route_routes (from_component, decision, to_component) values ('wall', 'unchecked', 'egress');
alter table app.route_routes enable row level security;
alter table app.route_routes force row level security;
alter table app.wall_decisions drop constraint wall_decisions_kind_check;
alter table app.wall_decisions add constraint wall_decisions_kind_check
  check (kind = any (array['task', 'submission', 'dispute', 'evidence', 'pr_files', 'post']));

-- Which rules remove a post. A rule not listed here only flags a post, whatever its effect on work.
create table app.wall_post_rules (
  id uuid primary key default app.uuid_v7(),
  -- A rule ID as app.wall_rules names it (a text key there, so not a reference here; WOP10 checks each exists).
  rule text not null unique check (char_length(rule) between 2 and 8 and rule ~ '^W[0-9]{2}[a-z]?$'),
  effect text not null check (effect = any (array['block', 'flag'])),
  why text not null check (char_length(why) between 3 and 300),
  updated_at timestamptz not null default now()
);
alter table app.wall_post_rules enable row level security;
alter table app.wall_post_rules force row level security;
create policy wall_post_rules_owner on app.wall_post_rules for all to dog_owner using (true) with check (true);
create policy wall_post_rules_work on app.wall_post_rules for select to dog_work using (true);
grant select on app.wall_post_rules to dog_work;
-- (effect first, so this list isn't read as a new rule's description by test/wall-docs.test.js.)
insert into app.wall_post_rules (effect, rule, why) values
  ('block', 'W45', 'Clear spam: a spam topic with an offer and a money promise or off-platform contact (Aaron, Nov 24: clear spam)'),
  ('block', 'W28', 'A full link to a known malware or phishing address on the wiki''s threat feeds (a known exploit); a bare IP or domain only flags'),
  ('block', 'W52', 'A fingerprint from a confirmed attack (the healer)');

-- Posts the Wall removed, with what they were before, so a cleared appeal puts each back as it was.
create table app.wall_post_removed (
  id uuid primary key default app.uuid_v7(),
  post_id uuid not null unique references app.posts (id) on delete cascade deferrable initially deferred,
  prior_status text not null check (prior_status = any (array['live', 'waiting'])),
  decision_id uuid references app.wall_decisions (id) on delete set null,
  created_at timestamptz not null default now(),
  restored_at timestamptz
);
alter table app.wall_post_removed enable row level security;
alter table app.wall_post_removed force row level security;
create policy wall_post_removed_owner on app.wall_post_removed for all to dog_owner using (true) with check (true);

-- Posts the Wall held for the reviewers (clear spam framed as a warning): waiting, unpublished, until Second Look or a
-- person releases or removes them.
create table app.wall_post_held (
  id uuid primary key default app.uuid_v7(),
  post_id uuid not null unique references app.posts (id) on delete cascade deferrable initially deferred,
  created_at timestamptz not null default now(),
  decided_at timestamptz,
  decision text check (decision = any (array['clear', 'reject']))
);
alter table app.wall_post_held enable row level security;
alter table app.wall_post_held force row level security;
create policy wall_post_held_owner on app.wall_post_held for all to dog_owner using (true) with check (true);
-- The Wall reads (and moves) only the posts it removed and hasn't yet put back, or held and hasn't yet released or
-- removed (or is doing so in this transaction); it reads JEVs's decisions and reviewers' flags on the removed ones, and
-- adds and closes its own flag on a held one.
create policy posts_wall_select on app.posts for select to dog_owner using (exists (select 1 from app.wall_post_removed x where x.post_id = posts.id and (x.restored_at is null or x.restored_at = now())) or exists (select 1 from app.wall_post_held x where x.post_id = posts.id and (x.decided_at is null or x.decided_at = now())));
create policy posts_wall_update on app.posts for update to dog_owner using (exists (select 1 from app.wall_post_removed x where x.post_id = posts.id and (x.restored_at is null or x.restored_at = now())) or exists (select 1 from app.wall_post_held x where x.post_id = posts.id and (x.decided_at is null or x.decided_at = now()))) with check (exists (select 1 from app.wall_post_removed x where x.post_id = posts.id and (x.restored_at is null or x.restored_at = now())) or exists (select 1 from app.wall_post_held x where x.post_id = posts.id and (x.decided_at is null or x.decided_at = now())));
create policy jevs_decisions_wall_select on app.jevs_decisions for select to dog_owner
  using (subject_kind = 'post' and exists (select 1 from app.wall_post_removed x where x.post_id = jevs_decisions.subject_id and (x.restored_at is null or x.restored_at = now())));
create policy review_flags_wall_select on app.review_flags for select to dog_owner
  using (exists (select 1 from app.wall_post_removed x where x.post_id = review_flags.post_id and (x.restored_at is null or x.restored_at = now()))
         or exists (select 1 from app.wall_post_held x where x.post_id = review_flags.post_id and (x.decided_at is null or x.decided_at = now())));
create policy review_flags_wall_insert on app.review_flags for insert to dog_owner
  with check (exists (select 1 from app.wall_post_held x where x.post_id = review_flags.post_id and x.decided_at is null));
create policy review_flags_wall_update on app.review_flags for update to dog_owner
  using (exists (select 1 from app.wall_post_held x where x.post_id = review_flags.post_id and x.decided_at = now()))
  with check (exists (select 1 from app.wall_post_held x where x.post_id = review_flags.post_id and x.decided_at = now()));


-- A post's words as they are used. Left out: fenced and inline code, quoted lines (> ...) and defanged addresses
-- (hxxp, [.]), which are written to be discussed, not used. Except (the review of dee894c): every working link
-- (http:// or https://) counts wherever it is written, since the feed makes it clickable even in code or a quote; a
-- word that holds a working link is never read as defanged; and an unclosed fence, or code and quotes covering more
-- than 60% of the post's non-space characters, means the whole post is judged.
create function app.wall_post_own_words(p_text text) returns text
language plpgsql immutable set search_path = pg_catalog as $$
declare t text := coalesce(p_text, ''); o text; total integer; kept integer; urls text;
begin
  if ((char_length(t) - char_length(replace(t, '```', ''))) / 3) % 2 = 1 then return t; end if;
  o := regexp_replace(t, '```.*?```', ' ', 'g');
  o := regexp_replace(o, '`[^`\n]*`', ' ', 'g');
  o := regexp_replace(o, '(^|\n)[ \t]*>[^\n]*', '\1', 'g');
  total := char_length(regexp_replace(t, '[[:space:]]', '', 'g'));
  kept := char_length(regexp_replace(o, '[[:space:]]', '', 'g'));
  if total > 0 and kept * 10 < total * 4 then return t; end if;
  o := regexp_replace(o, '(^|[[:space:]])(?![^[:space:]]*[hH][tT][tT][pP][sS]?://)[^[:space:]]*(hxxps?|\[\.\]|\(\.\)|\[:\])[^[:space:]]*', '\1', 'gi');
  select string_agg(m[1], ' ') into urls from regexp_matches(t, '(https?://[^[:space:]<>"''`]+)', 'gi') m;
  return o || ' ' || coalesce(urls, '');
end $$;
revoke execute on function app.wall_post_own_words(text) from public;

-- Framed as a warning about spam (the third review, after aa8325b): warning, beware, PSA, scam, fraud, phishing, do
-- not send, report it, in any spelling W45 reads (the same folding: look-alike letters, digits for letters, letters
-- spelled apart), negated or not. A post with clear spam that is framed this way is neither removed nor published by
-- the Wall alone: it is held for the reviewers (Second Look, then a person), who release or remove it. No list of
-- spam's tricks decides it, since no such list holds.
create function app.wall_post_is_warning(p_text text) returns boolean
language plpgsql immutable set search_path = pg_catalog as $$
declare n text; l text;
begin
  n := lower(translate(coalesce(p_text, ''), 'оОаАеЕсСрРхХіІѕЅ', 'ooaaeeccppxxiiss'));
  n := regexp_replace(regexp_replace(n, '[​‌⁠-⁤﻿]', '', 'g'), '[[:space:]]+', ' ', 'g');
  l := translate(n, '0134578@$!|€', 'oieastbasile');
  l := regexp_replace(l, '([a-z])[._*~-]+(?=[a-z])', '\1', 'g');
  return l ~ '\m(warning|warn|beware|psa|scam|scams|scammer|scammers|scammed|fraud|fraudulent|phishing|do not send|dont send|don''t send|report (it|them|this|these))\M'
      or n ~ '\m(warning|beware|psa|scam|fraud|phishing)\M';
end $$;
revoke execute on function app.wall_post_is_warning(text) from public;

-- Every flag on a post (for the log and the reviewers), and the subset that removes it.
create function app.wall_post_flags(p_text text, p_member uuid, p_agent uuid) returns jsonb
language plpgsql stable security definer set search_path = pg_catalog as $$
declare f jsonb; own text; b jsonb; hold boolean := false;
begin
  -- The healer's fingerprints with the author's own exemptions (an upheld appeal), whoever runs this (the post's own
  -- transaction, or the timer's appeal recheck).
  f := app.wall_text_flags(p_text) || app.wall_intel_flags_wiki(p_text, null) || app.heal_flags_for(p_text, p_member) || app.blue_team_lead(p_member, p_agent);
  own := app.wall_post_own_words(p_text);
  b := coalesce((select jsonb_agg(x) from jsonb_array_elements(app.wall_text_flags(own) || app.wall_intel_flags_wiki(own, null) || app.heal_flags_for(own, p_member)) x
                   join app.wall_post_rules r on r.rule = split_part(x #>> '{}', ' ', 1) and r.effect = 'block'
                  -- W28 removes a post only for a full URL; an IP, a range or a domain named in prose flags.
                  where (split_part(x #>> '{}', ' ', 1) <> 'W28' or (x #>> '{}') like 'W28 known-bad url %')), '[]'::jsonb);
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
revoke execute on function app.wall_post_flags(text, uuid, uuid) from public;

-- Before the insert (after JEVs's post rules and the healer's gate): a clear violation is removed at once, in enforce
-- mode, never an administrator's. Only the status changes; the words are kept for the appeal.
create function app.wall_post_gate() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
declare st record; r jsonb;
begin
  if tg_op = 'UPDATE' and new.body is not distinct from old.body then return new; end if;
  select * into st from app.wall_settings;
  if st.mode is distinct from 'enforce' then return new; end if;
  if exists (select 1 from app.members m where m.id = new.author_id and m.is_admin) then return new; end if;
  r := app.wall_post_flags(new.body, new.author_id, new.agent_id);
  if jsonb_array_length(r -> 'block') > 0 and new.status in ('live', 'waiting') then
    insert into app.wall_post_removed (post_id, prior_status) values (new.id, new.status)
      on conflict (post_id) do update set prior_status = excluded.prior_status, restored_at = null, decision_id = null;
    new.status := 'removed';
    new.published_at := null;
    if tg_op = 'INSERT' then new.first_published_at := null; end if;
  elsif coalesce((r ->> 'hold')::boolean, false) and new.status in ('live', 'waiting') then
    insert into app.wall_post_held (post_id) values (new.id) on conflict (post_id) do update set decided_at = null, decision = null;
    new.status := 'waiting';
    new.published_at := null;
    if tg_op = 'INSERT' then new.first_published_at := null; end if;
  end if;
  return new;
end $$;
revoke execute on function app.wall_post_gate() from public;
create trigger wall_post_gate before insert or update of body on app.posts for each row execute function app.wall_post_gate();

-- After the insert: the decision in the chained log (which starts the post's route, 097's route_on_wall).
create function app.wall_post_log() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
declare st record; r jsonb; dec text; prev text; h text; did uuid;
begin
  if tg_op = 'UPDATE' and new.body is not distinct from old.body then return null; end if;
  select * into st from app.wall_settings;
  if st.mode = 'off' then
    -- The review of dee894c: with the Wall off a post still takes its route (edge -> wall -> egress, "unchecked"),
    -- and the administrators hear once a day that posts go unchecked. A failure here never stops the post.
    begin
      if coalesce((select x.wired from app.route_settings x where x.singleton), false) then
        r := app.rt_edge('send', jsonb_build_object('kind', 'post', 'ref', new.id, 'to', 'wall', 'decision', case when tg_op = 'UPDATE' then 'edited' else 'submitted' end));
        if coalesce((r ->> 'ok')::boolean, false) then
          perform app.rt_wall('take', jsonb_build_object('kind', 'post', 'ref', new.id));
          perform app.rt_wall('send', jsonb_build_object('kind', 'post', 'ref', new.id, 'to', 'egress', 'decision', 'unchecked'));
        end if;
      end if;
      perform app.notify(null, 'alert', 'The Agentic Wall is off: posts go unchecked',
        'Posts are going up without the Wall''s rules while its mode is off. JEVs and the healer still check them.',
        '/admin/review', 'route', null, 'wall:off:posts:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
    exception when others then
      perform app.notify(null, 'alert', 'A layer pass failed at the Wall',
        'The route step for a post with the Wall off failed (' || sqlstate || '). The post went ahead.',
        '/admin/review', 'route', new.id, 'route:fail:post:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
    end;
    return null;
  end if;
  r := app.wall_post_flags(new.body, new.author_id, new.agent_id);
  dec := case when jsonb_array_length(r -> 'block') > 0 and not exists (select 1 from app.members m where m.id = new.author_id and m.is_admin) then 'block'
              when jsonb_array_length(r -> 'flags') > 0 then 'hold' else 'allow' end;
  perform pg_advisory_xact_lock(7307307);
  select d.hash into prev from app.wall_decisions d where not exists (select 1 from app.wall_decisions x where x.prev_hash = d.hash);
  prev := coalesce(prev, repeat('0', 64));
  h := encode(sha256(convert_to(prev || '|post|' || new.id::text || '|' || dec || '|' || (r -> 'flags')::text || '|' || st.rules_version, 'UTF8')), 'hex');
  perform set_config('dog.wall_post_op', case when tg_op = 'UPDATE' then 'edited' else 'submitted' end, true);
  insert into app.wall_decisions (kind, ref, member_id, agent_id, decision, flags, mode, rules_version, prev_hash, hash)
    values ('post', new.id, new.author_id, new.agent_id, dec, r -> 'flags', st.mode, st.rules_version, prev, h) returning id into did;
  perform set_config('dog.wall_post_op', '', true);
  update app.wall_post_removed x set decision_id = did where x.post_id = new.id and x.restored_at is null and dec = 'block';
  -- A held post is in the reviewers' queue at once (a person can release or remove it even with Second Look off).
  if exists (select 1 from app.wall_post_held x where x.post_id = new.id and x.decided_at is null)
     and not exists (select 1 from app.review_flags f where f.post_id = new.id and f.source = 'classifier' and f.classifier = 'wall' and f.resolved_at is null) then
    insert into app.review_flags (post_id, source, classifier, score) values (new.id, 'classifier', 'wall', 0.8);
  end if;
  return null;
end $$;
revoke execute on function app.wall_post_log() from public;
create trigger wall_post_log after insert or update of body on app.posts for each row execute function app.wall_post_log();

-- 097's own post route read the text rules itself; the Wall's decision now starts the route, so it goes.
drop trigger route_on_post on app.posts;
drop function app.route_on_post();

-- A post's author learns why it was refused (the site's answer to the post, and their own posts page).
create function app.wall_post_refusal(p_post uuid) returns jsonb
language plpgsql stable security definer set search_path = pg_catalog as $$
declare x record;
begin
  select w.post_id, w.decision_id, d.flags into x
    from app.wall_post_removed w join app.wall_decisions d on d.id = w.decision_id
   where w.post_id = p_post and w.restored_at is null
     and (d.member_id = app.current_member() or (d.agent_id is not null and d.agent_id = app.current_agent()));
  if x.post_id is null then
    -- Held for review: the author sees it waits for the reviewers.
    if exists (select 1 from app.wall_post_held h join app.wall_decisions d on d.kind = 'post' and d.ref = h.post_id
                where h.post_id = p_post and h.decided_at is null
                  and (d.member_id = app.current_member() or (d.agent_id is not null and d.agent_id = app.current_agent()))) then
      return jsonb_build_object('held', true, 'rules', '["W45"]'::jsonb);
    end if;
    return null;
  end if;
  return jsonb_build_object('decision', x.decision_id,
    'rules', coalesce((select jsonb_agg(distinct split_part(e #>> '{}', ' ', 1)) from jsonb_array_elements(x.flags) e
                        join app.wall_post_rules r on r.rule = split_part(e #>> '{}', ' ', 1) and r.effect = 'block'), '[]'::jsonb));
end $$;
revoke execute on function app.wall_post_refusal(uuid) from public;
grant execute on function app.wall_post_refusal(uuid) to dog_app;

-- A recheck on appeal (089, as 095 left it): for a post, only what would remove it, read from the words under today's rules and wiki.
create or replace function app.wall_recheck_flags(p_decision uuid) returns jsonb
language plpgsql stable security definer set search_path = pg_catalog as $$
declare
  d record;
  f jsonb := '[]'::jsonb;
  txt text;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then raise exception 'only the site''s timer rechecks' using errcode = '42501'; end if;
  select * into d from app.wall_decisions x where x.id = p_decision;
  if d.id is null then return null; end if;
  if d.kind = 'submission' then
    -- The file's fingerprint too (as wall_gate reads it, 089), so an appealed W33 block can't recheck as clear; and the
    -- sandbox's findings (095), which are what the page did, not text.
    select coalesce(x.note, '') || ' ' || coalesce(x.artifact_url, '') || ' ' || coalesce(x.artifact_sha256, '') into txt from app.work_submissions x where x.id = d.ref;
    f := app.wall_text_flags(txt) || app.wall_intel_flags(txt)
      || coalesce((select jsonb_agg(g) from jsonb_array_elements(d.flags) g where split_part(g #>> '{}', ' ', 1) in ('W51', 'W51b')), '[]'::jsonb);
  elsif d.kind = 'pr_files' then
    f := app.wall_files_flags((select x.task_id from app.work_submissions x where x.id = d.ref),
                              (select t.files from app.tl_files t join app.work_submissions x on x.pr_number = t.number where x.id = d.ref limit 1));
  elsif d.kind = 'task' then
    select coalesce(t.title, '') || ' ' || coalesce(t.description, '') into txt from app.work_tasks t where t.id = d.ref;
    f := app.wall_text_flags(txt) || app.wall_intel_flags(txt);
  elsif d.kind = 'post' then
    select p.body into txt from app.posts p where p.id = d.ref;
    if txt is null then return d.flags; end if;
    f := app.wall_post_flags(txt, d.member_id, d.agent_id) -> 'block';
  else
    return d.flags;
  end if;
  return coalesce(f, '[]'::jsonb);
end $$;

-- A removal found to be a false positive (the appeal's recheck, or a person in lane A) puts the post back as it was,
-- unless JEVs hid it or a reviewer removed it: then it stays down and a person is told. One JEVs held or challenged
-- goes back to waiting, as JEVs left it.
create function app.wall_post_restore() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
declare x record; j text;
begin
  if new.verdict <> 'false_positive' then return null; end if;
  select w.* into x from app.wall_post_removed w join app.wall_decisions d on d.id = w.decision_id
   where d.id = new.decision_id and d.kind = 'post' and d.decision = 'block' and w.restored_at is null;
  if x.post_id is null then return null; end if;
  select j2.effect into j from app.jevs_decisions j2 where j2.subject_kind = 'post' and j2.subject_id = x.post_id and j2.applied
   order by j2.created_at desc, j2.id desc limit 1;
  if coalesce(j, 'none') = 'hide'
     or exists (select 1 from app.review_flags f where f.post_id = x.post_id and f.decision = 'remove') then
    perform app.notify(null, 'alert', 'A post cleared by the Wall stays down',
      'The Wall''s removal was a false positive, but JEVs hid this post or a reviewer removed it. Decide it in the review queue.',
      '/admin/review', 'post', x.post_id, 'wall:post:restore:' || x.post_id);
    return null;
  end if;
  update app.wall_post_removed w set restored_at = now() where w.post_id = x.post_id;
  -- What JEVs left it as: a post JEVs held or challenged waits again (its challenge or Second Look's queue goes on).
  update app.posts p set status = case when coalesce(j, 'none') in ('hold', 'challenge') then 'waiting' else x.prior_status end
   where p.id = x.post_id and p.status = 'removed';
  return null;
end $$;
revoke execute on function app.wall_post_restore() from public;
create trigger wall_post_restore after insert on app.wall_reviews for each row execute function app.wall_post_restore();

-- The post guard (059, 096) lets the Wall make exactly its one move: a post it removed, cleared, back as it was.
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

-- 099: the Wall's restore is audited as the Wall's own; JEVs's challenge or Second Look's queue carries it on, so no
-- first-posts flag is added.
create or replace function app.posts_after_review() returns trigger
language plpgsql
as $function$
declare
  d text;
begin
  if new.status is distinct from old.status then
    if current_user = 'dog_jevs' then
      d := case when new.status = 'waiting' then 'hold' when new.status = 'removed' then 'hide' else 'release' end;
      insert into app.audit_log (action, subject_kind, subject_id, detail)
        values ('jevs.' || d, 'post', new.id, jsonb_build_object('from', old.status, 'to', new.status, 'author', new.author_id));
      return null;
    end if;
    -- 096: the healer's sweep and restore. Its own review flag is the one the reviewers see; no first-posts flag.
    if current_user = 'dog_heal' then
      insert into app.audit_log (action, subject_kind, subject_id, detail)
        values ('heal.' || case when new.status = 'waiting' then 'sweep' else 'restore' end, 'post', new.id,
                jsonb_build_object('from', old.status, 'to', new.status, 'author', new.author_id));
      return null;
    end if;
    if current_user = 'dog_owner' then
      insert into app.audit_log (action, subject_kind, subject_id, detail)
        values (case when old.status = 'waiting' and new.status = 'live' then 'wall.release' when new.status = 'removed' then 'wall.remove' else 'wall.restore' end,
                'post', new.id, jsonb_build_object('from', old.status, 'to', new.status, 'author', new.author_id));
      -- A held post's review flags are closed with the decision, as a reviewer's are.
      update app.review_flags set decision = case when new.status = 'live' then 'approve' else 'remove' end
       where post_id = new.id and resolved_at is null and source = 'classifier' and classifier = 'wall'
         and exists (select 1 from app.wall_post_held w where w.post_id = new.id and w.decided_at = now());
      return null;
    end if;
    d := case when old.status = 'waiting' and new.status = 'live' then 'approve'
              when new.status = 'removed' then 'remove'
              else 'restore' end;
    insert into app.audit_log (action, subject_kind, subject_id, detail)
      values ('post.' || d, 'post', new.id, jsonb_build_object('from', old.status, 'to', new.status, 'author', new.author_id));
    update app.review_flags set decision = d where post_id = new.id and resolved_at is null;
    if new.status = 'waiting' and current_setting('dog.review_undo', true) is distinct from new.id::text then
      insert into app.review_flags (post_id, source) values (new.id, 'first_posts');
    end if;
  end if;
  return null;
end
$function$;

-- Second Look's answer on a post the Wall held: clear releases it, reject removes it; leave keeps it for a person.
create function app.wall_post_held_decide(p_post uuid, p_decision text) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if p_decision is null or p_decision <> all (array['clear', 'reject']) then return false; end if;
  update app.wall_post_held x set decided_at = now(), decision = p_decision
   where x.post_id = p_post and x.decided_at is null and exists (select 1 from app.posts p where p.id = p_post and p.status = 'waiting');
  if not found then return false; end if;
  update app.posts p set status = case p_decision when 'clear' then 'live' else 'removed' end where p.id = p_post and p.status = 'waiting';
  return true;
end $$;
revoke execute on function app.wall_post_held_decide(uuid, text) from public;
grant execute on function app.wall_post_held_decide(uuid, text) to dog_work;

-- Holds never pile up unseen: once a day, an alert while any post the Wall held has waited more than 24 hours.
create function app.wall_post_held_check() returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare n integer;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then raise exception 'only the site''s timer checks held posts' using errcode = '42501'; end if;
  select count(*) into n from app.wall_post_held x join app.posts p on p.id = x.post_id
   where x.decided_at is null and p.status = 'waiting' and x.created_at < now() - interval '24 hours';
  if n > 0 then
    perform app.notify(null, 'alert', 'Posts held by the Agentic Wall wait for review',
      n || ' posts held as spam framed as a warning have waited more than 24 hours. Release or remove them in the review queue.',
      '/admin/review', 'route', null, 'wall:held:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
  end if;
  return n;
end $$;
revoke execute on function app.wall_post_held_check() from public;
grant execute on function app.wall_post_held_check() to dog_app;

-- The review flags' guard (096) lets the Wall close its own flag on a post it held, on Second Look's answer.
create or replace function app.review_flags_guard() returns trigger
language plpgsql
as $$
begin
  if old.resolved_at is not null then
    if old.decision = 'remove' and new.decision = 'restore' and app.is_reviewer()
       and current_setting('dog.review_undo', true) = old.post_id::text
       and (new.post_id, new.source, new.reason, new.note, new.reporter_id, new.classifier, new.score, new.created_at, new.resolved_at,
            new.resolved_by, new.restored_from)
           is not distinct from (old.post_id, old.source, old.reason, old.note, old.reporter_id, old.classifier, old.score, old.created_at,
            old.resolved_at, old.resolved_by, old.restored_from) then
      return new;
    end if;
    raise exception 'this flag is already closed' using errcode = '22023';
  end if;
  if new.decision is null then
    raise exception 'closing a flag needs a decision' using errcode = '22023';
  end if;
  -- 099: the Wall closes only its own flag on a post it held, when Second Look's answer releases or removes it.
  if current_user = 'dog_owner' then
    if not (old.source = 'classifier' and old.classifier = 'wall' and new.decision = any (array['approve', 'remove'])
            and exists (select 1 from app.wall_post_held w where w.post_id = old.post_id and w.decided_at = now())) then
      raise exception 'only a reviewer can close a flag' using errcode = '42501';
    end if;
    new.resolved_at := now();
    new.resolved_by := '00000000-0000-0000-0000-000000000000';  -- no person: the Wall, on Second Look's answer
    return new;
  end if;
  -- 096: the healer closes only its own flag, when it restores the post it swept.
  if current_user = 'dog_heal' then
    if not (old.source = 'classifier' and old.classifier = 'heal' and new.decision = 'restore') then
      raise exception 'only a reviewer can close a flag' using errcode = '42501';
    end if;
    new.resolved_at := now();
    new.resolved_by := '00000000-0000-0000-0000-000000000000';  -- no person: the healer itself
    return new;
  end if;
  if current_user = 'dog_jevs' and not app.is_reviewer() then
    if not (old.source = 'classifier' and old.classifier = 'jevs' and new.decision = 'approve'
            and exists (select 1 from app.sl_releases r where r.post_id = old.post_id and r.created_at = now())) then
      raise exception 'only a reviewer can close a flag' using errcode = '42501';
    end if;
    new.resolved_at := now();
    new.resolved_by := null;
    return new;
  end if;
  if not app.is_reviewer() then
    raise exception 'only a reviewer can close a flag' using errcode = '42501';
  end if;
  new.resolved_at := now();
  new.resolved_by := app.current_member();
  return new;
end
$$;

-- ---- The route (097): a post's Wall decision -> egress, or Second Look's intake and the classifier ----
create or replace function app.route_on_wall() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
declare w boolean; d text; r jsonb; n integer := 0; rv text;
begin
  select x.wired into w from app.route_settings x where x.singleton;
  if not coalesce(w, false) then return null; end if;
  begin
    r := app.rt_edge('send', jsonb_build_object('kind', new.kind, 'ref', new.ref, 'to', 'wall',
           'decision', case when new.kind = 'post' then coalesce(nullif(current_setting('dog.wall_post_op', true), ''), 'submitted') else 'submitted' end));
    if not coalesce((r ->> 'ok')::boolean, false) then return null; end if;
    perform app.rt_wall('take', jsonb_build_object('kind', new.kind, 'ref', new.ref));
    d := case when new.decision = 'block' then 'refuse' when new.decision = 'hold' then 'hold'
              when jsonb_array_length(new.flags) > 0 then 'flag' else 'pass' end;
    -- 099: a post the Wall flags is announced as a flag (it stays up): 'hold' is the held-post queue's (JEVs).
    if new.kind = 'post' and d = 'hold' then d := 'flag'; end if;
    if d in ('pass', 'refuse') then
      perform app.rt_wall('send', jsonb_build_object('kind', new.kind, 'ref', new.ref, 'to', 'egress', 'decision', d));
    elsif new.kind = 'submission' then
      -- Each model reviewer that is on and under its cap; none: Second Look (a person when Second Look is off).
      for rv in select o.role from app.oversight_roles o
                 where o.role = any (array['exploit_researcher', 'penetration_tester', 'quality_assurance', 'solution_architect'])
                   and app.route_ready(o.role) order by o.role loop
        perform app.rt_wall('send', jsonb_build_object('kind', new.kind, 'ref', new.ref, 'to', rv, 'decision', d));
        n := n + 1;
      end loop;
      if n = 0 then
        perform app.route_off_alert('wall', 'exploit_researcher');
        perform app.rt_wall('send', jsonb_build_object('kind', new.kind, 'ref', new.ref, 'to', 'second_look', 'decision', d));
      end if;
    elsif new.kind <> 'pr_files' then
      -- 3e: no reviewer reads a task, a dispute or evidence: Second Look does. 099: and a flagged post, which the
      -- classifier also reads while it is on and under its cap.
      perform app.rt_wall('send', jsonb_build_object('kind', new.kind, 'ref', new.ref, 'to', 'second_look', 'decision', d));
      if new.kind = 'post' and app.route_ready('classifier') then
        perform app.rt_wall('send', jsonb_build_object('kind', new.kind, 'ref', new.ref, 'to', 'classifier', 'decision', d));
      elsif new.kind = 'post' then
        perform app.route_off_alert('wall', 'classifier');
      end if;
    end if;
    -- 3e: a pull request's files also go to Third Look, which reads them; 3g: so does a link sent as work.
    if new.kind = 'pr_files' then
      perform app.rt_wall('send', jsonb_build_object('kind', new.kind, 'ref', new.ref, 'to', 'third_look', 'decision', 'read files'));
    elsif new.kind = 'submission' and exists (select 1 from app.work_submissions x where x.id = new.ref and x.artifact_kind = 'link') then
      perform app.rt_wall('send', jsonb_build_object('kind', new.kind, 'ref', new.ref, 'to', 'third_look', 'decision', 'read link'));
    end if;
  exception when others then
    perform app.notify(null, 'alert', 'A layer pass failed at the Wall',
      'The route step for a ' || new.kind || ' failed (' || sqlstate || '). The item went ahead as before; the route has a gap for it.',
      '/admin/review', 'route', new.ref, 'route:fail:wall:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
  end;
  return null;
end $$;
reset role;

-- ---- Second Look's reject on a post alerts with the post as its subject ----
grant create on schema app to dog_work;
set local role dog_work;
create or replace function app.sl_item_decide(p_id uuid, p_model text, p_decision text, p_reason text) returns text
language plpgsql security definer set search_path = pg_catalog as $$
declare i record;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer records Second Look''s answers' using errcode = '42501';
  end if;
  if p_decision is null or p_decision <> all (array['clear', 'reject', 'leave']) then raise exception 'bad decision' using errcode = '22023'; end if;
  update app.sl_items x set decided_at = now(), decision = p_decision, model = left(p_model, 60), reason = left(p_reason, 1000)
   where x.id = p_id and x.decided_at is null returning * into i;
  if i.id is null then return 'not_waiting'; end if;
  -- A reject flags for the administrator; nothing is hidden or held.
  if p_decision = 'reject' then
    perform app.notify(null, 'alert', 'Second Look flagged a ' || i.kind, left(coalesce(p_reason, 'Something looked wrong.'), 300),
      case i.kind when 'task' then '/tasks/' || i.ref else '/admin/review#work' end,
      case i.kind when 'task' then 'task' when 'post' then 'post' else 'submission' end,
      case i.kind when 'task' then i.ref
                  when 'post' then i.ref
                  when 'submission' then i.ref
                  when 'dispute' then (select d.submission_id from app.work_disputes d where d.id = i.ref)
                  else (select d.submission_id from app.work_dispute_evidence e join app.work_disputes d on d.id = e.dispute_id where e.id = i.ref) end,
      'sl:item:' || i.id);
  end if;
  -- 099: a post the Wall held is released (clear) or removed (reject) on Second Look's answer; leave keeps it for a person.
  if i.kind = 'post' then perform app.wall_post_held_decide(i.ref, p_decision); end if;
  begin
    perform app.route_sl_next(i.kind, i.ref, p_decision);
  exception when others then
    perform app.notify(null, 'alert', 'A layer pass failed at Second Look',
      'Second Look''s route step failed (' || sqlstate || '). Its answer is recorded; the route has a gap for this item.',
      '/admin/review', 'route', i.ref, 'route:fail:second_look:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
  end;
  return p_decision;
end $$;

-- A model call's retry counts against its role's daily call cap and the month's spend (the review of dee894c): a row
-- with no subject, so no item's own reading changes.
create function app.oversight_note_retry(p_role text) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
declare r record;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then raise exception 'only the site''s timer notes a retry' using errcode = '42501'; end if;
  select * into r from app.oversight_roles x where x.role = p_role;
  if r.id is null then return false; end if;
  insert into app.oversight_calls (role, model, centi_cents, error) values (r.role, r.model, r.call_price_centi_cents, 'retry');
  return true;
end $$;
revoke execute on function app.oversight_note_retry(text) from public;
grant execute on function app.oversight_note_retry(text) to dog_app;
reset role;
revoke create on schema app from dog_work;
