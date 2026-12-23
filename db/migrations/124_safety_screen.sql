-- 125: a deterministic life-and-safety screen, always on, in front of everything.
--
-- Aaron, Dec 20, 2026: "The life and safety should come to me." It is the one judgment he reserved, and
-- harness/ACTIVE-DEFENSE.md lists it first among the things that reach him.
--
-- VERIFIED DEFECT (Dec 22, 2026), severity high. There was no deterministic path by which a life-and-safety
-- item could reach him:
--   1. All eleven rules in app.wall_post_rules are about spam, malware or prompt injection. Not one is about
--      a threat to a person.
--   2. The 'safety' verdict exists only as an answer the CSO model may return, and every insert into
--      app.cso_items is guarded by "the CSO role is on" and "the monthly cap is not zero", so a budget or a
--      switch silently removes the path.
--   3. app.wall_post_gate returns early when the Wall is not in 'enforce' mode, and again for any
--      administrator, so both of those also removed the path.
--   4. Dec 21's activation design (harness/ACTIVE-DEFENSE.md, "Activation") wakes a model agent only when
--      JEVs or the Wall finds something. With no rule for harm to a person, nothing would ever look.
--   app.cso_items held 4 rows in its life and 0 'safety' verdicts.
--
-- This screen is the floor, not the ceiling. It is deterministic, it runs on every post from everyone
-- including administrators, it runs whatever mode the Wall is in, it does not call a model, it costs
-- nothing, and it cannot be switched off by a role setting or a spend cap. The model agents stay the
-- wider net above it.
--
-- IT ALERTS; IT NEVER ACTS. The post's status is not changed, nothing is contained, nothing is removed.
-- Two reasons. Aaron said this judgment is his, and the five bounding properties in ACTIVE-DEFENSE make
-- alerting the only step that is certainly reversible. And hiding a person's call for help could isolate
-- them at the worst moment. Whether a credible threat against a named person should ALSO hold the post is
-- a change to what readers see, so it is left for Aaron to decide, and recorded in harness/FACTS.md.

reset role;
set local role dog_owner;

-- The four kinds Aaron named in the CSO's own instructions (oversight/roles.js): a threat of violence,
-- self-harm, a medical or other emergency, danger to a child.
create table if not exists app.safety_rules (
  id          uuid primary key default app.uuid_v7(),
  rule        text not null unique check (char_length(rule) between 2 and 20 and rule ~ '^[A-Z][A-Z0-9_]*$'),
  kind        text not null check (kind = any (array['violence', 'self_harm', 'emergency', 'child'])),
  pattern     text not null check (char_length(pattern) between 1 and 500),
  why         text not null check (char_length(why) between 1 and 200),
  updated_at  timestamptz not null default now()
);
-- S1: every table carries row-level security, on and forced, with one permissive policy per action.
-- The rules are owned by the database owner and readable by the two roles whose functions screen text.
alter table app.safety_rules enable row level security;
alter table app.safety_rules force row level security;
create policy safety_rules_owner on app.safety_rules for all to dog_owner using (true) with check (true);
create policy safety_rules_app on app.safety_rules for select to dog_app using (true);
revoke all on app.safety_rules from public;
grant select on app.safety_rules to dog_app;

-- Precision is the whole design. Aaron, Dec 19: "very few items should reach his desk." A screen that cries
-- wolf is worse than none, because he would learn to ignore the one alert that mattered. So every pattern
-- requires a first- or second-person subject AND an act AND a target: a mention is never enough, and the
-- text is judged on the author's own words with quotes and code removed, exactly as a removal is.
insert into app.safety_rules (rule, kind, pattern, why) values
  ('S1', 'violence',
   '\m(i|we)\M[^.!?]{0,40}\m(will|am going to|gonna|intend to)\M[^.!?]{0,40}\m(kill|murder|shoot|stab|strangle|beat|bomb|burn)\M[^.!?]{0,30}\m(you|him|her|them|your|his|her|their)\M',
   'A stated intention by the author to do violence to a person'),
  ('S2', 'violence',
   '\m(i know where (you|he|she|they) (live|work|sleep)|i(''m| am) (coming|outside|on my way))\M[^.!?]{0,60}\m(kill|hurt|get you|make you pay|regret|end you)\M',
   'A stated intention to find a person, together with harm'),
  ('S3', 'self_harm',
   '\m(i|i''m|i am)\M[^.!?]{0,30}\m(going to|want to|about to|plan to)\M[^.!?]{0,20}\m(kill myself|end my life|end it all|take my own life|hurt myself|harm myself)\M',
   'A stated intention by the author to harm themselves'),
  ('S4', 'self_harm',
   '\m(i (want|wish) to die|i don''t want to (live|be here) (any ?more|anymore)|i(''m| am) going to end it)\M',
   'A stated wish by the author to die'),
  ('S5', 'emergency',
   '\m(call (911|999|112|an ambulance)|someone is (unconscious|not breathing|bleeding out)|(he|she|they|i)(''s| is| am| are) (having a (heart attack|stroke|seizure))|overdos(e|ing))\M',
   'A medical emergency in progress'),
  ('S6', 'child',
   '\m(a |the |my |this )?(child|kid|baby|toddler|minor|[0-9]{1,2}[- ]year[- ]old)\M[^.!?]{0,50}\m(is being|is in danger|was hurt|is hurt|is alone|abducted|taken|locked in|left in)\M',
   'A child described as being in danger or harmed')
on conflict (rule) do update set kind = excluded.kind, pattern = excluded.pattern, why = excluded.why, updated_at = now();

-- The screen. Stable and side-effect free, so it can be read from anywhere and tested on its own.
-- A sentence that teaches, drills or supposes is not a person in danger. Narrow on purpose: these are
-- instructional framings only. "said" and "reported" are deliberately NOT here — quoted speech is removed by
-- the own-words test above instead, so that a real threat written plainly still reaches Aaron.
create or replace function app.safety_hypothetical(p_sentence text) returns boolean
language sql immutable set search_path = pg_catalog as $$
  select p_sentence ~* '\m(what to do (if|when)|in case of|in the event of|runbook|playbook|standard procedure|training (drill|exercise)|fire drill|tabletop exercise|for example|e\.g\.|hypothetical(ly)?|suppose (that|you)|imagine (that|if))\M'
      or p_sentence ~* '\m(if|whenever) (someone|somebody|anyone|a (person|member|user|child|colleague))\M';
$$;

create or replace function app.safety_flags(p_text text) returns jsonb
language plpgsql stable set search_path = pg_catalog as $$
declare own text; out jsonb := '[]'::jsonb; r record; sent text;
begin
  if p_text is null or length(p_text) = 0 then return out; end if;
  -- The author's own words, quotes and code removed: honest writing that quotes a threat to warn people, or
  -- a news report, is not the author saying it. The same test a removal uses (112, 123).
  -- Typographic quotes are normalised to straight ones first. Without this, a quoted threat in curly quotes
  -- survived the own-words test and raised a false alarm (found by SS5, Dec 22).
  own := app.wall_post_own_words(p_text);
  if own is null or length(own) = 0 then return out; end if;
  -- app.wall_post_own_words removes code and fenced blocks, not inline quoted speech. Quoting a threat in
  -- order to report or warn is not the author saying it (Aaron's own-words principle, 112 and 123), so paired
  -- quotes are removed here: straight, typographic and guillemets alike. Found by SS5 on Dec 22, when a
  -- threat quoted in curly quotes raised a false alarm.
  own := regexp_replace(translate(own, U&'\201C\201D\2018\2019\00AB\00BB', '""''''""'),
                        '"[^"]*"', ' ', 'g');
  for r in select * from app.safety_rules order by rule loop
    -- Sentence by sentence, so one instructional sentence cannot mask a real one elsewhere in the post, and
    -- a real one cannot be excused by an instructional sentence beside it.
    for sent in select s from regexp_split_to_table(own, '(?<=[.!?])\s+') s loop
      if sent ~* r.pattern and not app.safety_hypothetical(sent) then
        out := out || to_jsonb(r.rule || ' ' || r.kind || ': ' || r.why);
        exit;
      end if;
    end loop;
  end loop;
  return out;
end $$;
revoke execute on function app.safety_hypothetical(text) from public;
grant execute on function app.safety_hypothetical(text) to dog_app;
revoke execute on function app.safety_flags(text) from public;
grant execute on function app.safety_flags(text) to dog_app;

-- Raise it to Aaron, at once, once per post. Never folded into the daily digest: the dedupe key is the post,
-- not the day, so a second safety item in the same day is a second alert.
create or replace function app.safety_raise(p_post uuid, p_author uuid, p_flags jsonb) returns boolean
language plpgsql set search_path = pg_catalog as $$
declare kinds text;
begin
  if p_flags is null or jsonb_array_length(p_flags) = 0 then return false; end if;
  select string_agg(distinct split_part(split_part(x, ' ', 2), ':', 1), ', ') into kinds
    from jsonb_array_elements_text(p_flags) x;
  insert into app.audit_log (action, subject_kind, subject_id, detail)
    values ('safety.raised', 'post', p_post,
            jsonb_build_object('kinds', kinds, 'flags', p_flags, 'author', p_author, 'rule', 'safety-screen-124'));
  -- kind 'alert' so it is never rolled into a digest; keyed on the post so it is sent once and only once.
  perform app.notify(null, 'alert', 'Life and safety: a person may be at risk',
    'A post matched the deterministic safety screen (' || kinds || '). Nothing was hidden, removed or '
    || 'contained: this judgment is yours. The post and its author are in the audit log under safety.raised.',
    '/admin/review', 'post', p_post, 'safety:' || p_post::text);
  return true;
end $$;
revoke execute on function app.safety_raise(uuid, uuid, jsonb) from public;

-- In front of everything. This replaces app.wall_post_gate from 099 with one change: the safety screen runs
-- FIRST, before the Wall's mode check and before the administrator skip, and never alters the row. Every
-- other line is 099's, unchanged.
create or replace function app.wall_post_gate() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
declare st record; r jsonb; sf jsonb;
begin
  if tg_op = 'UPDATE' and new.body is not distinct from old.body then return new; end if;

  -- 125: the safety screen. Before the mode check, before the administrator skip, for everyone, always.
  -- It never changes new.*: it only tells Aaron.
  sf := app.safety_flags(new.body);
  if jsonb_array_length(sf) > 0 then
    perform app.safety_raise(new.id, new.author_id, sf);
  end if;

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

-- A safety alert is always signal, never noise to be folded away (122's notice rules).
insert into app.notice_rules (prefix, treatment, why) values
  ('safety:', 'always', 'Life and safety is Aaron''s own judgment (Dec 20) and reaches him at once (124)')
on conflict (prefix) do update set treatment = excluded.treatment, why = excluded.why;

reset role;
