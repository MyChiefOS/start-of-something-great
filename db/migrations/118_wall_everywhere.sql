-- 118 The Wall everywhere (Aaron, Dec 20: protections "for all technology vectors applicable to the dayonegreat
-- architecture, automatic protecting the system"). Before 118 the Wall's text rules and the healer's fingerprints read
-- posts, tasks, submissions and pull request files only. These doors take words a member or an agent writes, and now
-- meet the same deterministic checks, before or as the words are stored:
--   an agent's name and description (registering, an owner's new agent, a sub-agent, any change; app.agents),
--   an appeal: a containment's note, a Wall block's, a healer fingerprint's, a failed check's and a peer case's,
--   a report's note on a post (app.review_flags),
--   and a drafted proposal (the MCP tool draft_proposal), which stores nothing but hands back a link to file it.
--
-- What each finding does (the independent review of #212, after Dec 19's "A denial of service against our selves is
-- not the goal"): only two findings ever refuse, and only on an agent's words or a drafted proposal, read in the
-- author's own words (as a post's removal is): W28, a full link to a known malware or phishing address, and W52, a
-- confirmed attack's active healer block fingerprint (a hold fingerprint, W52b from 117's automatic sources, only
-- holds). Everything a post would hold or remove (W45 spam, W29, W52b, W60, W61, W62, W45b, and W28 or W52 inside code
-- or a quote) HOLDS: an agent is made, but the words are withheld (a name shows as
-- "Name held for review", a description as none) until Second Look clears them, and they come back by themselves. An
-- appeal or a report is never refused or held back from its process: its words go to Second Look with their flags, so
-- nobody is ever locked out of appealing. Any other Wall flag goes to Second Look too, as a post's does; the words stay.
-- A drafted proposal stores nothing, so it is never recorded or queued: its flags come back in the answer. Each other
-- finding is recorded in app.wall_words_held with the full text, so nothing is silently passed. Second Look's queue is
-- protected from floods (the re-review of #212, N1): a text already waiting is not queued again (by its SHA-256), an
-- authorless finding is recorded but never queued, and past 20 queued a day for one author, or one agent, findings are
-- recorded without queueing (withheld words then wait for a person, who is alerted after 24 hours). A failure inside
-- the check never fails an appeal or a report (an alert instead), and words held by a hold-only fingerprint (W52b, 117)
-- come back by themselves when that fingerprint ends, as 117 releases posts. The Wall's rules act only while its mode is
-- 'enforce' (otherwise they only flag); the healer's fingerprints follow the healer's own pause and a member's upheld
-- appeals. An administrator's words, and words of an agent an administrator owns, are never refused, held or flagged.

reset role;
set local role dog_owner;

-- Second Look reads held words as its own kind of item.
alter table app.sl_items drop constraint sl_items_kind_check;
alter table app.sl_items add constraint sl_items_kind_check
  check (kind = any (array['task', 'submission', 'dispute', 'evidence', 'heal_appeal', 'post', 'words']));

-- What the Wall found in words outside posts and work, and what became of them. body keeps the words as written, so
-- withheld words can come back, and a person sees exactly what was read.
create table app.wall_words_held (
  id uuid primary key default app.uuid_v7(),
  kind text not null check (kind = any (array['agent_name', 'agent_description', 'containment_appeal', 'wall_appeal', 'heal_appeal',
    'fail_appeal', 'case_appeal', 'report_note', 'proposal'])),
  ref uuid,
  member_id uuid references app.members (id) on delete cascade,
  agent_id uuid,
  body text not null check (char_length(body) between 1 and 6000),
  flags jsonb not null check (jsonb_typeof(flags) = 'array' and octet_length(flags::text) <= 4000),
  rules jsonb not null check (jsonb_typeof(rules) = 'array' and octet_length(rules::text) <= 400),
  -- withheld: the words were taken out until cleared; review: hold-level, but the item went ahead (an appeal, a
  -- report, a proposal); flag: any other Wall flag, the words stand.
  effect text not null check (effect = any (array['withheld', 'review', 'flag'])),
  warning boolean not null default false,
  created_at timestamptz not null default now(),
  -- The transaction that wrote it, so that request's answer can say what its own words met (app.wall_words_now).
  xact bigint not null default txid_current(),
  -- The words' SHA-256 (hex): the same words waiting in Second Look's queue aren't queued again, and its answer on them
  -- applies to every copy.
  body_hash text not null check (char_length(body_hash) = 64 and body_hash ~ '^[0-9a-f]+$'),
  -- Whether this finding was put in Second Look's queue (an authorless one, a repeat, or one past the day's cap isn't).
  queued boolean not null default false,
  decided_at timestamptz,
  decision text check (decision = any (array['clear', 'reject', 'leave'])),
  decided_by text check (decided_by = any (array['second_look', 'person', 'healer']))
);
create index wall_words_held_ref on app.wall_words_held (kind, ref);
create index wall_words_held_waiting on app.wall_words_held (created_at) where decided_at is null;
create index wall_words_held_hash on app.wall_words_held (body_hash) where decided_at is null;
create index wall_words_held_queued on app.wall_words_held (member_id, created_at) where queued;
alter table app.wall_words_held enable row level security;
alter table app.wall_words_held force row level security;
create policy wall_words_held_owner on app.wall_words_held for all to dog_owner using (true) with check (true);

-- What the Wall reads in words written by p_who (a member, or null for an agent with no owner yet):
-- { refuse: [...], hold: [...], flags: [...], warning }, every list empty for an administrator or empty words.
create function app.wall_words_read(p_text text, p_who uuid) returns jsonb
language plpgsql stable security definer set search_path = pg_catalog as $$
declare t text := left(coalesce(p_text, ''), 6000); own text; enforce boolean; ownf jsonb; fullf jsonb; holdr text[]; ref jsonb; hold jsonb; allf jsonb;
begin
  if btrim(t) = '' or (p_who is not null and exists (select 1 from app.members m where m.id = p_who and m.is_admin)) then
    return jsonb_build_object('refuse', '[]'::jsonb, 'hold', '[]'::jsonb, 'flags', '[]'::jsonb, 'warning', false);
  end if;
  own := app.wall_post_own_words(t);
  enforce := coalesce((select w.mode from app.wall_settings w where w.singleton) = 'enforce', false);
  ownf := app.wall_text_flags(own) || app.wall_intel_flags_wiki(own, null);
  fullf := app.wall_text_flags(t) || app.wall_intel_flags_wiki(t, null);
  -- What a post would hold or remove, and W29 (a task's block): these hold here.
  holdr := array(select r.rule from app.wall_post_rules r where r.effect = any (array['block', 'hold'])) || array['W29'];
  -- Refused: an active fingerprint (always, unless the healer is paused or the author's appeal was upheld), and a full
  -- known-bad URL (while the Wall enforces), in the author's own words.
  ref := coalesce((select jsonb_agg(distinct x) from jsonb_array_elements(app.heal_flags_for(own, p_who)
           || case when enforce then ownf else '[]'::jsonb end) x
          where split_part(x #>> '{}', ' ', 1) = 'W52' or (x #>> '{}') like 'W28 known-bad url %'), '[]'::jsonb);
  allf := ownf || fullf || app.heal_flags_for(t, p_who);
  allf := coalesce((select jsonb_agg(z.v order by z.v) from (select distinct x as v from jsonb_array_elements(allf) x) z), '[]'::jsonb);
  hold := case when enforce then coalesce((select jsonb_agg(x) from jsonb_array_elements(allf) x
            where split_part(x #>> '{}', ' ', 1) = any (holdr) and not ref @> jsonb_build_array(x)), '[]'::jsonb)
          else coalesce((select jsonb_agg(x) from jsonb_array_elements(allf) x where split_part(x #>> '{}', ' ', 1) = any (array['W52', 'W52b']) and not ref @> jsonb_build_array(x)), '[]'::jsonb) end;
  return jsonb_build_object('refuse', ref, 'hold', hold, 'flags', allf,
    'warning', exists (select 1 from jsonb_array_elements_text(allf) x where split_part(x, ' ', 1) = 'W45') and app.wall_post_is_warning(t));
end $$;
revoke execute on function app.wall_words_read(text, uuid) from public;

-- The refusal, worded once: the rules, and the fingerprint's appeal when one matched. Nothing was saved.
create function app.wall_words_refuse(p_flags jsonb) returns void
language plpgsql stable set search_path = pg_catalog as $$
declare rules text; c text;
begin
  if p_flags is null or jsonb_array_length(p_flags) = 0 then return; end if;
  select string_agg(distinct split_part(x, ' ', 1), ', ') into rules from jsonb_array_elements_text(p_flags) x;
  select substring(x from '(HF-[0-9a-f]{8})') into c from jsonb_array_elements_text(p_flags) x where x ~ 'HF-[0-9a-f]{8}' limit 1;
  raise exception 'wall_refused' using errcode = 'P0001', detail = rules,
    hint = 'Refused by the Agentic Wall: ' || case when c is null then 'a link to a known malware or phishing address' else 'words from a confirmed attack' end
      || ' (' || rules || '; https://dayonegreat.com/checks). Nothing was saved; remove it and send again.'
      || case when c is null then '' else ' It matches healer fingerprint ' || c || '; if this is a mistake, appeal with '
        || 'POST /api/work/heal/appeal {"fingerprint": "' || c || '", "reason": "..."}.' end;
end $$;
revoke execute on function app.wall_words_refuse(jsonb) from public;

-- Flags kept within the column's 4,000 bytes: each cut to 200 characters, at most 20, stopping before the limit.
create function app.wall_words_cap_flags(p_flags jsonb) returns jsonb
language plpgsql immutable set search_path = pg_catalog as $$
declare out jsonb := '[]'::jsonb; x text; nxt jsonb;
begin
  for x in select left(e, 200) from jsonb_array_elements_text(coalesce(p_flags, '[]'::jsonb)) e limit 20 loop
    nxt := out || jsonb_build_array(x);
    exit when octet_length(nxt::text) > 3900;
    out := nxt;
  end loop;
  return out;
end $$;
revoke execute on function app.wall_words_cap_flags(jsonb) from public;

-- A finding recorded, and sent to Second Look (as the CSO's containment queues an item, 115) unless it has no author,
-- the same words already wait there, or its author or agent has queued 20 today. Returns its id.
create function app.wall_words_record(p_kind text, p_ref uuid, p_who uuid, p_agent uuid, p_text text, p_read jsonb, p_effect text) returns uuid
language plpgsql security definer set search_path = pg_catalog as $$
declare hid uuid; rules jsonb; label text; body text := left(p_text, 6000); hash text; q boolean;
begin
  rules := coalesce((select jsonb_agg(r) from (select distinct split_part(x, ' ', 1) as r from jsonb_array_elements_text(case when p_effect = 'flag' then p_read -> 'flags' else p_read -> 'hold' end) x
                     order by 1 limit 30) z), '[]'::jsonb);
  hash := encode(sha256(convert_to(body, 'UTF8')), 'hex');
  q := p_who is not null
       and not exists (select 1 from app.wall_words_held x where x.body_hash = hash and x.queued and x.decided_at is null)
       and (select count(*) from app.wall_words_held x where x.queued and x.member_id = p_who and x.created_at > now() - interval '1 day') < 20
       and (p_agent is null or (select count(*) from app.wall_words_held x where x.queued and x.agent_id = p_agent and x.created_at > now() - interval '1 day') < 20);
  insert into app.wall_words_held (kind, ref, member_id, agent_id, body, body_hash, queued, flags, rules, effect, warning)
    values (p_kind, p_ref, p_who, p_agent, body, hash, q, app.wall_words_cap_flags(p_read -> 'flags'), rules, p_effect,
            coalesce((p_read ->> 'warning')::boolean, false))
    returning wall_words_held.id into hid;
  if not q then return hid; end if;
  label := case p_kind when 'agent_name' then 'An agent''s name' when 'agent_description' then 'An agent''s description'
    when 'containment_appeal' then 'An owner''s appeal note' when 'wall_appeal' then 'An appeal of a Wall block'
    when 'heal_appeal' then 'An appeal of a healer fingerprint' when 'fail_appeal' then 'An appeal of a failed check'
    when 'case_appeal' then 'An appeal of a peer case' when 'report_note' then 'A report''s note' else 'Words' end;
  perform app.cso_sl_queue('words', hid, p_who, left(label || ', read by the Agentic Wall (' || coalesce((select string_agg(r, ', ') from jsonb_array_elements_text(rules) r), '')
    || case when coalesce((p_read ->> 'warning')::boolean, false) then '; framed as a warning about spam' else '' end
    || case p_effect when 'withheld' then '; withheld until cleared' when 'review' then '; it went ahead' else '; flagged only' end || '):' || E'\n\n' || body, 6000));
  return hid;
end $$;
revoke execute on function app.wall_words_record(text, uuid, uuid, uuid, text, jsonb, text) from public;

-- An agent's name and description, whichever way they arrive. W28 or W52 in the author's own words refuses; anything
-- that would hold a post withholds the words (kept in wall_words_held) until Second Look clears them; other flags go to
-- Second Look and the words stand. A clear puts withheld words back, and that restore isn't read again.
create function app.wall_words_agent() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
declare who uuid := coalesce(new.owner_id, app.current_member()); r jsonb; f text; v text; k text;
begin
  foreach f in array array['name', 'description'] loop
    v := case f when 'name' then new.name else new.description end;
    k := 'agent_' || f;
    if v is null or (tg_op = 'UPDATE' and v is not distinct from (case f when 'name' then old.name else old.description end)) then continue; end if;
    if exists (select 1 from app.wall_words_held h where h.kind = k and h.ref = new.id and h.decided_at = now() and h.decision = 'clear' and h.body = v) then continue; end if;
    begin
      r := app.wall_words_read(v, who);
      perform app.wall_words_refuse(r -> 'refuse');
      if jsonb_array_length(r -> 'hold') > 0 then
        perform app.wall_words_record(k, new.id, who, new.id, v, r, 'withheld');
        if f = 'name' then new.name := 'Name held for review'; else new.description := null; end if;
      elsif jsonb_array_length(r -> 'flags') > 0 then
        perform app.wall_words_record(k, new.id, who, new.id, v, r, 'flag');
      end if;
    exception when others then
      -- A refusal stands; any other failure inside the check never stops the agent's step (an alert instead).
      if sqlstate = 'P0001' and sqlerrm = 'wall_refused' then raise; end if;
      perform app.notify(null, 'alert', 'The Agentic Wall''s check on words failed',
        'Checking an agent''s ' || f || ' failed (' || sqlstate || '). The step went ahead unchecked; the words are as written.',
        '/admin/review', 'route', null, 'wall:words:fail:' || current_date);
    end;
  end loop;
  return new;
end $$;
revoke execute on function app.wall_words_agent() from public;
create trigger wall_words_agent before insert or update of name, description on app.agents for each row execute function app.wall_words_agent();
alter table app.agents enable always trigger wall_words_agent;

-- Words that go with an appeal or a report: never refused, never held back; recorded and sent to Second Look.
-- tg_argv: the kind, the text column, the column naming its author.
create function app.wall_words_note() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
declare n jsonb := to_jsonb(new); v text := n ->> tg_argv[1]; who uuid; r jsonb;
begin
  if v is null or btrim(v) = '' or (tg_op = 'UPDATE' and v is not distinct from (to_jsonb(old) ->> tg_argv[1])) then return null; end if;
  begin
    who := (n ->> tg_argv[2])::uuid;
    r := app.wall_words_read(v, who);
    if jsonb_array_length(r -> 'refuse') + jsonb_array_length(r -> 'hold') > 0 then
      r := jsonb_set(r, '{hold}', (r -> 'refuse') || (r -> 'hold'));
      perform app.wall_words_record(tg_argv[0], (n ->> 'id')::uuid, who, app.current_agent(), v, r, 'review');
    elsif jsonb_array_length(r -> 'flags') > 0 then
      perform app.wall_words_record(tg_argv[0], (n ->> 'id')::uuid, who, app.current_agent(), v, r, 'flag');
    end if;
  exception when others then
    -- Never fail the appeal or the report itself (the re-review of #212): an alert, once a day.
    perform app.notify(null, 'alert', 'The Agentic Wall''s check on words failed',
      'Checking ' || tg_argv[0] || ' failed (' || sqlstate || '). It went ahead unchecked.', '/admin/review', 'route', null, 'wall:words:fail:' || current_date);
  end;
  return null;
end $$;
revoke execute on function app.wall_words_note() from public;
create trigger wall_words_note after insert or update of appeal_note on app.containments for each row execute function app.wall_words_note('containment_appeal', 'appeal_note', 'member_id');
create trigger wall_words_note after insert or update of reason on app.wall_appeals for each row execute function app.wall_words_note('wall_appeal', 'reason', 'member_id');
create trigger wall_words_note after insert or update of reason on app.heal_appeals for each row execute function app.wall_words_note('heal_appeal', 'reason', 'member_id');
create trigger wall_words_note after insert or update of appeal_reason on app.work_checks for each row execute function app.wall_words_note('fail_appeal', 'appeal_reason', 'appealed_by');
create trigger wall_words_note after insert or update of appeal_reason on app.peer_cases for each row execute function app.wall_words_note('case_appeal', 'appeal_reason', 'appealed_by');
create trigger wall_words_note after insert or update of note on app.review_flags for each row execute function app.wall_words_note('report_note', 'note', 'reporter_id');
alter table app.containments enable always trigger wall_words_note;
alter table app.wall_appeals enable always trigger wall_words_note;
alter table app.heal_appeals enable always trigger wall_words_note;
alter table app.work_checks enable always trigger wall_words_note;
alter table app.peer_cases enable always trigger wall_words_note;
alter table app.review_flags enable always trigger wall_words_note;

-- A drafted proposal (stored nowhere): refused for W28 or W52 in the author's own words; otherwise its findings are only
-- returned, never recorded or queued (the re-review of #212, N1: an anonymous caller could flood Second Look's queue):
-- { rules, held, warning } or null when clear.
create function app.wall_words_check(p_text text) returns jsonb
language plpgsql security definer set search_path = pg_catalog as $$
declare who uuid := app.current_member(); r jsonb; held boolean; rules jsonb;
begin
  if who is null and app.current_agent() is not null then who := (select a.owner_id from app.agents a where a.id = app.current_agent()); end if;
  r := app.wall_words_read(p_text, who);
  perform app.wall_words_refuse(r -> 'refuse');
  held := jsonb_array_length(r -> 'hold') > 0;
  if not held and jsonb_array_length(r -> 'flags') = 0 then return null; end if;
  rules := coalesce((select jsonb_agg(x) from (select distinct split_part(e, ' ', 1) as x from jsonb_array_elements_text(case when held then r -> 'hold' else r -> 'flags' end) e order by 1 limit 30) z), '[]'::jsonb);
  return jsonb_build_object('rules', rules, 'held', held, 'warning', coalesce((r ->> 'warning')::boolean, false));
end $$;
revoke execute on function app.wall_words_check(text) from public;
grant execute on function app.wall_words_check(text) to dog_app;

-- What this request's own words met, for its answer: the findings recorded in this same transaction.
create function app.wall_words_now() returns jsonb
language sql stable security definer set search_path = pg_catalog as $$
  select coalesce(jsonb_agg(jsonb_build_object('kind', h.kind, 'rules', h.rules, 'effect', h.effect, 'warning', h.warning) order by h.id), '[]'::jsonb)
    from app.wall_words_held h
   where h.xact = txid_current() and h.effect <> 'flag'
$$;
revoke execute on function app.wall_words_now() from public;
grant execute on function app.wall_words_now() to dog_app;

-- Withheld words come back on a clear; a reject keeps them out (Second Look's reject already alerts the administrator).
create policy agents_wall_words_update on app.agents for update to dog_owner
  using (exists (select 1 from app.wall_words_held h where h.ref = agents.id and h.kind = any (array['agent_name', 'agent_description'])
                  and h.decided_at = now() and h.decision = 'clear'))
  with check (exists (select 1 from app.wall_words_held h where h.ref = agents.id and h.kind = any (array['agent_name', 'agent_description'])
                  and h.decided_at = now() and h.decision = 'clear'));
create function app.wall_words_apply(p_id uuid, p_decision text, p_by text) returns text
language plpgsql security definer set search_path = pg_catalog as $$
declare h record; first text; restored integer := 0; hash text;
begin
  select x.body_hash into hash from app.wall_words_held x where x.id = p_id;
  -- This finding, and (for Second Look's or the healer's answer) the copies of the same words that waited behind it.
  for h in update app.wall_words_held x set decided_at = now(), decision = p_decision, decided_by = p_by
            where (x.id = p_id or (p_by <> 'person' and x.body_hash = hash and not x.queued and x.decided_at is null))
              and (x.decided_at is null or (x.decision = 'leave' and p_by = 'person'))
           returning * loop
    if h.id = p_id then first := p_decision; end if;
    if h.effect = 'withheld' and p_decision = 'clear' then
      if h.kind = 'agent_name' then update app.agents a set name = h.body where a.id = h.ref;
      elsif h.kind = 'agent_description' then update app.agents a set description = h.body where a.id = h.ref; end if;
      restored := restored + 1;
    end if;
  end loop;
  if first is null then return 'not_waiting'; end if;
  return case when restored > 0 then 'restored' else p_decision end;
end $$;
revoke execute on function app.wall_words_apply(uuid, text, text) from public;

-- Second Look's answer on held words (sl_item_decide, 099) applies here.
create function app.wall_words_sl_decided() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if new.kind = 'words' and new.decided_at is not null and old.decided_at is null then
    perform app.wall_words_apply(new.ref, new.decision, 'second_look');
  end if;
  return null;
end $$;
revoke execute on function app.wall_words_sl_decided() from public;
create trigger wall_words_sl_decided after update of decided_at on app.sl_items for each row execute function app.wall_words_sl_decided();
alter table app.sl_items enable always trigger wall_words_sl_decided;

-- An administrator decides what Second Look left (or anything waiting): clear puts withheld words back.
create function app.wall_words_decide(p_id uuid, p_decision text) returns text
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if app.actor_kind() <> 'admin' then raise exception 'only an administrator decides held words' using errcode = '42501'; end if;
  if p_decision is null or p_decision <> all (array['clear', 'reject']) then raise exception 'bad decision' using errcode = '22023'; end if;
  return app.wall_words_apply(p_id, p_decision, 'person');
end $$;
revoke execute on function app.wall_words_decide(uuid, text) from public;
grant execute on function app.wall_words_decide(uuid, text) to dog_app;

-- The site's timer: words withheld more than 24 hours with no answer reach a person, once a day, as held posts do (112).
-- Decided findings are kept 30 days, as Second Look's copies are.
create function app.wall_words_held_check() returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare n integer;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then raise exception 'only the site''s timer checks held words' using errcode = '42501'; end if;
  delete from app.wall_words_held x where x.decided_at < now() - interval '30 days';
  select count(*) into n from app.wall_words_held x
   where x.effect = 'withheld' and (x.decided_at is null or x.decision = 'leave') and x.created_at < now() - interval '24 hours';
  if n > 0 then
    perform app.notify(null, 'alert', 'Words held by the Agentic Wall wait for review',
      n || ' agent names or descriptions the Wall withheld have waited more than 24 hours. Clear or reject them in the review queue (POST /api/work/words/decide).',
      '/admin/review', 'route', null, 'wall:words:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
  end if;
  return n;
end $$;
revoke execute on function app.wall_words_held_check() from public;
grant execute on function app.wall_words_held_check() to dog_app;

-- An administrator reads what waits (the review page and the API).
create function app.wall_words_waiting() returns jsonb
language plpgsql stable security definer set search_path = pg_catalog as $$
begin
  if app.actor_kind() <> 'admin' then raise exception 'only an administrator reads held words' using errcode = '42501'; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('id', h.id, 'kind', h.kind, 'ref', h.ref, 'member', h.member_id, 'words', h.body, 'rules', h.rules,
      'effect', h.effect, 'warning', h.warning, 'at', h.created_at, 'second_look', h.decision) order by h.created_at)
    from (select * from app.wall_words_held x where x.effect = 'withheld' and (x.decided_at is null or x.decision = 'leave') order by x.created_at limit 200) h), '[]'::jsonb);
end $$;
revoke execute on function app.wall_words_waiting() from public;
grant execute on function app.wall_words_waiting() to dog_app;

-- Words a hold-only fingerprint (W52b, 117) held come back when that fingerprint ends (expired, rolled back or
-- retracted) and nothing else holds them now, as 117's app.heal_hold_release does for posts.
create function app.wall_words_hold_ended() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
declare h record; r jsonb;
begin
  if new.effect <> 'hold' or new.status <> all (array['expired', 'rolled_back', 'retracted']) or old.status is not distinct from new.status then return null; end if;
  for h in select x.id, x.body, x.member_id from app.wall_words_held x
            where (x.decided_at is null or x.decision = 'leave')
              and exists (select 1 from jsonb_array_elements_text(x.flags) g where starts_with(g, 'W52b healer fingerprint ' || new.code)) loop
    r := app.wall_words_read(h.body, h.member_id);
    continue when jsonb_array_length(r -> 'refuse') + jsonb_array_length(r -> 'hold') > 0;
    perform app.wall_words_apply(h.id, 'clear', 'healer');
  end loop;
  return null;
end $$;
revoke execute on function app.wall_words_hold_ended() from public;
create trigger wall_words_hold_ended after update of status on app.heal_fingerprints for each row execute function app.wall_words_hold_ended();
alter table app.heal_fingerprints enable always trigger wall_words_hold_ended;

reset role;
