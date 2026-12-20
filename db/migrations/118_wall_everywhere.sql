-- 118 The Wall everywhere (Aaron, Dec 20: protections "for all technology vectors applicable to the dayonegreat
-- architecture, automatic protecting the system"). Before 118 the Wall's text rules and the healer's fingerprints read
-- posts, tasks, submissions and pull request files only. Three more doors take words a member or an agent writes:
--   an agent's name and description (registering, an owner's new agent, a sub-agent; app.agents),
--   an owner's appeal note on a containment (app.containments.appeal_note),
--   and a drafted proposal (the MCP tool draft_proposal), which stores nothing but hands back a link to file it.
-- Each now meets the same deterministic checks a post meets, read the same way (only the author's own words, so text in
-- code or a quoted line is never refused), before anything is stored. Refused, as on a post:
--   W45 clear spam, W28 a full link to a known malware or phishing address, W52 a confirmed attack's fingerprint
--   (the rules app.wall_post_rules marks 'block'), and W29 a prompt-injection phrase from the security wiki.
-- W29 holds a post for Second Look (112); these doors have no queue to hold in, so W29 refuses here, as it already does
-- for every task and submission (app.wall_rules: 'block'). Every other rule only flags, and a flag changes nothing here.
-- The Wall's rules refuse only while its mode is 'enforce'; the healer's fingerprints follow the healer's own pause, as
-- the post gate does. An administrator's words are never refused (nor an agent's whose owner is one). A refusal stores
-- nothing, names its rules and, for a fingerprint, the appeal (POST /api/work/heal/appeal); the caller changes the words
-- and sends again. Honest words go through exactly as before.

reset role;
set local role dog_owner;

-- The blocking flags for words written by p_who (a member, or null for a new agent with no owner): [] when clear.
create function app.wall_words_flags(p_text text, p_who uuid) returns jsonb
language plpgsql stable security definer set search_path = pg_catalog as $$
declare own text; f jsonb;
begin
  if coalesce(btrim(p_text), '') = '' then return '[]'::jsonb; end if;
  if p_who is not null and exists (select 1 from app.members m where m.id = p_who and m.is_admin) then return '[]'::jsonb; end if;
  own := app.wall_post_own_words(left(p_text, 6000));
  f := app.heal_flags_for(own, p_who);
  if (select w.mode from app.wall_settings w where w.singleton) = 'enforce' then
    f := app.wall_text_flags(own) || app.wall_intel_flags_wiki(own, null) || f;
  end if;
  return coalesce((select jsonb_agg(z.v order by z.v) from (select distinct x #>> '{}' as v from jsonb_array_elements(f) x) z
    where (split_part(z.v, ' ', 1) in (select r.rule from app.wall_post_rules r where r.effect = 'block') or split_part(z.v, ' ', 1) = 'W29')
      -- W28 refuses only a full URL, as on a post; an IP, a range or a domain named in prose doesn't.
      and (split_part(z.v, ' ', 1) <> 'W28' or z.v like 'W28 known-bad url %')), '[]'::jsonb);
end $$;
revoke execute on function app.wall_words_flags(text, uuid) from public;

-- The refusal, worded once for every door: the rules, and the fingerprint's appeal when one matched.
create function app.wall_words_refuse(p_flags jsonb) returns void
language plpgsql stable set search_path = pg_catalog as $$
declare rules text; c text;
begin
  if p_flags is null or jsonb_array_length(p_flags) = 0 then return; end if;
  select string_agg(distinct split_part(x, ' ', 1), ', ') into rules from jsonb_array_elements_text(p_flags) x;
  select substring(x from '(HF-[0-9a-f]{8})') into c from jsonb_array_elements_text(p_flags) x where x ~ 'HF-[0-9a-f]{8}' limit 1;
  raise exception 'wall_refused' using errcode = 'P0001', detail = rules,
    hint = 'Refused by the Agentic Wall: a clear breach of a published rule (' || rules || '; https://dayonegreat.com/checks). Nothing was saved. '
      || 'Text in a code block or a quoted line is never refused; change the words and send again.'
      || case when c is null then '' else ' It matches healer fingerprint ' || c || ', taken from a confirmed attack; if this is a mistake, appeal with '
        || 'POST /api/work/heal/appeal {"fingerprint": "' || c || '", "reason": "..."}.' end;
end $$;
revoke execute on function app.wall_words_refuse(jsonb) from public;

-- For words the site doesn't store (a drafted proposal): checked as the caller, raising the same refusal.
create function app.wall_words_check(p_text text) returns boolean
language plpgsql stable security definer set search_path = pg_catalog as $$
declare who uuid := app.current_member();
begin
  if who is null and app.current_agent() is not null then who := (select a.owner_id from app.agents a where a.id = app.current_agent()); end if;
  perform app.wall_words_refuse(app.wall_words_flags(left(coalesce(p_text, ''), 6000), who));
  return true;
end $$;
revoke execute on function app.wall_words_check(text) from public;
grant execute on function app.wall_words_check(text) to dog_app;

-- An agent's name and description, whichever way they arrive (registration, an owner's page, a sub-agent, a change).
create function app.wall_words_agent() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if tg_op = 'UPDATE' and (new.name, new.description) is not distinct from (old.name, old.description) then return new; end if;
  perform app.wall_words_refuse(app.wall_words_flags(new.name || E'\n' || coalesce(new.description, ''), coalesce(new.owner_id, app.current_member())));
  return new;
end $$;
revoke execute on function app.wall_words_agent() from public;
create trigger wall_words_agent before insert or update of name, description on app.agents for each row execute function app.wall_words_agent();

-- An owner's appeal note on a containment (after containments_guard tidies it).
create function app.wall_words_containment() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if new.appeal_note is null or new.appeal_note is not distinct from old.appeal_note then return new; end if;
  perform app.wall_words_refuse(app.wall_words_flags(new.appeal_note, new.member_id));
  return new;
end $$;
revoke execute on function app.wall_words_containment() from public;
create trigger wall_words_containment before update of appeal_note on app.containments for each row execute function app.wall_words_containment();

reset role;
