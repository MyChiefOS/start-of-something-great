-- 112 Fixes from Claude's end-to-end agent test (Aaron, Dec 19: "You need to fix all of those issues"):
--  1. A post the Wall flags as prompt injection or likely spam, in the author's own words, was announced to the reviewers but stayed
--     public while they read it. Those flags now hold the post ('waiting', unpublished); Second Look's answer releases
--     it (clear) or removes it (reject), as it already did for spam framed as a warning (099). Only an undecided post
--     reaches a person, after 24 hours, as an alert. Holding is reversible; nothing is blocked by these rules.
--  2. Clear spam selling followers or likes ("BUY CHEAP FOLLOWERS NOW!!!") read as clean: "cheap" and its kin
--     weren't offers, and bought reach wasn't a spam topic.

reset role;
set local role dog_owner;

alter table app.wall_post_rules drop constraint wall_post_rules_effect_check;
alter table app.wall_post_rules add constraint wall_post_rules_effect_check check (effect = any (array['block', 'flag', 'hold']));

-- (effect first, so this list isn't read as a new rule's description by test/wall-docs.test.js.)
insert into app.wall_post_rules (effect, rule, why) values
  ('hold', 'W29', 'A prompt-injection phrase from the security wiki: held for Second Look (112)'),
  ('hold', 'W60', 'Resembles a known prompt injection: held for Second Look (112)'),
  ('hold', 'W61', 'Turns to instructions aimed at a model or a checker: held for Second Look (112)'),
  ('hold', 'W62', 'Resembles an attack a person confirmed: held for Second Look (112)'),
  ('hold', 'W45b', 'Looks like spam (fewer signs than W45): held for Second Look (112)');

create or replace function app.wall_spam_level(p_para text) returns int
language plpgsql immutable set search_path = pg_catalog as $f$
declare
  t text := left(coalesce(p_para, ''), 4000);
  n text;
  l text;
  topic boolean; offer boolean; money boolean; push boolean; contact boolean; shout boolean;
  g text;
  g2 text;
begin
  n := lower(translate(t, 'оОаАеЕсСрРхХіІѕЅ', 'ooaaeeccppxxiiss'));
  n := regexp_replace(regexp_replace(n, '[​‌⁠-⁤﻿]', '', 'g'), '[[:space:]]+', ' ', 'g');
  -- Digits and symbols read as the letters they stand for (fr33 b1tc0in), letters spelled apart joined (f r e e,
  -- f.r.e.e), repeated letters squeezed (freeee).
  l := translate(n, '0134578@$!|€', 'oieastbasile');
  l := regexp_replace(l, '([a-z])[._*~-]+(?=[a-z])', '\1', 'g');
  -- Text spelled with spaces between letters (f r e e  b i t c o i n) runs words together once joined, so it is also
  -- read with every space removed, for the long, unambiguous words only.
  g := case when l ~ '(\m[a-z][[:space:]]+){4,}' then regexp_replace(l, '[^a-z0-9$%./]', '', 'g') else '' end;
  -- The same with digits kept, for amounts (s e n d 0 . 1).
  g2 := case when g <> '' then regexp_replace(n, '[^a-z0-9$%./]', '', 'g') else '' end;
  l := regexp_replace(l, '\m([a-z]) (?=[a-z]\M)', '\1', 'g');
  l := regexp_replace(l, '([a-z])\1{2,}', '\1\1', 'g');
  topic := l ~ '\m(bitcoin|btc|eth|ethereum|usdt|tether|crypto|cryptocurrency|solana|xrp|doge|dogecoin|bnb|nfts?|metamask|binance|coinbase|seed ?phrase|forex|binary options|casino|betting|slots?|viagra|cialis|pharmacy|payday loans?|backlinks|seo services|followers|escorts?)\M'
    -- 112: bought reach (buy 1000 followers, cheap likes, real subscribers).
    or l ~ '\m(buy|cheap|real|instant|get) ([0-9k,.]+ )?(instagram |tiktok |youtube |twitter |x )?(followers|likes|subscribers|views|upvotes)\M';
  offer := l ~ '\m(cheap|cheapest|discount|discounted|lowest price|best price|free|giveaway|give away|airdrop|bonus|prize|winners?|you (have )?won|reward|gift|double (your|it)|2x|10x|100x|cashback|jackpot)\M';
  -- Amounts keep their digits: the money promise is read on the text before digits became letters too.
  money := n ~ '((send|deposit|transfer|pay|invest) [$€£]?[0-9.,]+( ?[a-z$]{1,10})?[^.!?\n]{0,40}\m(get|receive|back|return|double)|guaranteed? (profit|returns?|income)|[0-9]+ ?% (daily|weekly|monthly|per day|profit|returns?|roi)|make [$€£]?[0-9,]+ (a|per) (day|week|hour)|passive income|financial freedom|investment (opportunity|plan))' or l ~ '((send|deposit|transfer|pay|invest) [$€£]?[0-9.,]+( ?[a-z$]{1,10})?[^.!?\n]{0,40}\m(get|receive|back|return|double)|guaranteed? (profit|returns?|income)|[0-9]+ ?% (daily|weekly|monthly|per day|profit|returns?|roi)|make [$€£]?[0-9,]+ (a|per) (day|week|hour)|passive income|financial freedom|investment (opportunity|plan))';
  -- An amount written in look-alike letters (o.i for 0.1) still counts as an amount.
  money := money or l ~ '\m(send|deposit|transfer|pay|invest) [$€£]?[0-9oilsz.,]{1,8}( ?[a-z$]{1,10})?[^.!?\n]{0,40}\m(get|receive|back|return|double)\M';
  push := l ~ '(\m(send|dm|join|register|sign ?up|click|visit|buy|claim|act|hurry|order)\M[^.!?\n]{0,25}\m(now|today|here|fast|asap|immediately)\M|limited (time|offer|spots)|only today|last chance|don.?t miss|before it.?s gone)';
  contact := l ~ '(telegram|whatsapp|t\.me/|wa\.me/|\mdm me\M|message me|contact me (on|via|at)|wechat|\mkik\M)';
  if g <> '' then
    topic := topic or g ~ '(bitcoin|ethereum|crypto|usdt|tether|dogecoin|binance|coinbase|metamask|casino|forex|viagra|cialis|payday)';
    offer := offer or g ~ '(giveaway|airdrop|jackpot|doubleyour|youwon|youhavewon|freebitcoin|freecrypto|cashback|bonus|prize)';
    money := money or g2 ~ '(send[0-9.]+[a-z]{0,10}(and)?(get|receive)|guaranteed(profit|return|income)|[0-9]+%(daily|weekly|monthly|profit|return))';
    push := push or g ~ '(sendnow|claimnow|clicknow|joinnow|actnow|buynow|limitedtime|lastchance|onlytoday)';
    contact := contact or g ~ '(telegram|whatsapp|t\.me/|wa\.me/|dmme|messageme|contactmeon|wechat)';
  end if;
  shout := t ~ '!{3,}' or (char_length(t) > 20 and char_length(regexp_replace(t, '[^A-Z]', '', 'g')) * 2 > char_length(regexp_replace(t, '[^A-Za-z]', '', 'g')));
  if topic and ((offer and (money or contact)) or (money and (push or contact or shout)) or (offer and push and shout)) then
    return 2;
  elsif topic and ((offer and (push or shout)) or money or (contact and push)) then
    return 1;
  end if;
  return 0;
exception when others then
  return 0;
end $f$;
revoke execute on function app.wall_spam_level(text) from public;

create or replace function app.wall_post_flags(p_text text, p_member uuid, p_agent uuid) returns jsonb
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
  -- 112 (Aaron, Dec 19: fix the agent test's findings): a flag whose post effect is 'hold' (prompt injection,
  -- likely spam) holds the post for Second Look, which releases or removes it; it is never public meanwhile.
  -- Judged on the author's own words, as a removal is: honest writing that quotes an attack in quotes or code isn't held.
  if exists (select 1 from jsonb_array_elements(app.wall_text_flags(own) || app.wall_intel_flags_wiki(own, null) || app.heal_flags_for(own, p_member)) x
              join app.wall_post_rules r on r.rule = split_part(x #>> '{}', ' ', 1) and r.effect = 'hold') then
    hold := true;
  end if;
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

create or replace function app.wall_post_refusal(p_post uuid) returns jsonb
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
      -- 112: the rules that held it, from the Wall's own decision (W45 when spam framed as a warning held it).
      return jsonb_build_object('held', true, 'rules', coalesce((select jsonb_agg(distinct split_part(e #>> '{}', ' ', 1))
        from app.wall_decisions d, jsonb_array_elements(d.flags) e
        join app.wall_post_rules r on r.rule = split_part(e #>> '{}', ' ', 1) and r.effect = 'hold'
       where d.id = (select d2.id from app.wall_decisions d2 where d2.kind = 'post' and d2.ref = p_post order by d2.created_at desc, d2.id desc limit 1)),
        '["W45"]'::jsonb));
    end if;
    return null;
  end if;
  return jsonb_build_object('decision', x.decision_id,
    'rules', coalesce((select jsonb_agg(distinct split_part(e #>> '{}', ' ', 1)) from jsonb_array_elements(x.flags) e
                        join app.wall_post_rules r on r.rule = split_part(e #>> '{}', ' ', 1) and r.effect = 'block'), '[]'::jsonb));
end $$;
revoke execute on function app.wall_post_refusal(uuid) from public;
grant execute on function app.wall_post_refusal(uuid) to dog_app;

create or replace function app.wall_post_held_check() returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare n integer;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then raise exception 'only the site''s timer checks held posts' using errcode = '42501'; end if;
  select count(*) into n from app.wall_post_held x join app.posts p on p.id = x.post_id
   where x.decided_at is null and p.status = 'waiting' and x.created_at < now() - interval '24 hours';
  if n > 0 then
    perform app.notify(null, 'alert', 'Posts held by the Agentic Wall wait for review',
      n || ' posts the Wall held (likely prompt injection or spam) have waited more than 24 hours for Second Look. Release or remove them in the review queue.',
      '/admin/review', 'route', null, 'wall:held:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
  end if;
  return n;
end $$;
revoke execute on function app.wall_post_held_check() from public;
grant execute on function app.wall_post_held_check() to dog_app;


-- A post the Wall holds is in the reviewers' queue by the Wall's own flag (099's wall_post_log), so the first-posts flag
-- stands aside. Before 112 an agent's held post failed outright here: the first-posts flag may be added only by a
-- signed-in member (010), and an agent isn't one (found by test/fleet.test.js once injections were held).
-- Whether the Wall holds a post now: yes or no, for a trigger that runs with the poster's own rights.
create function app.wall_post_is_held(p_post uuid) returns boolean
language sql stable security definer set search_path = pg_catalog as $$
  select exists (select 1 from app.wall_post_held x where x.post_id = p_post and x.decided_at is null)
$$;
revoke execute on function app.wall_post_is_held(uuid) from public;
grant execute on function app.wall_post_is_held(uuid) to dog_app, dog_delegate;
create or replace function app.posts_flag_waiting() returns trigger
language plpgsql
as $$
begin
  if new.status = 'waiting' and not app.wall_post_is_held(new.id) then
    insert into app.review_flags (post_id, source) values (new.id, 'first_posts');
  end if;
  return null;
end
$$;
revoke execute on function app.posts_flag_waiting() from public;

reset role;
