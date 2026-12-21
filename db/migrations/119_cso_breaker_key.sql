-- 119 The CSO's breaker alerts again (POA&M 38769, High; Aaron, Dec 20). 115's breaker notice keyed itself
-- 'cso:breaker:<day>T<hour>' with an upper-case T, which the notices' key rule (011: ^[a-z0-9_:.-]+$) refuses. So the
-- 11th containment in an hour raised a check violation inside app.cso_contain: the containment failed and Aaron was
-- never told. Only the key changes here (a lower-case t); the function is otherwise 115's, word for word.

reset role;
set local role dog_owner;

create or replace function app.cso_contain(p_item uuid, p_kind text, p_ref uuid) returns text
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
      '/admin/review', 'route', p_ref, 'cso:breaker:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD"t"HH24'));
  end if;
  return out;
end $$;

reset role;
