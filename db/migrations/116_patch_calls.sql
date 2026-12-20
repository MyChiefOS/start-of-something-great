-- 116 The automatic patch writer's calls (Aaron, Dec 20: "I want a patch coded and deployed automated ... use Qwen or
-- Mistrial"). api/patch.js answers only the Heal code workflow on main; each of its GitHub identity tokens is used once
-- (its jti kept here 7 days), and the calls are capped at 300 a day across writing and reviewing.

reset role;
set local role dog_owner;

create table app.patch_calls (
  id uuid primary key default app.uuid_v7(),
  jti text not null unique check (char_length(jti) between 1 and 100),
  mode text not null check (mode = any (array['write', 'review'])),
  created_at timestamptz not null default now()
);
alter table app.patch_calls enable row level security;
alter table app.patch_calls force row level security;
create policy patch_calls_owner on app.patch_calls for all to dog_owner using (true) with check (true);

-- One call for this token; false when the token was used before or today's 300 calls are spent.
create function app.patch_take(p_jti text, p_mode text) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if p_jti is null or char_length(p_jti) not between 1 and 100 or p_mode is null or p_mode <> all (array['write', 'review']) then return false; end if;
  delete from app.patch_calls c where c.created_at < now() - interval '7 days';
  if (select count(*) from app.patch_calls c where c.created_at > now() - interval '1 day') >= 300 then return false; end if;
  insert into app.patch_calls (jti, mode) values (p_jti, p_mode) on conflict (jti) do nothing;
  return found;
end $$;
revoke execute on function app.patch_take(text, text) from public;
grant execute on function app.patch_take(text, text) to dog_app;

reset role;
