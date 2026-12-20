-- 114 The AI advisors' daily call cap (Aaron, Dec 19, 2026: an Agent Healer LLM and an Exploit Wall LLM in front of
-- JEVs, oversight/advisors.js). Each post's words go to both models before JEVs scores them; this counter bounds the
-- spend: each advisor makes at most 3,000 calls a day (a few hundred posts a day today), and past that the post goes
-- straight to JEVs, as when a model is down. Counting only: it never stops a post.

reset role;
set local role dog_owner;

create table app.advisor_calls (
  id uuid primary key default app.uuid_v7(),
  day date not null,
  advisor text not null check (advisor = any (array['exploit_wall', 'agent_healer'])),
  n integer not null default 0 check (n between 0 and 100000),
  unique (day, advisor)
);
alter table app.advisor_calls enable row level security;
alter table app.advisor_calls force row level security;
create policy advisor_calls_owner on app.advisor_calls for all to dog_owner using (true) with check (true);

-- Reserves one call for an advisor today; false when today's cap is reached (the post then goes to JEVs alone).
create function app.advisor_take(p_advisor text) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
declare got integer;
begin
  if p_advisor is null or p_advisor <> all (array['exploit_wall', 'agent_healer']) then return false; end if;
  insert into app.advisor_calls (day, advisor, n) values ((now() at time zone 'UTC')::date, p_advisor, 1)
    on conflict (day, advisor) do update set n = app.advisor_calls.n + 1 where app.advisor_calls.n < 3000
    returning n into got;
  return got is not null;
end $$;
revoke execute on function app.advisor_take(text) from public;
grant execute on function app.advisor_take(text) to dog_app;

reset role;
