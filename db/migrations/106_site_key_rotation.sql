-- 106 Key rotation inside the database (Dec 18 review, finding 1; INCIDENT-RESPONSE.md 4.2). Route B (Aaron, Oct 26)
-- keeps the site's keys in Supabase Vault and hands them out through the key broker (dog-keys), so nobody pastes a key.
-- A rotation keeps that rule: a reviewed migration calls keyops.site_key_rotate, which moves a key's current value to
-- <name>_previous, makes a new current value inside the database, and writes the overlap's end date. The broker then
-- sends the previous keys and the end date beside the current ones (supabase/functions/dog-keys/core.mjs), and the site
-- accepts the previous key until that date plus 2 hours (signin/rotation.js). Aaron only approves the pull request.
--
-- Nothing here runs a rotation: these are the functions a later migration calls. They live in their own schema, keyops,
-- owned by the migration's own login, because they read and write Vault, which dog_owner (the owner of everything in
-- app) can't reach; no other role has usage on the schema or execute on the functions.
--
--   keyops.site_key_rotate(keys, days): keys is any of 'session_secret', 'ip_hash_key'; days is 1 to 30 (the window is
--     capped at 30 days, finding 4). A rotation already under way is refused, so a previous key is never overwritten
--     while it may still be in use.
--   keyops.site_key_rotation_end(): removes the previous keys and the end date, ending the overlap early (after a
--     suspected leak, rotate and then end at once: nobody is locked out, a sign-in under way starts again).
--
-- Without a Vault (a local or test database with no vault schema) both refuse with "no vault", and nothing changes.
-- FINGERPRINT_KEY_1 is not rotated here: older fingerprint keys stay by design (RISKS.md RK88).

reset role;
create schema if not exists keyops;
revoke all on schema keyops from public;

create or replace function keyops.site_key_rotate(p_keys text[], p_days integer)
returns text
language plpgsql
security invoker
set search_path = pg_catalog, pg_temp
as $rotate$
declare
  k text;
  cur text;
  prev_id uuid;
  cur_id uuid;
  fresh text;
  ends text;
  ends_id uuid;
  busy boolean;
begin
  if to_regnamespace('vault') is null then raise exception 'no vault'; end if;
  if p_keys is null or cardinality(p_keys) = 0 or not (p_keys <@ array['session_secret', 'ip_hash_key']) then
    raise exception 'keys must be session_secret and/or ip_hash_key';
  end if;
  if p_days is null or p_days < 1 or p_days > 30 then raise exception 'the overlap is 1 to 30 days'; end if;
  execute 'select count(*) > 0 from vault.secrets where name in ($1, $2)' into busy
    using 'dog_session_secret_previous', 'dog_ip_hash_key_previous';
  if busy then raise exception 'a rotation is already under way: end it first (keyops.site_key_rotation_end)'; end if;
  foreach k in array p_keys loop
    execute 'select id from vault.secrets where name = $1' into cur_id using 'dog_' || k;
    execute 'select decrypted_secret from vault.decrypted_secrets where name = $1' into cur using 'dog_' || k;
    if cur_id is null or cur is null or octet_length(cur) < 32 then raise exception 'no current % to rotate', k; end if;
    execute 'select id from vault.secrets where name = $1' into prev_id using 'dog_' || k || '_previous';
    if prev_id is null then
      execute 'select vault.create_secret($1, $2, $3)' using cur, 'dog_' || k || '_previous', 'The previous ' || k || ' during a rotation (migration 106)';
    else
      execute 'select vault.update_secret($1, $2)' using prev_id, cur;
    end if;
    -- 96 hex characters from three random UUIDs (as 022 makes the site's password): made here, seen by no one.
    fresh := replace(gen_random_uuid()::text || gen_random_uuid()::text || gen_random_uuid()::text, '-', '');
    execute 'select vault.update_secret($1, $2)' using cur_id, fresh;
  end loop;
  ends := to_char((now() at time zone 'utc')::date + p_days, 'YYYY-MM-DD');
  execute 'select id from vault.secrets where name = $1' into ends_id using 'dog_key_rotation_ends';
  if ends_id is null then
    execute 'select vault.create_secret($1, $2, $3)' using ends, 'dog_key_rotation_ends', 'When a key rotation''s overlap ends (migration 106)';
  else
    execute 'select vault.update_secret($1, $2)' using ends_id, ends;
  end if;
  cur := null; fresh := null;
  return ends;
end
$rotate$;

create or replace function keyops.site_key_rotation_end()
returns integer
language plpgsql
security invoker
set search_path = pg_catalog, pg_temp
as $end$
declare n integer;
begin
  if to_regnamespace('vault') is null then raise exception 'no vault'; end if;
  execute 'with d as (delete from vault.secrets where name in ($1, $2, $3) returning 1) select count(*)::int from d' into n
    using 'dog_session_secret_previous', 'dog_ip_hash_key_previous', 'dog_key_rotation_ends';
  return n;
end
$end$;

revoke execute on function keyops.site_key_rotate(text[], integer), keyops.site_key_rotation_end() from public;
