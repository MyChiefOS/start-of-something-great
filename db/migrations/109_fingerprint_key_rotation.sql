-- 109 Rotating FINGERPRINT_KEY_1 with an overlap (INCIDENT-RESPONSE.md 4.2; Aaron, Dec 18: "I want a full inventory of
-- what is remaining. I want a large PR that addresses it all."). 106 rotates SESSION_SECRET and IP_HASH_KEY; this does
-- the same for the fingerprint key, in the same way: a reviewed migration calls keyops.fingerprint_key_rotate, which
-- makes the next key (dog_fingerprint_key_2, then 3, up to 5) inside the database and writes the overlap's end date;
-- the key broker sends it beside key 1 (FINGERPRINT_KEY_2, FINGERPRINT_ROTATION_ENDS); the JEVs gate reads every key
-- from Vault (supabase/functions/jevs/index.ts, at most a minute old). Nobody handles a key and nobody is locked out.
--
-- What each key does after a rotation:
--   - The newest key makes everything new: codes, the username and key-file hashes, and the fingerprint an account
--     moves to at its next sign-in.
--   - Older keys stay, by the rule db/README.md has always had ("Never delete an older key"): with them the site and the
--     gate still recognise an account made under an older key, and move it to the newest at its next sign-in. So no
--     member becomes a stranger, whatever they do or don't do during the overlap.
--   - Until the overlap ends (its end date plus 2 hours, signin/rotation.js), the site also sends the username and
--     key-file hashes under the previous key, so a key file stored before the rotation still signs in, and the row
--     keeps both (login_hash_2, key_hash_2 below): a site instance that hasn't had the new key yet still matches.
--     After it, a key file never used during the overlap no longer matches; its member signs in with a new code as
--     on any lost key file (always open), which stores the key file again under the new key.
--   - The gate's own records (a post's text key, its domains, an erasure) stay under key 1, so earlier posts still
--     compare with new ones (016's tables).
--
--   keyops.fingerprint_key_rotate(days): days is 1 to 30. A rotation already under way, or a sixth key (the site reads
--     at most five, signin/config.js), is refused.
--   keyops.fingerprint_key_rotation_end(): removes the end date, ending the overlap early. It never deletes a key.
--
-- 023, 025, 028 and 029's rows stay valid: every new column has a default or is empty, an empty second hash or
-- fingerprint list means "key 1 only", and every function the site or the gate called before still answers the same
-- (the old signatures stay, each now calling the new one with key 1).

reset role;
create schema if not exists keyops;
revoke all on schema keyops from public;

create or replace function keyops.fingerprint_key_rotate(p_days integer)
returns integer
language plpgsql
security invoker
set search_path = pg_catalog, pg_temp
as $rotate$
declare
  top integer;
  fresh text;
  ends text;
  busy boolean;
begin
  if to_regnamespace('vault') is null then raise exception 'no vault'; end if;
  if p_days is null or p_days < 1 or p_days > 30 then raise exception 'the overlap is 1 to 30 days'; end if;
  execute 'select count(*) > 0 from vault.secrets where name = $1' into busy using 'dog_fingerprint_rotation_ends';
  if busy then raise exception 'a rotation is already under way: end it first (keyops.fingerprint_key_rotation_end)'; end if;
  execute 'select max(substr(name, 21)::int) from vault.secrets where name ~ ''^dog_fingerprint_key_[1-9]$''' into top;
  if top is null then raise exception 'no current fingerprint key to rotate'; end if;
  if top >= 5 then raise exception 'the site reads at most five fingerprint keys'; end if;
  -- 96 hex characters from three random UUIDs (as 022 and 106 make theirs): made here, seen by no one.
  fresh := replace(gen_random_uuid()::text || gen_random_uuid()::text || gen_random_uuid()::text, '-', '');
  execute 'select vault.create_secret($1, $2, $3)' using fresh, 'dog_fingerprint_key_' || (top + 1),
    'Fingerprint key ' || (top + 1) || ' (migration 109)';
  ends := to_char((now() at time zone 'utc')::date + p_days, 'YYYY-MM-DD');
  execute 'select vault.create_secret($1, $2, $3)' using ends, 'dog_fingerprint_rotation_ends',
    'When a fingerprint key rotation''s overlap ends (migration 109)';
  fresh := null;
  return top + 1;
end
$rotate$;

create or replace function keyops.fingerprint_key_rotation_end()
returns integer
language plpgsql
security invoker
set search_path = pg_catalog, pg_temp
as $end$
declare n integer;
begin
  if to_regnamespace('vault') is null then raise exception 'no vault'; end if;
  execute 'with d as (delete from vault.secrets where name = $1 returning 1) select count(*)::int from d' into n
    using 'dog_fingerprint_rotation_ends';
  return n;
end
$end$;

revoke execute on function keyops.fingerprint_key_rotate(integer), keyops.fingerprint_key_rotation_end() from public;

set local role dog_owner;

-- ---- 1. The second hash and the fingerprints, kept beside the first ----
alter table app.code_signins
  -- The key the code, its username and its key file were hashed with (023's rows: key 1).
  add column key_version smallint not null default 1 check (key_version between 1 and 5),
  -- During a rotation, the username and key file hashed with the previous key too, so the key file is stored both ways.
  add column login_hash_2 text check (char_length(login_hash_2) = 64 and login_hash_2 ~ '^[0-9a-f]+$'),
  add column file_key_2 text check (char_length(file_key_2) = 64 and file_key_2 ~ '^[0-9a-f]+$'),
  add column key_version_2 smallint check (key_version_2 between 1 and 5),
  -- The claimant's fingerprints under every key the gate holds, newest first and comma-separated (at most five, so
  -- the text has a fixed size limit), and the newest key's number.
  add column fingerprints text check (char_length(fingerprints) <= 324 and fingerprints ~ '^[0-9a-f]{64}(,[0-9a-f]{64}){0,4}$'),
  add column fp_version smallint check (fp_version between 1 and 5),
  add constraint code_signins_second check ((login_hash_2 is null) = (file_key_2 is null) and (login_hash_2 is null) = (key_version_2 is null)
    and (key_version_2 is null or key_version_2 < key_version)),
  add constraint code_signins_fps check ((fingerprints is null) = (fp_version is null) and (fingerprints is null or fingerprint = split_part(fingerprints, ',', 1)));

alter table app.file_keys
  add column key_version smallint not null default 1 check (key_version between 1 and 5),
  add column login_hash_2 text unique check (char_length(login_hash_2) = 64 and login_hash_2 ~ '^[0-9a-f]+$'),
  add column key_hash_2 text check (char_length(key_hash_2) = 64 and key_hash_2 ~ '^[0-9a-f]+$'),
  add column key_version_2 smallint check (key_version_2 between 1 and 5),
  add column fingerprints text check (char_length(fingerprints) <= 324 and fingerprints ~ '^[0-9a-f]{64}(,[0-9a-f]{64}){0,4}$'),
  add column fp_version smallint check (fp_version between 1 and 5),
  add constraint file_keys_second check ((login_hash_2 is null) = (key_hash_2 is null) and (login_hash_2 is null) = (key_version_2 is null)
    and (key_version_2 is null or key_version_2 < key_version)),
  add constraint file_keys_fps check ((fingerprints is null) = (fp_version is null) and (fingerprints is null or fingerprint = split_part(fingerprints, ',', 1)));

grant update (key_version, login_hash_2, file_key_2, key_version_2, fingerprints, fp_version) on app.code_signins to dog_signin;
grant insert (key_version, login_hash_2, key_hash_2, key_version_2, fingerprints, fp_version) on app.file_keys to dog_signin;
grant update (login_hash, key_hash, key_version, login_hash_2, key_hash_2, key_version_2) on app.file_keys to dog_signin;

-- ---- 2. The sign-in functions, as the sign-in role (as 023, 037 and 053 made them) ----
grant create on schema app to dog_signin;
set local role dog_signin;

-- A code under the site's current key, and during a rotation the username and key file under the previous key too.
-- 023's four-argument code_issue makes the row (and clears old codes); this adds the key numbers and second hashes.
create function app.code_issue(p_code_hash text, p_browser_hash text, p_login_hash text, p_file_key text,
  p_key_version smallint, p_login_hash_2 text, p_file_key_2 text, p_key_version_2 smallint)
returns void
language plpgsql security definer set search_path = pg_catalog
as $$
begin
  if p_key_version is null or p_key_version not between 1 and 5
     or (p_login_hash_2 is null) <> (p_file_key_2 is null) or (p_login_hash_2 is null) <> (p_key_version_2 is null)
     or (p_login_hash_2 is not null and (p_login_hash_2 !~ '^[0-9a-f]{64}$' or p_file_key_2 !~ '^[0-9a-f]{64}$'
         or p_key_version_2 not between 1 and 5 or p_key_version_2 >= p_key_version)) then
    raise exception 'bad code request' using errcode = '22023';
  end if;
  perform app.code_issue(p_code_hash, p_browser_hash, p_login_hash, p_file_key);
  update app.code_signins c set key_version = p_key_version, login_hash_2 = p_login_hash_2, file_key_2 = p_file_key_2,
    key_version_2 = p_key_version_2 where c.code_hash = p_code_hash;
end
$$;

-- The gate's claim with the claimant's fingerprints under every key it holds, newest first (p_key_version: the newest
-- key's number). p_code_hash and p_login_hash are under one key, whichever the code was made with: the gate tries each.
-- 028's claim does the claiming; this records the fingerprints on the claimed code.
create function app.code_claim_keys(p_code_hash text, p_login_hash text, p_founder boolean, p_fingerprints text[], p_key_version smallint)
returns boolean
language plpgsql security definer set search_path = pg_catalog
as $$
begin
  if p_fingerprints is null or cardinality(p_fingerprints) not between 1 and 5
     or array_to_string(p_fingerprints, ',', '*') !~ '^[0-9a-f]{64}(,[0-9a-f]{64}){0,4}$'
     or p_key_version is null or p_key_version not between 1 and 5 then
    return false;
  end if;
  if not app.code_claim(p_code_hash, p_fingerprints[1], p_login_hash, p_founder) then
    return false;
  end if;
  update app.code_signins c set fingerprints = array_to_string(p_fingerprints, ','), fp_version = p_key_version
    where c.code_hash = p_code_hash and c.login_hash = p_login_hash and c.fingerprint = p_fingerprints[1] and c.status = 'claimed';
  return true;
end
$$;

-- 028's code sign-in, with the account found under every key the claim carries and moved to the newest, and the key
-- file stored under both keys of a rotation.
create or replace function app.code_sign_in(p_browser_hash text, p_display_name text, p_session_hash text, p_session_days integer,
                                 p_region text)
returns table (status text, member_id uuid, is_new boolean, trust_level smallint, is_admin boolean)
language plpgsql security definer set search_path = pg_catalog
as $$
declare
  c app.code_signins%rowtype;
  s record;
  fresh boolean;
  fps text[];
  fpv smallint;
begin
  if p_browser_hash is null or p_browser_hash !~ '^[0-9a-f]{64}$' then
    raise exception 'bad code request' using errcode = '22023';
  end if;
  select * into c from app.code_signins x
    where x.browser_hash = p_browser_hash and x.status = 'claimed' and x.expires_at > now()
    order by x.claimed_at desc limit 1 for update;
  if not found then
    if exists (select 1 from app.code_signins x where x.browser_hash = p_browser_hash and x.status = 'waiting' and x.expires_at > now()) then
      return query select 'waiting'::text, null::uuid, null::boolean, null::smallint, null::boolean;
    else
      return query select 'expired'::text, null::uuid, null::boolean, null::smallint, null::boolean;
    end if;
    return;
  end if;
  update app.code_signins x set status = 'used', used_at = now() where x.id = c.id;
  -- 109: the claimant's fingerprints under every key the gate holds, newest first, so the account is found under
  -- whichever key it was made with and moves to the newest; a claim from before 109 has the one fingerprint, key 1.
  fps := coalesce(string_to_array(c.fingerprints, ','), array[c.fingerprint]);
  fpv := coalesce(c.fp_version, 1::smallint);
  begin
    select * into s from app.sign_in_core('github', fps, fpv, 1::smallint, p_display_name,
                                     p_session_hash, p_session_days, null::timestamptz, null::uuid, p_region);
  exception when sqlstate 'P0001' then
    if sqlerrm <> 'region' then
      raise;
    end if;
    delete from app.code_signins x where x.id = c.id;
    return query select 'region'::text, null::uuid, null::boolean, null::smallint, null::boolean;
    return;
  end;
  -- The key file chosen with this code becomes the member's, replacing any earlier one.
  -- A fresh row, so the wrong-file count starts at 0: any earlier key file for this member, this GitHub account or this
  -- username goes (a username another account used before a rename keeps no key file).
  -- 109: under every key the claim and the code carry, and the key file's hashes under both keys of a rotation.
  delete from app.file_keys f where f.member_id = s.member_id or f.fingerprint = any (fps) or string_to_array(f.fingerprints, ',') && fps
    or f.login_hash = c.login_hash or f.login_hash = c.login_hash_2 or f.login_hash_2 = c.login_hash or f.login_hash_2 = c.login_hash_2;
  insert into app.file_keys (member_id, fingerprint, login_hash, key_hash, key_version, login_hash_2, key_hash_2, key_version_2, fingerprints, fp_version)
    values (s.member_id, fps[1], c.login_hash, c.file_key, c.key_version, c.login_hash_2, c.file_key_2, c.key_version_2, array_to_string(fps, ','), fpv);
  -- The founder's first code sign-in makes him administrator (fix 9), if nobody is yet. The promotion ends every
  -- session he had, the one just made too, so the browser is signed in again, now as administrator. If the promotion
  -- is refused (a second sign-in method, a race with another promotion), it is undone alone: the sign-in stands as a
  -- member's, and the refusal is recorded with its error code only.
  if c.founder and not exists (select 1 from app.members m where m.is_admin) then
    fresh := s.is_new;
    begin
      perform app.founder_promote(s.member_id);
      select * into s from app.sign_in_core('github', fps, fpv, 1::smallint, p_display_name,
                                       p_session_hash, p_session_days, null::timestamptz, null::uuid, null::text);
      s.is_new := fresh;
    exception when sqlstate '42501' or sqlstate '23505' or sqlstate '02000' then
      insert into app.audit_log (action, subject_kind, subject_id, detail)
        values ('admin.founder_refused', 'member', s.member_id, jsonb_build_object('code', sqlstate));
    end;
  end if;
  return query select 'ok'::text, s.member_id, s.is_new, s.trust_level, s.is_admin;
end
$$;

-- 053's lane 1, with the locked account found under any of the claim's fingerprints for the audit row.
create or replace function app.code_sign_in_pin(p_browser_hash text, p_display_name text, p_session_hash text, p_session_days integer,
  p_region text, p_pin text, p_public bytea, p_label text, p_challenge text, p_origin text, p_signature bytea, p_remove_others boolean)
returns table (status text, member_id uuid, is_new boolean, trust_level smallint, is_admin boolean, key_id uuid)
language plpgsql security definer set search_path = pg_catalog as $$
declare s record; replaced boolean; kid uuid; why text; gone integer := 0;
begin
  if p_pin is null or p_pin !~ '^[0-9]{6}$' or app.pin_weak(p_pin) then
    return query select 'weak_pin'::text, null::uuid, null::boolean, null::smallint, null::boolean, null::uuid; return;
  end if;
  if not app.signin_proof(p_public, p_challenge, p_origin, p_signature) then
    perform app.audit_add('signin.failed', null, null, jsonb_build_object('lane', 'code', 'reason', 'bad_proof'), 'failure');
    return query select 'bad_proof'::text, null::uuid, null::boolean, null::smallint, null::boolean, null::uuid; return;
  end if;
  begin
    select * into s from app.code_sign_in(p_browser_hash, p_display_name, p_session_hash, p_session_days, p_region) x;
    if s.status <> 'ok' then
      if s.status = 'expired' then
        perform app.audit_add('signin.failed', null, null, jsonb_build_object('lane', 'code', 'reason', 'code_expired'), 'failure');
      end if;
      return query select s.status, null::uuid, null::boolean, null::smallint, null::boolean, null::uuid; return;
    end if;
    replaced := app.pin_store(s.member_id, p_pin);
    kid := app.browser_key_add(s.member_id, p_public, p_label);
  exception when sqlstate 'P0001' or sqlstate '22023' or sqlstate '23505' then
    why := app.signin_refusal(sqlstate, sqlerrm);
    if why is null then raise; end if;
    -- 053: a refusal while locked is recorded, against the member the claimed code names (the second review of 053, 6).
    if why = 'locked' then
      perform app.audit_add('signin.refused', 'member', (select i.member_id from app.code_signins x
          join app.identities i on i.provider = 'github' and i.fingerprint = any (coalesce(string_to_array(x.fingerprints, ','), array[x.fingerprint]))
          where x.browser_hash = p_browser_hash and x.status = 'claimed' order by x.claimed_at desc limit 1),
        jsonb_build_object('lane', 'code', 'reason', 'locked'), 'failure');
    end if;
    return query select why, null::uuid, null::boolean, null::smallint, null::boolean, null::uuid; return;
  end;
  if replaced and coalesce(p_remove_others, false) then
    delete from app.browser_keys b where b.member_id = s.member_id and b.id <> kid;
    get diagnostics gone = row_count;
  end if;
  if replaced then
    perform app.notify(s.member_id, 'signin_pin', 'Your PIN was changed',
      'Your PIN was set again when you signed in with a code posted through GitHub'
      || case when gone > 0 then ', and your other browsers (' || gone || ') were removed' else '' end
      || '. If that wasn''t you, sign out everywhere from your account page.', '/account', 'member', s.member_id,
      'signin:pinset:' || p_session_hash);
  end if;
  return query select 'ok'::text, s.member_id, s.is_new, s.trust_level, s.is_admin, kid;
end $$;

-- 053's lane 2 with the previous key's hashes beside the current key's (the new signature).
create function app.file_sign_in_pin(p_login_hash text, p_key_hash text, p_key_version smallint, p_login_hash_2 text, p_key_hash_2 text,
  p_key_version_2 smallint, p_display_name text, p_session_hash text,
  p_session_days integer, p_region text, p_pin text, p_public bytea, p_label text, p_challenge text, p_origin text, p_signature bytea,
  p_pin_again text)
returns table (status text, member_id uuid, is_new boolean, trust_level smallint, is_admin boolean, key_id uuid, tries_left smallint, wait_seconds integer)
language plpgsql security definer set search_path = pg_catalog as $$
declare k app.file_keys%rowtype; s record; kid uuid; first_pin boolean; why text; locked_now boolean; matched boolean;
begin
  if p_login_hash is null or p_login_hash !~ '^[0-9a-f]{64}$' or p_key_hash is null or p_key_hash !~ '^[0-9a-f]{64}$' then
    raise exception 'bad key file request' using errcode = '22023';
  end if;
  -- 109: the current key's version, and during a fingerprint key rotation the previous key's hashes and version too.
  if p_key_version is null or p_key_version not between 1 and 5
     or (p_login_hash_2 is null) <> (p_key_hash_2 is null) or (p_login_hash_2 is null) <> (p_key_version_2 is null)
     or (p_login_hash_2 is not null and (p_login_hash_2 !~ '^[0-9a-f]{64}$' or p_key_hash_2 !~ '^[0-9a-f]{64}$'
         or p_key_version_2 not between 1 and 5 or p_key_version_2 >= p_key_version)) then
    raise exception 'bad key file request' using errcode = '22023';
  end if;
  if p_pin is null or p_pin !~ '^[0-9]{6}$' then
    return query select 'wrong_pin'::text, null::uuid, null::boolean, null::smallint, null::boolean, null::uuid, null::smallint, null::integer; return;
  end if;
  if not app.signin_proof(p_public, p_challenge, p_origin, p_signature) then
    perform app.audit_add('signin.failed', null, null, jsonb_build_object('lane', 'key_file', 'reason', 'bad_proof'), 'failure');
    return query select 'bad_proof'::text, null::uuid, null::boolean, null::smallint, null::boolean, null::uuid, null::smallint, null::integer; return;
  end if;
  -- 109: the username's key file under either key: its stored hash, or the second one kept beside it during a rotation.
  -- A row matched under the current key comes first (a username another account held before a rename).
  select * into k from app.file_keys f
    where f.login_hash = p_login_hash or f.login_hash_2 = p_login_hash
       or (p_login_hash_2 is not null and (f.login_hash = p_login_hash_2 or f.login_hash_2 = p_login_hash_2))
    order by (f.login_hash = p_login_hash or f.login_hash_2 is not distinct from p_login_hash) desc, f.created_at desc limit 1 for update;
  -- The file matches when one stored pair (username and file under one key) equals one pair sent, under the same key.
  matched := found and coalesce((k.login_hash = p_login_hash and k.key_hash = p_key_hash)
    or (k.login_hash = p_login_hash_2 and k.key_hash = p_key_hash_2)
    or (k.login_hash_2 = p_login_hash and k.key_hash_2 = p_key_hash)
    or (k.login_hash_2 = p_login_hash_2 and k.key_hash_2 = p_key_hash_2), false);
  -- 053: while the account is locked, no key file or PIN is tested or counted, and every try gets the same answer.
  if found and app.signin_is_locked(k.member_id) then
    perform app.audit_add('signin.refused', 'member', k.member_id, jsonb_build_object('lane', 'key_file', 'reason', 'locked'), 'failure');
    return query select 'locked'::text, null::uuid, null::boolean, null::smallint, null::boolean, null::uuid, null::smallint, null::integer; return;
  end if;
  if found and k.paused_until > now() then
    return query select 'paused'::text, null::uuid, null::boolean, null::smallint, null::boolean, null::uuid, null::smallint,
      greatest(1, ceil(extract(epoch from k.paused_until - now()))::integer); return;
  end if;
  if not matched then
    if found then
      update app.file_keys f set failed = f.failed + 1 where f.id = k.id returning * into k;
      if k.failed >= 3 then
        update app.file_keys f set failed = 0, paused_until = now() + interval '10 minutes', last_paused_at = now() where f.id = k.id;
        -- 053: the pause counts wrong files since the last right one; the lock, failed sign-ins in the last 15 minutes.
        -- The same 3 may or may not have locked the account (the third review of 053, M1), so the words say which.
        locked_now := app.signin_is_locked(k.member_id);
        begin
          perform app.notify(null, 'alert', case when exists (select 1 from app.members m where m.id = k.member_id and m.is_admin)
              then 'Key-file sign-in paused on your own account' else 'Key-file sign-in paused for one account' end,
            '3 wrong key files were tried for one member''s GitHub username, so signing in with a key file is paused for that '
            || 'username for 10 minutes. ' || case when locked_now
              then 'Failed sign-ins, these included, also locked the account''s sign-in for 15 minutes, every way in; you can release it from the Console.'
              else 'Their browser and their GitHub sign-in still work.' end, '/admin/console', 'member', k.member_id,
            'watch:paused:' || k.id::text || ':' || to_char(now() at time zone 'UTC', 'YYYYMMDDHH24MI'));
        exception when others then null;
        end;
        perform app.notify(k.member_id, 'signin_keyfile', 'Key-file sign-in paused for 10 minutes',
          '3 wrong key files were tried with your GitHub username, so signing in with your key file is paused for 10 minutes; '
          || 'then it works again. Your account is safe. ' || case when locked_now
            then 'Failed sign-ins, these included, also locked signing in to your account for 15 minutes, every way in; browsers already signed in stay '
              || 'signed in. After that, this browser with your PIN or a new code on the join page sign you in.'
            else 'This browser, with your PIN, and a new code on the join page still sign you in.' end
          || ' If it wasn''t you, you don''t need to do anything.', '/account', 'member', k.member_id,
          'signin:keyfile:paused:' || k.id::text || ':' || to_char(now() at time zone 'UTC', 'YYYYMMDDHH24MI'));
        if locked_now then
          return query select 'locked'::text, null::uuid, null::boolean, null::smallint, null::boolean, null::uuid, null::smallint, null::integer; return;
        end if;
        return query select 'paused'::text, null::uuid, null::boolean, null::smallint, null::boolean, null::uuid, null::smallint, 600; return;
      end if;
    end if;
    -- 053: when this wrong file made the lock, the answer says so (the fourth review of 053, L-1).
    if found and app.signin_is_locked(k.member_id) then
      return query select 'locked'::text, null::uuid, null::boolean, null::smallint, null::boolean, null::uuid, null::smallint, null::integer; return;
    end if;
    if not found then
      -- 053: no account has a key file for this username; recorded, with nothing to count against (V-222462).
      perform app.audit_add('signin.failed', null, null, jsonb_build_object('lane', 'key_file', 'reason', 'no_account'), 'failure');
    end if;
    return query select 'no_match'::text, null::uuid, null::boolean, null::smallint, null::boolean, null::uuid, null::smallint, null::integer; return;
  end if;
  -- The right file. Its PIN, or (an account from before 037) the PIN it sets now, typed twice.
  first_pin := not exists (select 1 from app.signin_pins x where x.member_id = k.member_id);
  if first_pin then
    if app.pin_weak(p_pin) then
      return query select 'weak_pin'::text, null::uuid, null::boolean, null::smallint, null::boolean, null::uuid, null::smallint, null::integer; return;
    end if;
    if p_pin_again is distinct from p_pin then
      return query select 'confirm_pin'::text, null::uuid, null::boolean, null::smallint, null::boolean, null::uuid, null::smallint, null::integer; return;
    end if;
  elsif not app.pin_matches(k.member_id, p_pin) then
    update app.file_keys f set pin_failed = least(f.pin_failed + 1, 10) where f.id = k.id returning * into k;
    perform app.pin_wrong(k.member_id, 'file', k.id, k.pin_failed);
    if k.pin_failed >= 10 then
      delete from app.file_keys f where f.id = k.id;
      return query select 'start_again'::text, null::uuid, null::boolean, null::smallint, null::boolean, null::uuid, 0::smallint, null::integer; return;
    end if;
    if app.signin_is_locked(k.member_id) then
      return query select 'locked'::text, null::uuid, null::boolean, null::smallint, null::boolean, null::uuid, null::smallint, null::integer; return;
    end if;
    return query select 'wrong_pin'::text, null::uuid, null::boolean, null::smallint, null::boolean, null::uuid, (10 - k.pin_failed)::smallint, null::integer; return;
  end if;
  begin
    select * into s from app.sign_in_core('github', coalesce(string_to_array(k.fingerprints, ','), array[k.fingerprint]), coalesce(k.fp_version, 1::smallint), 1::smallint, p_display_name,
                                     p_session_hash, p_session_days, null::timestamptz, null::uuid, p_region);
    if first_pin then
      perform app.pin_store(s.member_id, p_pin);
    end if;
    kid := app.browser_key_add(s.member_id, p_public, p_label);
  exception when sqlstate 'P0001' or sqlstate '22023' or sqlstate '23505' then
    why := app.signin_refusal(sqlstate, sqlerrm);
    if why is null then raise; end if;
    return query select why, null::uuid, null::boolean, null::smallint, null::boolean, null::uuid, null::smallint, null::integer; return;
  end;
  -- 030's alert: the right key file after wrong ones for the username (since the review of 037, after a pause in the
  -- last day too). All of it inside the catch.
  begin
    if k.failed >= coalesce((select w.wrong_files_before from app.watch_settings w limit 1), 3) or k.last_paused_at > now() - interval '1 day' then
      perform app.notify(null, 'alert', 'A sign-in after wrong key files',
        'The right key file signed in after wrong ones were tried for the same GitHub username. If the wrong ones weren''t '
        || 'the member''s own mistakes, someone else has been trying their username.', '/controls',
        'member', k.member_id, 'watch:afterfail:' || k.id::text || ':' || to_char(now() at time zone 'UTC', 'YYYYMMDD'));
    end if;
  exception when others then null;
  end;
  update app.file_keys f set used_at = now(), failed = 0, pin_failed = 0 where f.id = k.id;
  -- 109: the member moves to the newer key at this sign-in. The hashes the site sent replace the stored ones only when
  -- they are under a newer key (a site instance that hasn't had the new key yet never moves anyone back), or add the
  -- previous key's beside them; another row for the same username under the new key (a rename) goes first.
  if p_key_version > k.key_version or (p_key_version = k.key_version and k.login_hash_2 is null and p_login_hash_2 is not null) then
    delete from app.file_keys f where f.id <> k.id and (f.login_hash = p_login_hash or f.login_hash_2 = p_login_hash
      or f.login_hash = p_login_hash_2 or f.login_hash_2 = p_login_hash_2);
    update app.file_keys f set login_hash = p_login_hash, key_hash = p_key_hash, key_version = p_key_version,
      login_hash_2 = p_login_hash_2, key_hash_2 = p_key_hash_2, key_version_2 = p_key_version_2 where f.id = k.id;
  end if;
  perform app.notify(s.member_id, 'signin_browser', 'New browser added',
    'Your key file and PIN added a new browser (' || p_label || ') and signed it in. If that wasn''t you, remove it on your '
    || 'account page and sign out everywhere.', '/account', 'member', s.member_id, 'signin:browser:' || kid::text);
  return query select 'ok'::text, s.member_id, s.is_new, s.trust_level, s.is_admin, kid, null::smallint, null::integer;
end $$;

-- 053's lane 2 under its old signature, for a site instance from before 109 (it hashed with key 1 only).
create or replace function app.file_sign_in_pin(p_login_hash text, p_key_hash text, p_display_name text, p_session_hash text,
  p_session_days integer, p_region text, p_pin text, p_public bytea, p_label text, p_challenge text, p_origin text, p_signature bytea,
  p_pin_again text)
returns table (status text, member_id uuid, is_new boolean, trust_level smallint, is_admin boolean, key_id uuid, tries_left smallint, wait_seconds integer)
language sql security definer set search_path = pg_catalog as $$
  select * from app.file_sign_in_pin(p_login_hash, p_key_hash, 1::smallint, null::text, null::text, null::smallint, p_display_name,
    p_session_hash, p_session_days, p_region, p_pin, p_public, p_label, p_challenge, p_origin, p_signature, p_pin_again)
$$;

-- 053's lane 3, keeping the account's own key version.
create or replace function app.browser_sign_in(p_key_id uuid, p_display_name text, p_session_hash text, p_session_days integer,
  p_region text, p_pin text, p_challenge text, p_origin text, p_signature bytea)
returns table (status text, member_id uuid, is_new boolean, trust_level smallint, is_admin boolean, tries_left smallint)
language plpgsql security definer set search_path = pg_catalog as $$
declare b app.browser_keys%rowtype; s record; fp text; fv smallint; why text;
begin
  select * into b from app.browser_keys x where x.id = p_key_id for update;
  if not found then
    return query select 'no_key'::text, null::uuid, null::boolean, null::smallint, null::boolean, null::smallint; return;
  end if;
  -- The proof first: without this browser's private key, no PIN is ever tested.
  if not app.signin_proof(b.public_key, p_challenge, p_origin, p_signature) then
    perform app.audit_add('signin.failed', 'member', b.member_id, jsonb_build_object('lane', 'browser', 'reason', 'bad_proof'), 'failure');
    return query select 'bad_proof'::text, null::uuid, null::boolean, null::smallint, null::boolean, null::smallint; return;
  end if;
  -- 053: while the account is locked, no PIN is tested or counted, and every try gets the same answer.
  if app.signin_is_locked(b.member_id) then
    perform app.audit_add('signin.refused', 'member', b.member_id, jsonb_build_object('lane', 'browser', 'reason', 'locked'), 'failure');
    return query select 'locked'::text, null::uuid, null::boolean, null::smallint, null::boolean, null::smallint; return;
  end if;
  if not app.pin_matches(b.member_id, p_pin) then
    if not exists (select 1 from app.signin_pins x where x.member_id = b.member_id) then
      return query select 'no_key'::text, null::uuid, null::boolean, null::smallint, null::boolean, null::smallint; return;
    end if;
    update app.browser_keys x set failed = least(x.failed + 1, 10) where x.id = b.id returning * into b;
    perform app.pin_wrong(b.member_id, 'browser', b.id, b.failed);
    if b.failed >= 10 then
      delete from app.browser_keys x where x.id = b.id;
      return query select 'cancelled'::text, null::uuid, null::boolean, null::smallint, null::boolean, 0::smallint; return;
    end if;
    if app.signin_is_locked(b.member_id) then
      return query select 'locked'::text, null::uuid, null::boolean, null::smallint, null::boolean, null::smallint; return;
    end if;
    return query select 'wrong_pin'::text, null::uuid, null::boolean, null::smallint, null::boolean, (10 - b.failed)::smallint; return;
  end if;
  -- The member's GitHub sign-in method, the one their account began with (never a fingerprint the caller names).
  -- 109: with the key version it is stored under, so signing in never relabels a fingerprint made with a newer key.
  select i.fingerprint, i.key_version into fp, fv from app.identities i where i.member_id = b.member_id and i.provider = 'github'
    order by (i.linked_by is null) desc, i.created_at limit 1;
  if fp is null then
    return query select 'no_key'::text, null::uuid, null::boolean, null::smallint, null::boolean, null::smallint; return;
  end if;
  begin
    select * into s from app.sign_in_core('github', array[fp], fv, 1::smallint, p_display_name,
                                     p_session_hash, p_session_days, null::timestamptz, null::uuid, p_region);
  exception when sqlstate 'P0001' or sqlstate '22023' or sqlstate '23505' then
    why := app.signin_refusal(sqlstate, sqlerrm);
    if why is null then raise; end if;
    return query select why, null::uuid, null::boolean, null::smallint, null::boolean, null::smallint; return;
  end;
  update app.browser_keys x set failed = 0, used_at = now() where x.id = b.id;
  return query select 'ok'::text, s.member_id, s.is_new, s.trust_level, s.is_admin, null::smallint;
end $$;

-- How far a rotation has got, for /api/ready: counts only. Key files and GitHub sign-in methods by the key they are
-- stored under (the newest key's number is what the site reads as current).
create function app.fingerprint_key_counts()
returns jsonb
language sql stable security definer set search_path = pg_catalog as $$
  select jsonb_build_object(
    'key_files', coalesce((select jsonb_object_agg(v::text, n) from (select f.key_version as v, count(*) as n from app.file_keys f group by 1) x), '{}'::jsonb),
    'key_files_with_second_hash', (select count(*) from app.file_keys f where f.login_hash_2 is not null),
    'github_methods', coalesce((select jsonb_object_agg(v::text, n) from (select i.key_version as v, count(*) as n from app.identities i where i.provider = 'github' group by 1) x), '{}'::jsonb))
$$;

-- Granted by their owner (a REVOKE by any other role changes nothing).
revoke execute on function app.code_issue(text, text, text, text, smallint, text, text, smallint),
  app.code_claim_keys(text, text, boolean, text[], smallint),
  app.file_sign_in_pin(text, text, smallint, text, text, smallint, text, text, integer, text, text, bytea, text, text, text, bytea, text),
  app.fingerprint_key_counts() from public;
grant execute on function app.code_issue(text, text, text, text, smallint, text, text, smallint),
  app.file_sign_in_pin(text, text, smallint, text, text, smallint, text, text, integer, text, text, bytea, text, text, text, bytea, text),
  app.fingerprint_key_counts() to dog_app;
grant execute on function app.code_claim_keys(text, text, boolean, text[], smallint) to dog_jevs;
set local role dog_owner;
revoke create on schema app from dog_signin;

-- ---- 3. The gate's ban checks, with each GitHub account's fingerprint under every key ----
-- 060's two functions, the same except for how many fingerprints they take: the gate now sends each account's
-- fingerprint under every key it holds, so a member is found under whichever key their account is stored under.
grant create on schema app to dog_jevs;
set local role dog_jevs;
create or replace function app.gh_bans_apply(p_fps text[])
returns jsonb
language plpgsql security definer set search_path = pg_catalog
as $$
declare
  r record;
  n_ban integer := 0;
  n_unban integer := 0;
begin
  if p_fps is null or coalesce(array_length(p_fps, 1), 0) > 50000
     or exists (select 1 from unnest(p_fps) f where f is null or f !~ '^[0-9a-f]{64}$') then
    raise exception 'bad ban list' using errcode = '22023';
  end if;
  for r in select m.id from app.members m
            where m.status = 'active' and not m.is_admin
              and exists (select 1 from app.identities i where i.member_id = m.id and i.provider = 'github' and i.fingerprint = any (p_fps))
            order by m.id for update of m loop
    update app.members m set status = 'banned', banned_via = 'github' where m.id = r.id;
    insert into app.audit_log (action, subject_kind, subject_id, detail)
      values ('member.ban_linked', 'member', r.id, jsonb_build_object('source', 'github'));
    perform app.notify(null, 'alert', 'A member banned on GitHub is now banned on the site',
      'Their GitHub account is on the ban list (moderation/bans.json), so their sessions have ended, their agents'' keys are revoked and their posts are hidden. '
      || 'Taking the account off the list unbans them here.',
      '/admin/controls', 'member', r.id, 'banlink:on:' || r.id::text || ':' || to_char(now() at time zone 'UTC', 'YYYYMMDD'));
    n_ban := n_ban + 1;
  end loop;
  for r in select m.id from app.members m
            where m.status = 'banned' and m.banned_via = 'github'
              and not exists (select 1 from app.identities i where i.member_id = m.id and i.provider = 'github' and i.fingerprint = any (p_fps))
            order by m.id for update of m loop
    update app.members m set status = 'active', banned_via = null where m.id = r.id;
    insert into app.audit_log (action, subject_kind, subject_id, detail)
      values ('member.unban_linked', 'member', r.id, jsonb_build_object('source', 'github'));
    perform app.notify(null, 'alert', 'A member is unbanned: their GitHub account is off the ban list',
      'The ban list (moderation/bans.json) no longer has their GitHub account, and that list was the only reason they were banned here. They can sign in again and give their agents new keys.',
      '/admin/controls', 'member', r.id, 'banlink:off:' || r.id::text || ':' || to_char(now() at time zone 'UTC', 'YYYYMMDD'));
    n_unban := n_unban + 1;
  end loop;
  return jsonb_build_object('banned', n_ban, 'unbanned', n_unban);
end
$$;
create or replace function app.gh_site_banned(p_fps text[])
returns boolean
language sql stable security definer set search_path = pg_catalog
as $$
  select exists (select 1 from app.identities i join app.members m on m.id = i.member_id
                  where i.provider = 'github' and i.fingerprint = any (p_fps[1:10]) and m.status = 'banned')
$$;
set local role dog_owner;
revoke create on schema app from dog_jevs;
reset role;
