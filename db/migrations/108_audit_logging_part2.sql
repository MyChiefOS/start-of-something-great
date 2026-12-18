-- 108 Audit logging, the second part: AL11 to AL15 (ACCEPTANCE.md; AUDIT-LOGGING.md), to NIST SP 800-53 Rev 5 (AU-5,
-- AU-6, AU-7, AU-9(2), AU-9(3), AU-10) and the DISA Application Security and Development STIG, as Aaron chose on Nov 8
-- (harness/FACTS.md): "Also a private copy on Vercel" (V-222481, V-222482, V-222506), a hash chain and signed digest
-- (V-222507), and halt on audit failure (V-222486): "Follow the STIG guidelines."
--
--   * AL11, halt on audit failure. Every audit row is written in the same transaction as what it records (053), so an
--     action whose row can't be written doesn't happen. New here: a write that fails because of the audit log is
--     reported to Aaron at once, from outside the failed transaction (app.audit_failure_note, called by db/index.js),
--     since an alert written inside it would be undone with it (V-222484, V-222485).
--   * AL12, tamper evidence. Every audit row is chained to the one before by SHA-256 (app.audit_chain). The chain is
--     sealed by the timer, a minute behind, not inside each write: one lock over every audited write would make each
--     sign-in wait on the slowest transaction then writing (a denial of service against ourselves). Every run checks
--     the newest link and re-reads up to 20,000 older ones, so the whole chain is re-checked again and again. Once a
--     day the chain's head goes into the public log (038) as an "audit.digest" entry, which the log's Ed25519 checkpoint
--     signs and GitHub's witness keeps. A broken link alerts Aaron at once and halts the audited writes (below) until an
--     administrator resumes them, with a reason, on the chain itself.
--   * The halt (V-222486) stops only audited writes, never the site: reading, signing in and out, the sweep of expired
--     sessions, the administrators' reads and the audit log's own records go on, so Aaron can always sign in and
--     resume, and nobody is locked out or in. Those keep being chained.
--   * AL13, the private copy. app.audit_copy_claim hands the timer (oversight/auditcopy.js) the sealed records not yet
--     copied, 5,000 at a time, at least once a day and every minute while behind; the timer writes them to a private
--     Vercel Blob store and reports back. The request details (network address and headers) go in separate files that
--     the timer deletes once they are a year old, as the database does (AL2). A failed copy alerts Aaron once a day;
--     the records wait in the database until the next copy.
--   * AL14, search and reports. app.audit_search: an administrator's filters (action or component, who acted, what was
--     acted on, outcome, network address or range, time) over the records as they are, in their order; up to 10,000 for
--     an export. Each search is itself recorded (admin.read). It reads through the audit log's own policies (no owner
--     rights).
--   * AL15, review. A weekly summary to Aaron (app.audit_weekly_run); immediate alerts for settings changes and Third
--     Look's mode (new here) beside those already in place: locks (053), a new administrator, JEVs settings and the
--     brake (030), storage (053), a broken chain and a failed copy (here).
-- Nothing here changes or deletes an audit record.

set local role dog_owner;

-- ================= AL12: the chain =================
-- The audit log forces its policies on its owner too; the chain, the copy and the weekly review read it as the owner
-- role, so that role may read it (never change it: the always-on guards of 001 stand).
create policy audit_owner_select on app.audit_log for select to dog_owner using (true);
-- The chain's own records are the database's alone: the site's roles can't write a break or a resume in anyone's name
-- (030's restrictive policy, widened; the owner role's functions below write them).
alter policy audit_insert_not_watched on app.audit_log
  with check (action <> all (array['admin.set', 'jevs.setting', 'audit.chain_broken', 'audit.chain_resumed']));
-- One row per audit record, in the order the timer sealed them. hash = SHA-256(prev_hash | seq | SHA-256(the record)).
create table app.audit_chain (
  id uuid primary key default app.uuid_v7(),
  seq bigint not null unique check (seq >= 0),
  audit_id uuid not null unique,
  prev_hash text not null check (char_length(prev_hash) = 64 and prev_hash ~ '^[0-9a-f]{64}$'),
  hash text not null unique check (char_length(hash) = 64 and hash ~ '^[0-9a-f]{64}$'),
  sealed_at timestamptz not null default now()
);
alter table app.audit_chain enable row level security;
alter table app.audit_chain force row level security;
create policy audit_chain_owner_insert on app.audit_chain for insert to dog_owner with check (true);
create policy audit_chain_owner_select on app.audit_chain for select to dog_owner using (true);
create policy audit_chain_select on app.audit_chain for select to dog_app using ((select app.actor_kind()) = 'admin');
grant select, insert on app.audit_chain to dog_owner;
grant select on app.audit_chain to dog_app;
-- Append-only, for every role, the owner's and a superuser's included (as the audit log is).
create function app.audit_chain_append_only() returns trigger
language plpgsql set search_path = pg_catalog as $$
begin
  raise exception 'the audit chain is append-only' using errcode = '42501';
end $$;
create trigger audit_chain_no_change before update or delete on app.audit_chain for each row execute function app.audit_chain_append_only();
create trigger audit_chain_no_truncate before truncate on app.audit_chain for each statement execute function app.audit_chain_append_only();
alter table app.audit_chain enable always trigger audit_chain_no_change;
alter table app.audit_chain enable always trigger audit_chain_no_truncate;

-- The chain's state: one row.
create table app.audit_chain_head (
  id uuid primary key default app.uuid_v7(),
  singleton boolean not null default true unique check (singleton),
  seq bigint not null default -1 check (seq >= -1),
  hash text not null default repeat('0', 64) check (char_length(hash) = 64 and hash ~ '^[0-9a-f]{64}$'),
  -- Rows older than this are all sealed (a late commit an hour behind is caught by the full pass below).
  low_water timestamptz not null default '-infinity',
  -- The re-check: the next seq to read, and when it last read the whole chain.
  verify_seq bigint not null default 0 check (verify_seq >= 0),
  full_verified_at timestamptz,
  -- The last UTC day whose digest went into the public log.
  digest_day date,
  -- While set, audited writes halt (AL12, V-222486).
  halted_at timestamptz,
  halted_break uuid,
  last_run_at timestamptz
);
alter table app.audit_chain_head enable row level security;
alter table app.audit_chain_head force row level security;
create policy audit_chain_head_owner on app.audit_chain_head for all to dog_owner using (true) with check (true);
grant select, insert, update on app.audit_chain_head to dog_owner;
insert into app.audit_chain_head default values;

-- Each break found: where, what was wrong, and who resumed the writes, why and when.
create table app.audit_chain_breaks (
  id uuid primary key default app.uuid_v7(),
  seq bigint not null unique,
  audit_id uuid,
  problem text not null check (problem = any (array['changed', 'missing', 'link'])),
  found_at timestamptz not null default now(),
  resumed_at timestamptz,
  resumed_by uuid,
  reason text check (char_length(reason) <= 200)
);
alter table app.audit_chain_breaks enable row level security;
alter table app.audit_chain_breaks force row level security;
create policy audit_chain_breaks_owner on app.audit_chain_breaks for all to dog_owner using (true) with check (true);
grant select, insert, update on app.audit_chain_breaks to dog_owner;
-- A break is recorded once and resumed once; it is never deleted.
create function app.audit_chain_breaks_guard() returns trigger
language plpgsql set search_path = pg_catalog as $$
begin
  if tg_op <> 'UPDATE' or old.resumed_at is not null or new.resumed_at is null
     or (to_jsonb(new) - array['resumed_at', 'resumed_by', 'reason']) is distinct from (to_jsonb(old) - array['resumed_at', 'resumed_by', 'reason']) then
    raise exception 'a chain break is recorded once and resumed once' using errcode = '42501';
  end if;
  return new;
end $$;
create trigger audit_chain_breaks_guard before update or delete on app.audit_chain_breaks for each row execute function app.audit_chain_breaks_guard();
create trigger audit_chain_breaks_no_truncate before truncate on app.audit_chain_breaks for each statement execute function app.audit_chain_breaks_guard();
alter table app.audit_chain_breaks enable always trigger audit_chain_breaks_guard;
alter table app.audit_chain_breaks enable always trigger audit_chain_breaks_no_truncate;

-- The record's bytes, as hashed: a JSON array of every column, in a fixed order, the time in UTC to the microsecond.
-- jsonb's text form is canonical (keys sorted, one spacing), so the same record always gives the same text.
create function app.audit_row_text(a app.audit_log) returns text
language sql immutable set search_path = pg_catalog as $$
  select jsonb_build_array(a.id, to_char(a.at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'), a.actor_kind, a.actor_id, a.action,
    a.subject_kind, a.subject_id, a.detail, a.outcome, a.component, a.session_ref)::text
$$;
-- A stored address as inet, or null if it isn't one (the search never fails on an odd stored value).
create function app.audit_inet(p text) returns inet
language plpgsql immutable set search_path = pg_catalog as $$
begin
  return p::inet;
exception when others then
  return null;
end $$;
create function app.audit_link(p_prev text, p_seq bigint, a app.audit_log) returns text
language sql immutable set search_path = pg_catalog as $$
  select encode(sha256(convert_to(p_prev || '|' || p_seq::text || '|' || encode(sha256(convert_to(app.audit_row_text(a), 'UTF8')), 'hex'), 'UTF8')), 'hex')
$$;

-- ---- The halt (V-222486): audited writes stop while the chain is broken; only these go on ----
-- Signing in and out, sessions, sign-in failures and locks, an administrator's reads and the audit log's own records,
-- so Aaron can always sign in, read and resume, and nobody is locked in or out.
create function app.audit_halt_exempt(p_action text) returns boolean
language sql immutable set search_path = pg_catalog as $$
  select p_action ~ '^(audit|session|signin)\.' or p_action = any (array['member.signed_in', 'admin.read', 'console.read'])
$$;
create function app.audit_halt() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if exists (select 1 from app.audit_chain_head h where h.singleton and h.halted_at is not null) and not app.audit_halt_exempt(new.action) then
    raise exception 'audited writes are halted: the audit chain is broken; an administrator resumes them from the Console'
      using errcode = 'AU001', hint = 'audit_halted';
  end if;
  return new;
end $$;
create trigger audit_log_halt before insert on app.audit_log for each row execute function app.audit_halt();
alter table app.audit_log enable always trigger audit_log_halt;

-- A break: recorded once per place, writes halted, Aaron alerted at once, and a record on the chain itself.
create function app.audit_chain_break(p_seq bigint, p_audit uuid, p_problem text) returns void
language plpgsql security definer set search_path = pg_catalog as $$
declare b uuid;
begin
  insert into app.audit_chain_breaks (seq, audit_id, problem) values (p_seq, p_audit, p_problem)
    on conflict (seq) do nothing returning id into b;
  if b is null then return; end if;
  update app.audit_chain_head set halted_at = coalesce(halted_at, now()), halted_break = coalesce(halted_break, b) where singleton;
  perform app.audit_add('audit.chain_broken', null, null, jsonb_build_object('seq', p_seq, 'record', p_audit, 'problem', p_problem), 'failure');
  perform app.notify(null, 'alert', 'The audit log''s chain is broken',
    'Audit record ' || p_seq || ' no longer matches its link in the chain (' || case p_problem when 'changed' then 'the record was changed'
    when 'missing' then 'the record is gone' else 'a link doesn''t follow the one before' end || '). Someone with direct access to the '
    || 'database may have changed the audit log. Audited writes are halted; reading, signing in and out go on. Look into it, then resume '
    || 'them from the Console''s Audit tab, with a reason.', '/admin/console', null, null, 'audit:chain:' || b::text);
end $$;

-- An administrator resumes the audited writes, with a reason, on the chain (AL12: "until he acts").
create function app.audit_chain_resume(p_reason text) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
declare h record;
begin
  if app.actor_kind() is distinct from 'admin' then raise exception 'only an administrator' using errcode = '42501'; end if;
  if p_reason is null or char_length(btrim(p_reason)) not between 3 and 200 then raise exception 'a reason, 3 to 200 characters' using errcode = '22023'; end if;
  select * into h from app.audit_chain_head where singleton for update;
  if h.halted_at is null then return false; end if;
  update app.audit_chain_breaks set resumed_at = now(), resumed_by = app.current_actor_id(), reason = btrim(p_reason) where resumed_at is null;
  update app.audit_chain_head set halted_at = null, halted_break = null where singleton;
  perform app.audit_add('audit.chain_resumed', null, null, jsonb_build_object('reason', btrim(p_reason), 'halted_at', h.halted_at));
  return true;
end $$;

-- ---- The public digest: a new entry type in the public log (038), written by the log's own role ----
do $$
declare
  types text[];
begin
  select array(select distinct m[1] from regexp_matches(pg_get_constraintdef(c.oid), '''([a-z_.]+)''', 'g') m) into types
    from pg_constraint c where c.conrelid = 'app.log_entries'::regclass and c.conname = 'log_entries_type_check';
  if not ('log.alarm_cleared' = any (types)) or not ('post' = any (types)) then
    raise exception '108: log_entries_type_check is not in the form 108 widens: %', types;
  end if;
  types := array(select distinct k from unnest(types || array['audit.digest']) k order by k);
  alter table app.log_entries drop constraint log_entries_type_check;
  execute format('alter table app.log_entries add constraint log_entries_type_check check (type = any (array[%s]))',
                 (select string_agg(quote_literal(k), ', ' order by k) from unnest(types) k));
end
$$;
reset role;
grant create on schema app to dog_log;
set local role dog_log;
-- The day's digest: only the chain's length and head, never a record.
create function app.log_audit_digest(p_day date, p_seq bigint, p_hash text) returns bigint
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if p_hash !~ '^[0-9a-f]{64}$' or p_seq < -1 or p_day is null then raise exception 'bad digest' using errcode = '22023'; end if;
  return app.log_append('audit.digest', now(), 'site:audit', null, 'audit:' || to_char(p_day, 'YYYY-MM-DD'),
    jsonb_build_object('app', 'dayonegreat', 'day', to_char(p_day, 'YYYY-MM-DD'), 'records', p_seq + 1, 'head', p_hash));
end $$;
revoke execute on function app.log_audit_digest(date, bigint, text) from public;
grant execute on function app.log_audit_digest(date, bigint, text) to dog_owner;
reset role;
revoke create on schema app from dog_log;
set local role dog_owner;

-- ---- The timer's run: seal, check the newest link, re-check older ones, the day's digest ----
create function app.audit_chain_run() returns jsonb
language plpgsql security definer set search_path = pg_catalog as $$
declare
  h record; r record; c record;
  sealed integer := 0; checked integer := 0; maxat timestamptz; prev text; late integer;
  vto bigint;
begin
  if not pg_try_advisory_xact_lock(hashtext('dayonegreat.audit_chain')) then return null; end if;
  select * into h from app.audit_chain_head where singleton for update;
  if h.last_run_at is not null and h.last_run_at > now() - interval '50 seconds' then return null; end if;

  -- 1. The newest link still matches its record.
  if h.seq >= 0 then
    select ch.*, a as rec, (a.id is not null) as present into c
      from app.audit_chain ch left join app.audit_log a on a.id = ch.audit_id where ch.seq = h.seq;
    if not c.present then perform app.audit_chain_break(c.seq, c.audit_id, 'missing');
    elsif c.hash <> app.audit_link(c.prev_hash, c.seq, c.rec) or c.hash <> h.hash then perform app.audit_chain_break(c.seq, c.audit_id, 'changed');
    end if;
  end if;

  -- 2. Seal what isn't sealed, oldest first, 5,000 a run.
  prev := h.hash;
  for r in select a from app.audit_log a
           where a.at >= h.low_water and not exists (select 1 from app.audit_chain x where x.audit_id = a.id)
           order by a.at, a.id limit 5000 loop
    h.seq := h.seq + 1;
    prev := app.audit_link(prev, h.seq, r.a);
    insert into app.audit_chain (seq, audit_id, prev_hash, hash) values (h.seq, (r.a).id, h.hash, prev);
    h.hash := prev;
    maxat := (r.a).at;
    sealed := sealed + 1;
  end loop;
  if maxat is not null then h.low_water := greatest(h.low_water, least(maxat, now()) - interval '1 hour'); end if;

  -- 3. Re-check up to 20,000 older links from where the last run stopped; breaks already resumed are known.
  vto := least(h.verify_seq + 19999, h.seq);
  for c in select ch.seq, ch.audit_id, ch.prev_hash, ch.hash, a as rec, (a.id is not null) as present,
                  coalesce(lag(ch.hash) over (order by ch.seq), (select p.hash from app.audit_chain p where p.seq = h.verify_seq - 1), repeat('0', 64)) as before
           from app.audit_chain ch left join app.audit_log a on a.id = ch.audit_id
           where ch.seq between h.verify_seq and vto order by ch.seq loop
    checked := checked + 1;
    continue when exists (select 1 from app.audit_chain_breaks b where b.seq = c.seq);
    if not c.present then perform app.audit_chain_break(c.seq, c.audit_id, 'missing');
    elsif c.prev_hash <> c.before then perform app.audit_chain_break(c.seq, c.audit_id, 'link');
    elsif c.hash <> app.audit_link(c.prev_hash, c.seq, c.rec) then perform app.audit_chain_break(c.seq, c.audit_id, 'changed');
    end if;
  end loop;
  if vto >= h.seq then
    -- The whole chain has been read: start again, and catch any record that committed more than an hour late.
    h.verify_seq := 0;
    h.full_verified_at := now();
    select count(*) into late from app.audit_log a where a.at < h.low_water and not exists (select 1 from app.audit_chain x where x.audit_id = a.id);
    if late > 0 then h.low_water := '-infinity'; end if;
  else
    h.verify_seq := vto + 1;
  end if;

  update app.audit_chain_head set seq = h.seq, hash = h.hash, low_water = h.low_water, verify_seq = h.verify_seq,
    full_verified_at = h.full_verified_at, last_run_at = now() where singleton;

  -- 4. Once a UTC day, the chain's head into the public log, which the log's checkpoint signs and GitHub witnesses.
  if h.digest_day is null or h.digest_day < (now() at time zone 'UTC')::date then
    perform app.log_audit_digest((now() at time zone 'UTC')::date, h.seq, h.hash);
    update app.audit_chain_head set digest_day = (now() at time zone 'UTC')::date where singleton;
  end if;
  return jsonb_build_object('sealed', sealed, 'checked', checked, 'seq', h.seq);
end $$;

-- ================= AL11: a write that failed because of the audit log, reported from outside it =================
create table app.audit_failures (
  id uuid primary key default app.uuid_v7(),
  hour timestamptz not null,
  code text not null check (char_length(code) = 5 and code ~ '^[0-9A-Z]{5}$'),
  place text not null check (char_length(place) <= 63 and place ~ '^[a-z][a-z0-9_.]{0,62}$'),
  n integer not null default 1 check (n > 0),
  unique (hour, code, place)
);
alter table app.audit_failures enable row level security;
alter table app.audit_failures force row level security;
create policy audit_failures_owner on app.audit_failures for all to dog_owner using (true) with check (true);
grant select, insert, update, delete on app.audit_failures to dog_owner;
-- Called by the site (db/index.js) after a transaction failed in the audit log's code. It carries only the error's
-- code and where it happened (a fixed name), never the request or its data. One alert an hour per kind.
create function app.audit_failure_note(p_code text, p_place text) returns void
language plpgsql security definer set search_path = pg_catalog as $$
declare hr timestamptz := date_trunc('hour', now()); n integer;
begin
  -- The security review of 4dd89d7 (S2): the place is one of a fixed list (db/index.js auditFailure), or "fn." and the
  -- name of an audit function that exists in app, so a caller can't flood the alerts with made-up places.
  if p_code !~ '^[0-9A-Z]{5}$' then return; end if;
  if not (p_place = any (array['audit_halt', 'insert.audit', 'table.audit_log', 'table.audit_net', 'table.audit_chain'])
          or (p_place ~ '^fn\.(audit_[a-z_]{1,40}|watch_audit)$' and exists (select 1 from pg_proc p join pg_namespace ns on ns.oid = p.pronamespace
                where ns.nspname = 'app' and p.proname = substr(p_place, 4)))) then return; end if;
  delete from app.audit_failures f where f.hour < now() - interval '90 days';
  insert into app.audit_failures (hour, code, place) values (hr, p_code, p_place)
    on conflict (hour, code, place) do update set n = app.audit_failures.n + 1 returning app.audit_failures.n into n;
  if n = 1 then
    perform app.notify(null, 'alert', case when p_code = 'AU001' then 'Audited writes are halted' else 'An audit record could not be written' end,
      case when p_code = 'AU001' then 'A change was refused because the audit log''s chain is broken and audited writes are halted. Resume them '
        || 'from the Console''s Audit tab once you have looked into the break.'
      else 'A change was refused because its audit record could not be written (error ' || p_code || ' in ' || p_place || '). The change '
        || 'did not happen. More of these this hour are counted, not alerted.' end,
      '/admin/console', null, null, 'audit:fail:' || lower(p_code) || ':' || p_place || ':' || to_char(hr at time zone 'UTC', 'YYYYMMDDHH24'));
  end if;
end $$;

-- ================= AL13: the private copy =================
create table app.audit_copy_state (
  id uuid primary key default app.uuid_v7(),
  singleton boolean not null default true unique check (singleton),
  copied_seq bigint not null default -1 check (copied_seq >= -1),
  last_ok_at timestamptz,
  last_try_at timestamptz,
  last_error text check (char_length(last_error) <= 120),
  -- A claim is held 5 minutes, so two timer runs never copy the same records.
  lease_until timestamptz,
  -- The private Blob store's ID (not a secret: it names the store, it opens nothing). Set by a migration once a store is
  -- connected to the project (RISKS.md RK178), so neither the site nor a request chooses where the copy goes.
  store_id text check (char_length(store_id) between 1 and 64 and store_id ~ '^[A-Za-z0-9]+$')
);
alter table app.audit_copy_state enable row level security;
alter table app.audit_copy_state force row level security;
create policy audit_copy_state_owner on app.audit_copy_state for all to dog_owner using (true) with check (true);
grant select, insert, update on app.audit_copy_state to dog_owner;
insert into app.audit_copy_state default values;

-- Each file written: the records' range, and for the request-details file, when it must go.
create table app.audit_copies (
  id uuid primary key default app.uuid_v7(),
  kind text not null check (kind = any (array['records', 'requests'])),
  from_seq bigint not null,
  to_seq bigint not null check (to_seq >= from_seq),
  pathname text not null check (char_length(pathname) <= 200),
  url text check (char_length(url) <= 400 and url ~ '^https://'),
  newest_at timestamptz,
  copied_at timestamptz not null default now(),
  deleted_at timestamptz,
  unique (kind, from_seq)
);
alter table app.audit_copies enable row level security;
alter table app.audit_copies force row level security;
create policy audit_copies_owner on app.audit_copies for all to dog_owner using (true) with check (true);
create policy audit_copies_select on app.audit_copies for select to dog_app using ((select app.actor_kind()) = 'admin');
grant select, insert, update on app.audit_copies to dog_owner;
grant select on app.audit_copies to dog_app;

-- The next records to copy (at least once a day; every minute while behind), and request files a year old to delete.
-- Null when nothing is due.
create function app.audit_copy_claim(p_limit integer default 5000) returns jsonb
language plpgsql security definer set search_path = pg_catalog as $$
declare s record; head bigint; lim integer := least(greatest(coalesce(p_limit, 5000), 1), 5000); recs jsonb; nets jsonb; hi bigint; newest timestamptz; old jsonb;
begin
  select * into s from app.audit_copy_state where singleton for update skip locked;
  if not found or (s.lease_until is not null and s.lease_until > now()) then return null; end if;
  select h.seq into head from app.audit_chain_head h where h.singleton;
  select coalesce(jsonb_agg(jsonb_build_object('id', c.id, 'url', c.url) order by c.from_seq), '[]'::jsonb) into old
    from (select * from app.audit_copies c where c.kind = 'requests' and c.deleted_at is null and c.url is not null
          and c.newest_at < now() - interval '366 days' order by c.from_seq limit 100) c;
  -- Due: behind the chain, and either never copied, a day since the last good copy, or still catching up (the last
  -- run copied a full batch). Old request files are deleted whenever there are some.
  if not (head > s.copied_seq and (s.last_ok_at is null or s.last_ok_at < now() - interval '1 day'
          or head - s.copied_seq > lim or s.last_error is not null)) and old = '[]'::jsonb then
    return null;
  end if;
  update app.audit_copy_state set lease_until = now() + interval '5 minutes', last_try_at = now() where singleton;
  hi := least(head, s.copied_seq + lim);
  if hi <= s.copied_seq then
    return jsonb_build_object('from', null, 'to', null, 'records', '[]'::jsonb, 'requests', '[]'::jsonb, 'delete', old, 'store', s.store_id);
  end if;
  -- Each line names this application (V-222475) and carries its link, so the copy checks itself.
  select jsonb_agg(jsonb_build_object('app', 'dayonegreat', 'seq', ch.seq, 'prev_hash', ch.prev_hash, 'hash', ch.hash,
           'id', a.id, 'at', to_char(a.at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'), 'actor_kind', a.actor_kind, 'actor_id', a.actor_id,
           'action', a.action, 'subject_kind', a.subject_kind, 'subject_id', a.subject_id, 'outcome', a.outcome,
           'component', a.component, 'session_ref', a.session_ref, 'detail', a.detail, 'present', a.id is not null) order by ch.seq),
         max(a.at)
    into recs, newest
    from app.audit_chain ch left join app.audit_log a on a.id = ch.audit_id where ch.seq > s.copied_seq and ch.seq <= hi;
  select coalesce(jsonb_agg(jsonb_build_object('app', 'dayonegreat', 'seq', ch.seq, 'audit_id', n.audit_id, 'ip', n.ip,
           'user_agent', n.user_agent, 'referer', n.referer, 'method', n.method, 'path', n.path, 'host', n.host) order by ch.seq), '[]'::jsonb)
    into nets
    from app.audit_chain ch join app.audit_net n on n.audit_id = ch.audit_id where ch.seq > s.copied_seq and ch.seq <= hi;
  return jsonb_build_object('from', s.copied_seq + 1, 'to', hi, 'newest', newest, 'records', recs, 'requests', nets, 'delete', old, 'store', s.store_id);
end $$;

-- The timer's report. ok: the range is copied (both files); otherwise why, and an alert once a day.
create function app.audit_copy_result(p_from bigint, p_to bigint, p_ok boolean, p_why text, p_files jsonb, p_deleted uuid[])
returns void
language plpgsql security definer set search_path = pg_catalog as $$
declare s record; f jsonb; why text := left(regexp_replace(coalesce(p_why, 'failed'), '[^A-Za-z0-9 _.:-]', '', 'g'), 120);
begin
  select * into s from app.audit_copy_state where singleton for update;
  if coalesce(array_length(p_deleted, 1), 0) > 0 then
    update app.audit_copies set deleted_at = now() where id = any (p_deleted) and kind = 'requests' and deleted_at is null
      and newest_at < now() - interval '366 days';
  end if;
  -- The security review of 4dd89d7 (S1): the copied position moves only when both files are named, each with a real
  -- https URL; an ok with an empty or partial list is recorded as a failure ("incomplete"), never as a copy.
  if p_ok and p_from is not null and not (
       exists (select 1 from jsonb_array_elements(case when jsonb_typeof(p_files) = 'array' then p_files else '[]'::jsonb end) x
               where x ->> 'kind' = 'records' and x ->> 'url' ~ '^https://[^\s]+$')
       and exists (select 1 from jsonb_array_elements(case when jsonb_typeof(p_files) = 'array' then p_files else '[]'::jsonb end) x
               where x ->> 'kind' = 'requests' and x ->> 'url' ~ '^https://[^\s]+$')) then
    p_ok := false; why := 'incomplete';
  end if;
  if p_ok and p_from is not null and p_from = s.copied_seq + 1 and p_to >= p_from then
    for f in select * from jsonb_array_elements(coalesce(p_files, '[]'::jsonb)) loop
      insert into app.audit_copies (kind, from_seq, to_seq, pathname, url, newest_at)
      values (f ->> 'kind', p_from, p_to, left(f ->> 'pathname', 200), case when f ->> 'url' ~ '^https://' then left(f ->> 'url', 400) end,
              (f ->> 'newest')::timestamptz)
      on conflict (kind, from_seq) do nothing;
    end loop;
    update app.audit_copy_state set copied_seq = p_to, last_ok_at = now(), last_error = null, lease_until = null where singleton;
  elsif p_ok then
    update app.audit_copy_state set lease_until = null where singleton;
  else
    update app.audit_copy_state set last_error = why, lease_until = null where singleton;
    perform app.notify(null, 'alert', 'The audit log''s private copy failed',
      'The copy of the audit records to the private Vercel Blob store didn''t go through (' || why || '). The records wait in the '
      || 'database and the next run tries again. ' || case when why = 'not_configured' then 'No private Blob store is connected to the '
      || 'project yet: once one is connected (Storage, Blob, access Private), a migration records its ID. ' else '' end
      || 'Last good copy: ' || coalesce(to_char(s.last_ok_at at time zone 'UTC', 'YYYY-MM-DD HH24:MI') || ' UTC', 'never') || '.',
      '/admin/console', null, null, 'audit:copy:' || to_char(now() at time zone 'UTC', 'YYYYMMDD'));
  end if;
end $$;

-- ================= AL14: search and reports =================
create index audit_log_action_at on app.audit_log (action, at);
create index audit_log_actor_at on app.audit_log (actor_id, at);
create index audit_log_subject on app.audit_log (subject_id);
create index audit_net_ip on app.audit_net (ip);

-- An administrator's search. Filters, each optional: action (exact) or component, actor (an ID) and actor_kind,
-- subject (an ID), outcome, ip (an address or a CIDR range), from and to (times). Ordered by time and ID, as written;
-- nothing is changed. A page of up to 100, or up to 10,000 for an export. Recorded as admin.read with the filters.
-- Runs with the caller's rights: the audit log's own policies decide what it reads.
create function app.audit_search(p_filters jsonb, p_cursor text, p_limit integer, p_export boolean)
returns jsonb
language plpgsql set search_path = pg_catalog as $$
declare
  f jsonb := coalesce(p_filters, '{}'::jsonb);
  lim integer := case when p_export then least(greatest(coalesce(p_limit, 10000), 1), 10000) else least(greatest(coalesce(p_limit, 50), 1), 100) end;
  c_at timestamptz; c_id uuid; ipf inet; t_from timestamptz; t_to timestamptz;
  rows jsonb; n integer; nxt text;
begin
  if app.actor_kind() is distinct from 'admin' then raise exception 'only an administrator' using errcode = '42501'; end if;
  if jsonb_typeof(f) <> 'object' or exists (select 1 from jsonb_object_keys(f) k
       where k <> all (array['action', 'component', 'actor', 'actor_kind', 'subject', 'outcome', 'ip', 'from', 'to'])) then
    raise exception 'unknown filter' using errcode = '22023';
  end if;
  if f ? 'action' and (f ->> 'action') !~ '^[a-z][a-z0-9_]*(\.[a-z0-9_]+)*$' then raise exception 'bad action' using errcode = '22023'; end if;
  if f ? 'component' and (f ->> 'component') !~ '^[a-z][a-z0-9_]{0,30}$' then raise exception 'bad component' using errcode = '22023'; end if;
  if f ? 'actor_kind' and (f ->> 'actor_kind') <> all (array['anon', 'member', 'agent', 'admin', 'system']) then raise exception 'bad actor_kind' using errcode = '22023'; end if;
  if f ? 'outcome' and (f ->> 'outcome') <> all (array['success', 'failure']) then raise exception 'bad outcome' using errcode = '22023'; end if;
  begin
    if f ? 'ip' then ipf := (f ->> 'ip')::inet; end if;
    if f ? 'from' then t_from := (f ->> 'from')::timestamptz; end if;
    if f ? 'to' then t_to := (f ->> 'to')::timestamptz; end if;
    if f ? 'actor' then perform (f ->> 'actor')::uuid; end if;
    if f ? 'subject' then perform (f ->> 'subject')::uuid; end if;
    if p_cursor is not null then
      c_at := split_part(p_cursor, '~', 1)::timestamptz;
      c_id := split_part(p_cursor, '~', 2)::uuid;
    end if;
  exception when others then
    raise exception 'bad filter or cursor' using errcode = '22023';
  end;
  insert into app.audit_log (action, subject_kind, subject_id, detail)
  values ('admin.read', null, null, jsonb_build_object('area', 'audit_log', 'export', coalesce(p_export, false), 'filters', f));
  select coalesce(jsonb_agg(x.j order by x.at, x.id), '[]'::jsonb), count(*) into rows, n from (
    select a.at, a.id, jsonb_build_object('id', a.id, 'at', a.at, 'actor_kind', a.actor_kind, 'actor_id', a.actor_id, 'action', a.action,
             'component', a.component, 'subject_kind', a.subject_kind, 'subject_id', a.subject_id, 'outcome', a.outcome,
             'session_ref', a.session_ref, 'detail', a.detail, 'ip', n.ip, 'user_agent', n.user_agent, 'referer', n.referer,
             'method', n.method, 'path', n.path, 'host', n.host, 'seq', ch.seq, 'hash', ch.hash) as j
    from app.audit_log a
    left join app.audit_net n on n.audit_id = a.id
    left join app.audit_chain ch on ch.audit_id = a.id
    where (not f ? 'action' or a.action = f ->> 'action')
      and (not f ? 'component' or a.component = f ->> 'component')
      and (not f ? 'actor' or a.actor_id = (f ->> 'actor')::uuid)
      and (not f ? 'actor_kind' or a.actor_kind = f ->> 'actor_kind')
      and (not f ? 'subject' or a.subject_id = (f ->> 'subject')::uuid)
      and (not f ? 'outcome' or a.outcome = f ->> 'outcome')
      and (ipf is null or app.audit_inet(n.ip) <<= ipf)
      and (t_from is null or a.at >= t_from)
      and (t_to is null or a.at < t_to)
      and (c_at is null or (a.at, a.id) > (c_at, c_id))
    order by a.at, a.id
    limit lim) x;
  if n = lim then
    select to_char((j ->> 'at')::timestamptz at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') || '~' || (j ->> 'id') into nxt
      from jsonb_array_elements(rows) j offset n - 1 limit 1;
  end if;
  return jsonb_build_object('rows', rows, 'next', nxt);
end $$;
-- The chain's and the copy's state for the Console, read through the same function (security definer: those tables are
-- the owner's), administrators only.
create function app.audit_status() returns jsonb
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if app.actor_kind() is distinct from 'admin' then raise exception 'only an administrator' using errcode = '42501'; end if;
  return jsonb_build_object(
    'chain', (select jsonb_build_object('sealed', h.seq + 1, 'head', h.hash, 'full_verified_at', h.full_verified_at, 'halted_at', h.halted_at,
                       'digest_day', h.digest_day, 'last_run_at', h.last_run_at) from app.audit_chain_head h where h.singleton),
    'breaks', (select coalesce(jsonb_agg(jsonb_build_object('seq', b.seq, 'problem', b.problem, 'found_at', b.found_at, 'resumed_at', b.resumed_at,
                       'reason', b.reason) order by b.seq desc), '[]'::jsonb) from (select * from app.audit_chain_breaks order by seq desc limit 20) b),
    'copy', (select jsonb_build_object('copied', s.copied_seq + 1, 'last_ok_at', s.last_ok_at, 'last_try_at', s.last_try_at, 'last_error', s.last_error)
             from app.audit_copy_state s where s.singleton),
    'weekly', (select jsonb_build_object('week', w.week, 'summary', w.summary, 'made_at', w.made_at) from app.audit_reviews w order by w.week desc limit 1));
end $$;

-- ================= AL15: the weekly review and immediate alerts =================
create table app.audit_reviews (
  id uuid primary key default app.uuid_v7(),
  week text not null unique check (char_length(week) = 8 and week ~ '^[0-9]{4}-W[0-9]{2}$'),
  summary jsonb not null check (jsonb_typeof(summary) = 'object' and octet_length(summary::text) <= 8000),
  made_at timestamptz not null default now()
);
alter table app.audit_reviews enable row level security;
alter table app.audit_reviews force row level security;
create policy audit_reviews_owner on app.audit_reviews for all to dog_owner using (true) with check (true);
grant select, insert on app.audit_reviews to dog_owner;

-- Once each ISO week (from Monday 00:00 UTC), the past seven days in counts: by component, failures, failed sign-ins,
-- locks, privileged actions (by administrators and the settings, brake, administrator and mode changes), plus the
-- chain's and copy's state. Kept, and sent to the administrators.
create function app.audit_weekly_run() returns jsonb
language plpgsql security definer set search_path = pg_catalog as $$
declare
  wk text := to_char(now() at time zone 'UTC', 'IYYY-"W"IW');
  t_to timestamptz := date_trunc('week', now() at time zone 'UTC') at time zone 'UTC';
  t_from timestamptz := t_to - interval '7 days';
  s jsonb; body text;
begin
  if exists (select 1 from app.audit_reviews r where r.week = wk) then return null; end if;
  if not pg_try_advisory_xact_lock(hashtext('dayonegreat.audit_weekly')) then return null; end if;
  select jsonb_build_object(
    'from', t_from, 'to', t_to,
    'total', (select count(*) from app.audit_log a where a.at >= t_from and a.at < t_to),
    'failures', (select count(*) from app.audit_log a where a.at >= t_from and a.at < t_to and a.outcome = 'failure'),
    'signin_failed', (select count(*) from app.audit_log a where a.at >= t_from and a.at < t_to and a.action = 'signin.failed'),
    'locks', (select count(*) from app.audit_log a where a.at >= t_from and a.at < t_to and a.action = 'signin.locked'),
    'unlocks', (select count(*) from app.audit_log a where a.at >= t_from and a.at < t_to and a.action = 'signin.unlocked'),
    'by_admins', (select count(*) from app.audit_log a where a.at >= t_from and a.at < t_to and a.actor_kind = 'admin' and a.action not in ('admin.read', 'console.read')),
    'privileged', (select count(*) from app.audit_log a where a.at >= t_from and a.at < t_to
                    and a.action = any (array['admin.set', 'settings.changed', 'thirdlook.mode', 'jevs.setting', 'brake.off', 'member.ban', 'member.level_set', 'audit.chain_resumed'])),
    'by_component', (select coalesce(jsonb_object_agg(x.component, x.n), '{}'::jsonb) from (
                      select coalesce(a.component, 'other') as component, count(*) as n from app.audit_log a
                      where a.at >= t_from and a.at < t_to group by 1 order by 2 desc limit 15) x),
    'chain', (select jsonb_build_object('sealed', h.seq + 1, 'full_verified_at', h.full_verified_at, 'halted', h.halted_at is not null)
              from app.audit_chain_head h where h.singleton),
    'copy', (select jsonb_build_object('copied', c.copied_seq + 1, 'last_ok_at', c.last_ok_at, 'last_error', c.last_error)
             from app.audit_copy_state c where c.singleton)) into s;
  insert into app.audit_reviews (week, summary) values (wk, s);
  body := 'The audit records of ' || to_char(t_from at time zone 'UTC', 'Mon DD') || ' to ' || to_char((t_to - interval '1 second') at time zone 'UTC', 'Mon DD')
    || ' (UTC): ' || (s ->> 'total') || ' in all; ' || (s ->> 'failures') || ' failures; ' || (s ->> 'signin_failed') || ' failed sign-ins; '
    || (s ->> 'locks') || ' sign-in locks (' || (s ->> 'unlocks') || ' released early); ' || (s ->> 'privileged') || ' privileged changes; '
    || (s ->> 'by_admins') || ' actions by administrators. Chain: ' || (s -> 'chain' ->> 'sealed') || ' records sealed'
    || case when (s -> 'chain' ->> 'halted')::boolean then ', BROKEN (audited writes halted)' else ', whole' end
    || '. Private copy: ' || case when s -> 'copy' ->> 'last_ok_at' is null then 'not made yet' else 'last made ' || left(s -> 'copy' ->> 'last_ok_at', 16) end
    || case when s -> 'copy' ->> 'last_error' is not null then ' (last try failed: ' || (s -> 'copy' ->> 'last_error') || ')' else '' end
    || '. Filter and export them on the Console''s Audit tab.';
  perform app.notify(null, 'alert', 'The week in the audit log', body, '/admin/console', null, null, 'audit:weekly:' || lower(wk));
  return s;
end $$;

-- Immediate alerts for the changes not already alerted elsewhere: settings of the work, watch and sub-agent modules and
-- Third Look's mode (a new administrator, JEVs settings and the brake are alerted by 030's watch; locks and storage by 053).
create function app.audit_alert() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if new.action = 'settings.changed' then
    perform app.notify(null, 'alert', 'A setting changed',
      'The ' || case when new.detail ->> 'table' ~ '^[a-z_]{1,40}$' then replace(new.detail ->> 'table', '_', ' ') else 'site''s' end
      || ' changed (' || coalesce((select string_agg(k, ', ' order by k) from jsonb_object_keys(case when jsonb_typeof(new.detail -> 'changed') = 'object' then new.detail -> 'changed' else '{}'::jsonb end) k
                                   where k ~ '^[a-z_]{1,40}$'), 'details in the audit log') || '), by ' || new.actor_kind || '. If you didn''t expect this, look at the Console''s Audit tab.',
      '/admin/console', null, null, 'audit:setting:' || new.id::text);
  elsif new.action = 'thirdlook.mode' then
    perform app.notify(null, 'alert', 'Third Look''s mode changed',
      'Third Look''s mode changed from "' || case when new.detail ->> 'from' ~ '^[a-z_]{1,20}$' then new.detail ->> 'from' else '?' end || '" to "'
      || case when new.detail ->> 'to' ~ '^[a-z_]{1,20}$' then new.detail ->> 'to' else '?' end || '", by ' || new.actor_kind || '.',
      '/admin/console', null, null, 'audit:tlmode:' || new.id::text);
  end if;
  return null;
end $$;
create trigger audit_log_alert after insert on app.audit_log for each row execute function app.audit_alert();
alter table app.audit_log enable always trigger audit_log_alert;

-- ---- Who calls what ----
revoke execute on function app.audit_chain_append_only(), app.audit_chain_breaks_guard(), app.audit_halt(), app.audit_alert(),
  app.audit_chain_break(bigint, uuid, text) from public;
grant execute on function app.audit_inet(text) to dog_app;
revoke execute on function app.audit_inet(text) from public;
revoke execute on function app.audit_row_text(app.audit_log), app.audit_link(text, bigint, app.audit_log), app.audit_halt_exempt(text) from public;
revoke execute on function app.audit_chain_run(), app.audit_chain_resume(text), app.audit_failure_note(text, text), app.audit_copy_claim(integer),
  app.audit_copy_result(bigint, bigint, boolean, text, jsonb, uuid[]), app.audit_search(jsonb, text, integer, boolean), app.audit_status(),
  app.audit_weekly_run() from public;
grant execute on function app.audit_chain_run(), app.audit_chain_resume(text), app.audit_failure_note(text, text), app.audit_copy_claim(integer),
  app.audit_copy_result(bigint, bigint, boolean, text, jsonb, uuid[]), app.audit_search(jsonb, text, integer, boolean), app.audit_status(),
  app.audit_weekly_run() to dog_app;
reset role;

-- ================= RK178: the copy as its own component (H0b, the pattern of 105) =================
-- The copy's claim returns audit records with their network addresses, and its report marks a range copied. Run by the
-- site, whoever holds the site's database login could call either as anyone. So the copy runs in its own Edge Function
-- (supabase/functions/dog-rt-audit-copy), acting as its own role, dog_rt_audit_copy (no sign-in; only dog_owner is a
-- member; the site's login is not), with the login Supabase gives every function: no password, key or token is stored.
-- Its caller, the site's timer, is proved by Vercel's identity token and can only say "run now". Staged as 105 stages
-- the others: the site keeps copying until the function answers 200 with the source digest pinned below (main's), then
-- app.route_fn_isolate takes both functions from the site's login, once and for good, and the copy goes on in the
-- function. Deploys come only after the merge, so nothing waits on a deploy.
reset role;
do $rt_copy$
begin
  if not exists (select 1 from pg_roles where rolname = 'dog_rt_audit_copy') then
    create role dog_rt_audit_copy nologin noinherit nobypassrls;
  end if;
  grant dog_rt_audit_copy to dog_owner;
end
$rt_copy$;
set local role dog_owner;
grant usage on schema app to dog_rt_audit_copy;
grant execute on function app.audit_copy_claim(integer), app.audit_copy_result(bigint, bigint, boolean, text, jsonb, uuid[]) to dog_rt_audit_copy;

-- Taken from the site's login once the function answered with main's digest (called by app.route_fn_isolate only).
create function app.audit_copy_isolate() returns void
language plpgsql security definer set search_path = pg_catalog as $$
begin
  revoke execute on function app.audit_copy_claim(integer), app.audit_copy_result(bigint, bigint, boolean, text, jsonb, uuid[]) from dog_app;
end $$;
revoke execute on function app.audit_copy_isolate() from public;
grant execute on function app.audit_copy_isolate() to dog_work;

-- 105's tables name the components they accept: audit_copy joins them.
do $widen$
declare t text; c text;
begin
  foreach t in array array['route_fn_calls', 'route_fn_isolated', 'route_fn_expected'] loop
    select con.conname into c from pg_constraint con
      where con.conrelid = ('app.' || t)::regclass and con.contype = 'c' and pg_get_constraintdef(con.oid) like '%component%cso%';
    if c is null then raise exception '108: % has no component list to widen', t; end if;
    execute format('alter table app.%I drop constraint %I', t, c);
    execute format('alter table app.%I add constraint %I check (component in (''exploit_researcher'', ''penetration_tester'', '
      '''quality_assurance'', ''solution_architect'', ''classifier'', ''second_look'', ''third_look'', ''cso'', ''audit_copy''))', t, c);
  end loop;
end
$widen$;
reset role;
grant create on schema app to dog_work;
set local role dog_work;
-- 105's isolation, with the copy's branch added (everything else as 105 wrote it).
create or replace function app.route_fn_isolate(p_component text, p_digest text) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer isolates a component' using errcode = '42501';
  end if;
  if p_digest is null or p_digest !~ '^[0-9a-f]{64}$' then raise exception 'bad digest' using errcode = '22023'; end if;
  perform pg_advisory_xact_lock(hashtext('app.route_fn_isolate'));
  if not exists (select 1 from app.route_fn_expected e where e.component = p_component and e.digest = p_digest) then
    raise exception 'not the digest this migration pinned for %', p_component using errcode = '22023';
  end if;
  insert into app.route_fn_isolated (component, digest) values (p_component, p_digest) on conflict (component) do nothing;
  if not found then return false; end if;
  if p_component = 'classifier' then
    revoke execute on function app.oversight_classify_claim(integer), app.oversight_classify_record(uuid, text, text, text) from dog_app;
  elsif p_component = 'cso' then
    revoke execute on function app.cso_claim(integer), app.cso_record(uuid, text, text, text) from dog_app;
  elsif p_component = 'second_look' then
    revoke execute on function app.sl_item_claim(integer), app.sl_item_decide(uuid, text, text, text) from dog_app;
    perform app.route_fn_isolate_sl();
  elsif p_component = 'third_look' then
    revoke execute on function app.tl_claim(integer), app.tl_read(uuid, text, text), app.tl_release(uuid, text),
      app.tl_decide(uuid, text, text, text, jsonb, text, boolean, boolean, integer) from dog_app;
  elsif p_component = 'audit_copy' then
    perform app.audit_copy_isolate();
  end if;
  -- The first reviewer isolated: the unscoped reviewer originals go from dog_app (105). The copy isn't a reviewer.
  if p_component <> 'audit_copy' and (select count(*) from app.route_fn_isolated where component <> 'audit_copy') = 1 then
    revoke execute on function app.oversight_claim(text, integer), app.oversight_item(text, uuid), app.oversight_record(text, uuid, text, text, text),
      app.reviewer_second_claim(integer), app.reviewer_second_record(uuid, text, text, text, text),
      app.reviewer_canary_claim(text), app.reviewer_bench_claim(integer), app.reviewer_canary_record(uuid, text, text, text, text),
      app.oversight_note_retry(text), app.model_failover_note(text, uuid, text, jsonb), app.reviewer_served_note(text, text, uuid, text) from dog_app;
  end if;
  perform app.notify(null, 'alert', left('A component now runs only in its own function: ' || p_component, 120),
    'Its function (dog-rt-' || replace(p_component, '_', '-') || ') answered with main''s source digest, so the site''s login can no longer do its step (105, H0b'
    || case when p_component = 'audit_copy' then '; 108, RK178' else '' end || ').',
    '/admin/review', null, null, 'route-fn-isolated:' || p_component);
  return true;
end $$;
reset role;
revoke create on schema app from dog_work;
set local role dog_owner;
-- The nine component digests, the same values 110's block pins (110 is the newest block and re-pins them after the
-- outbound allowlist changed every component's function; both carry main's final digests, so they agree).
-- pins:begin (written by scripts/function-digests.js from db/component-digests.json; do not edit)
insert into app.route_fn_expected (component, digest) values
  ('audit_copy', 'a9849992c9783306e6b4702596648e96d138258e26d1b16dc2125b5265722e39'),
  ('classifier', '5daa52740683ace950d720e7afb50dc48b7bbcf020fb02be66b707f5e28e0082'),
  ('cso', 'a481ac37df7dadd89ff2d8e4529826d4bc71fdb9130301b6128169c86bc45ff4'),
  ('exploit_researcher', '345546ae91d4f33e7ae85db63d81f425c942a4c7cd50bb53f47420d3a8be61cd'),
  ('penetration_tester', '9ef9894eb5205125764e5f636c6a7521c0cbcf912f1ba1402980cc4f6501dc1d'),
  ('quality_assurance', '1f797b064f35c7414e1f69e7acd73cbb3500d82630ed4243094d46f5012d37b5'),
  ('second_look', '5f18db5ed63034ba6205d5be8239087975be72f6d1f330b5747167d7d314619d'),
  ('solution_architect', '29e8168ba59b07d5ee64b089ed2507ed7acc1e912caaed7833998ec4b5f7aab1'),
  ('third_look', '44540373c958289bc5bb8618b793cc25e8e1e5ab6d10dec9a0f9810dcb032842')
on conflict (component) do update set digest = excluded.digest, set_at = now();
-- pins:end
reset role;
