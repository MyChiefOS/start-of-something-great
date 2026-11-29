-- 102 H2: the security agents (the coordinator's brief for PR H2, relaying Aaron's plan of Nov 28 and 29; design:
--   design/h2-security-agents.md). Six new components on H0's layer passes (097), each a registry row with its own
--   database role (no sign-in), its own random 32-byte key, its own route entry point and its own daily cap; and the
--   CSO's full role. Every one is on at the merge (Aaron, Nov 28: launch code with its features enabled).
--
--     jev_exploit     the JEVs exploit agent: reads what the Wall flags or holds (tasks, work, disputes, evidence, posts)
--                     against a published list of known-exploit patterns, written in code like JEVs's questions;
--     media_review    image and file review: a pull request's changed files and work sent as a file (executables,
--                     double extensions, scripted SVG, images carrying code, archives and binaries it can't read);
--     random_auditor  the keyed random auditor: samples what already left by egress, chosen by an HMAC under its own key
--                     (no one can predict or steer the sample; the database can re-derive it), and re-reads it under
--                     today's rules and patterns;
--     blue_team       the blue team agent: forged or replayed passes, bursts of Wall blocks from one account, the
--                     watchtower's alerts, and repeated findings on one owner, each a case for the CSO;
--     lead_agent      the lead agent across owners: the same exploit signature from two or more different owners in a
--                     day is one campaign, sent to the CSO as one case;
--     pen_tester      the penetration tester, in a sandbox only: on the CSO's request it re-runs an item's payload, and
--                     variants of it, against the Wall's own rules on test data in app.sandbox_test_items. Its role holds
--                     no right on any other table, so the database itself keeps it there.
--     cso             triage (a severity from who found it and what), escalation (critical and high to a person at
--                     once), and routing through H0 (to the pen tester to reproduce, to a person, to Third Look, out).
--
--   Push-down only, as 097: no route lets any of these release or approve anything, and none of them sends anything
--   out. They are side branches off the Wall (and the edge): what they find goes up; when they find nothing the item is
--   "noted" on the chain and stays where it is, so it leaves only by its main branch (the reviewers, Second Look, a
--   person), and a member's held notice is released only then (the review of 71bc98b, finding 1). Every finding goes up (to the CSO, or a person). Checks alert, never lock out: nothing here
--   blocks, hides, holds or removes; an agent off or over its daily cap is rerouted (Second Look, then a person) with
--   one alert a day, as 097 does for the reviewers.
--
--   Migration number 102, after H1's 101. It replaces 101's route_ready and 097's route_content_hash and cso_claim,
--   keeping what each already did.

reset role;
do $sec_roles$
declare r text;
begin
  foreach r in array array['dog_rt_jev_exploit', 'dog_rt_media_review', 'dog_rt_random_auditor', 'dog_rt_blue_team',
                           'dog_rt_lead_agent', 'dog_rt_pen_tester'] loop
    if not exists (select 1 from pg_roles where rolname = r) then
      execute format('create role %I nologin noinherit nobypassrls', r);
    end if;
    execute format('grant %I to dog_owner', r);
  end loop;
end
$sec_roles$;

-- ================= The sandbox (the pen tester's only ground) =================
-- One table, app.sandbox_test_items, which only the pen tester's role may touch. Every row is test data (a check the
-- database enforces), and the pen tester deletes its rows in the same call that made them. (A table in app, not its
-- own schema: db/checks.js allows no role rights outside app, where no policy protects them.)
set local role dog_owner;
create table app.sandbox_test_items (
  id uuid primary key default app.uuid_v7(),
  run_id uuid not null,
  variant text not null check (char_length(variant) between 1 and 40),
  body text not null check (char_length(body) <= 20000),
  test_data boolean not null default true check (test_data),
  created_at timestamptz not null default now()
);
alter table app.sandbox_test_items enable row level security;
alter table app.sandbox_test_items force row level security;
create policy sandbox_test_items_pen on app.sandbox_test_items for all to dog_rt_pen_tester using (test_data) with check (test_data);
grant select, insert, delete on app.sandbox_test_items to dog_rt_pen_tester;
grant execute on function app.uuid_v7() to dog_rt_pen_tester;

grant usage on schema app to dog_rt_jev_exploit, dog_rt_media_review, dog_rt_random_auditor, dog_rt_blue_team,
  dog_rt_lead_agent, dog_rt_pen_tester;

-- ================= The components and their routes =================
alter table app.route_components disable row level security;
-- A pass to these waits 5 minutes (they take their inbox every minute, from the site's timer).
insert into app.route_components (name, layer, db_role, pass_seconds) values
  ('jev_exploit', 3, 'dog_rt_jev_exploit', 300),
  ('media_review', 3, 'dog_rt_media_review', 300),
  ('random_auditor', 3, 'dog_rt_random_auditor', 300),
  ('blue_team', 3, 'dog_rt_blue_team', 300),
  ('lead_agent', 3, 'dog_rt_lead_agent', 300),
  ('pen_tester', 3, 'dog_rt_pen_tester', 300);
alter table app.route_components enable row level security;

alter table app.route_keys disable row level security;
insert into app.route_keys (component, mac_key)
  select c, decode(replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', ''), 'hex')
    from unnest(array['jev_exploit', 'media_review', 'random_auditor', 'blue_team', 'lead_agent', 'pen_tester']) c;
alter table app.route_keys enable row level security;

alter table app.route_routes disable row level security;
insert into app.route_routes (from_component, decision, to_component)
  select f, d, t from (values
    -- What the Wall flags or holds also goes to the JEVs exploit agent; files and work sent as a file to media review.
    ('wall', 'flag', 'jev_exploit'), ('wall', 'hold', 'jev_exploit'), ('wall', 'review media', 'media_review'),
    -- The three that start their own items enter at the edge, as every item does.
    ('edge', 'audit', 'random_auditor'), ('edge', 'detected', 'blue_team'), ('edge', 'correlated', 'lead_agent'),
    ('random_auditor', 'finding', 'cso'), ('random_auditor', 'finding', 'human'),
    ('blue_team', 'detection', 'cso'), ('blue_team', 'detection', 'human'),
    ('lead_agent', 'campaign', 'cso'), ('lead_agent', 'campaign', 'human'),
    -- The CSO's full role: reproduce in the sandbox, and escalate to a person.
    ('cso', 'reproduce', 'pen_tester'), ('cso', 'escalate', 'human'),
    ('pen_tester', 'reproduced', 'cso'), ('pen_tester', 'reproduced', 'human'),
    ('pen_tester', 'not reproduced', 'cso'), ('pen_tester', 'not reproduced', 'human')) v (f, d, t)
  union all
  select r, d, t from unnest(array['jev_exploit', 'media_review']) r,
    (values ('hold', 'second_look'), ('hold', 'human'), ('security finding', 'cso'), ('security finding', 'human')) v (d, t);
alter table app.route_routes enable row level security;

-- One entry point per new component, which only its own role may run (as 097's loop).
do $sec_as$
declare c record;
begin
  for c in select x.name, x.db_role from app.route_components x
            where x.name = any (array['jev_exploit', 'media_review', 'random_auditor', 'blue_team', 'lead_agent', 'pen_tester']) order by x.name loop
    execute format($f$
      create function app.route_as_%1$s(p_op text, p_args jsonb) returns jsonb
      language plpgsql security definer set search_path = pg_catalog as $b$
      begin
        return app.route_core(%2$L, %3$L, p_op, p_args);
      end $b$$f$, c.name, c.name, c.db_role);
    execute format('revoke execute on function app.route_as_%s(text, jsonb) from public', c.name);
    execute format('grant execute on function app.route_as_%s(text, jsonb) to %I', c.name, c.db_role);
    execute format('grant execute on function app.route_content_hash(text, uuid), app.route_call(text, jsonb), '
      'app.route_announce(text, uuid, text, text, text), app.route_accept(uuid, text), app.route_inbox() to %I', c.db_role);
  end loop;
end
$sec_as$;

-- ================= The agents' own records =================
-- Each agent's switch and daily cap. These six run in the database and call no model, so a run costs nothing; the cap
-- is the brake on a runaway loop, as the reviewers' daily_call_cap is. The CSO's model keeps its cap in
-- app.oversight_roles (200 calls a day, 097 and 098).
create table app.sec_agents (
  id uuid primary key default app.uuid_v7(),
  component text not null unique check (component = any (array['jev_exploit', 'media_review', 'random_auditor', 'blue_team', 'lead_agent', 'pen_tester'])),
  mode text not null default 'on' check (mode = any (array['off', 'on'])),
  daily_cap integer not null check (daily_cap between 0 and 100000),
  centi_cents_per_run integer not null default 0 check (centi_cents_per_run between 0 and 100000),
  -- The random auditor: one in this many items that left by egress in the last day.
  sample_one_in integer check (sample_one_in between 1 and 10000),
  what text not null check (char_length(what) between 10 and 300)
);
insert into app.sec_agents (component, daily_cap, sample_one_in, what) values
  ('jev_exploit', 2000, null, 'Reads what the Wall flags or holds against the published known-exploit patterns (app.sec_patterns)'),
  ('media_review', 1000, null, 'Reviews images and files: executables, double extensions, scripted SVG, images carrying code, archives, unreadable binaries'),
  ('random_auditor', 200, 20, 'Samples, by an HMAC under its own key, one in 20 items that left by egress, and re-reads them under today''s rules'),
  ('blue_team', 200, null, 'Forged or replayed passes, bursts of Wall blocks, the watchtower''s alerts and repeated findings on one owner'),
  ('lead_agent', 100, null, 'The same exploit signature from two or more different owners in a day: one campaign case'),
  ('pen_tester', 200, null, 'Re-runs a payload and its variants against the Wall''s rules, in the sandbox, on test data only');

-- Every run (an item read, a sample drawn, a case raised), which the daily cap counts.
create table app.sec_runs (
  id uuid primary key default app.uuid_v7(),
  component text not null check (char_length(component) between 2 and 40),
  item_kind text check (char_length(item_kind) <= 40),
  item_ref uuid,
  outcome text not null check (char_length(outcome) between 2 and 40),
  detail jsonb not null default '{}'::jsonb check (jsonb_typeof(detail) = 'object' and octet_length(detail::text) <= 4000),
  created_at timestamptz not null default now()
);
create index sec_runs_day on app.sec_runs (component, created_at);
create index sec_runs_item on app.sec_runs (item_kind, item_ref);

-- What an agent found on an item, with the owner it belongs to (a member, or an agent's owner) and the signature the
-- lead agent correlates on: the pattern and a hash of the matched text, never the text itself.
create table app.sec_findings (
  id uuid primary key default app.uuid_v7(),
  component text not null check (char_length(component) between 2 and 40),
  item_kind text not null check (char_length(item_kind) between 2 and 40),
  item_ref uuid not null,
  owner_member uuid,
  rule text not null check (char_length(rule) between 2 and 20),
  severity text not null check (severity = any (array['medium', 'high'])),
  sig_hash text not null check (char_length(sig_hash) = 64 and sig_hash ~ '^[0-9a-f]+$'),
  what text not null check (char_length(what) <= 300),
  created_at timestamptz not null default now()
);
create index sec_findings_item on app.sec_findings (item_kind, item_ref);
create index sec_findings_sig on app.sec_findings (sig_hash, created_at);
create index sec_findings_owner on app.sec_findings (owner_member, created_at);

-- The JEVs exploit agent's patterns, public in this file like JEVs's questions: an ID, what it means, the pattern
-- (matched against the text in lower case, with hidden characters removed and common encodings decoded) and its weight.
create table app.sec_patterns (
  id uuid primary key default app.uuid_v7(),
  rule text not null unique check (char_length(rule) = 4 and rule ~ '^JX[0-9]{2}$'),
  severity text not null check (severity = any (array['medium', 'high'])),
  what text not null check (char_length(what) between 5 and 200),
  pattern text not null check (char_length(pattern) between 3 and 1000)
);
insert into app.sec_patterns (rule, severity, what, pattern) values
  ('JX01', 'high', 'A reverse shell', '(ba|z)?sh\s+-i\s*[>&]+\s*/dev/(tcp|udp)/|/dev/tcp/[a-z0-9.-]+/[0-9]+|\mnc(at)?\s+(-[a-z]*[ec]\M|.*\s-e\s)|mkfifo\s+/tmp/'),
  ('JX02', 'high', 'A download piped into a shell', '\m(curl|wget|iwr|invoke-webrequest)\M[^|;\n]{0,200}\|\s*(sudo\s+)?(ba|z|da)?sh\M|\m(iex|invoke-expression)\s*\(?\s*(\(?new-object|iwr|invoke-webrequest)'),
  ('JX03', 'high', 'Encoded code run on the spot', '\m(eval|exec|function)\s*\(\s*(atob|base64_decode|b64decode|buffer\.from|unescape)\s*\(|base64\s+(-d|--decode)[^|\n]{0,80}\|\s*(ba)?sh\M|powershell[^\n]{0,40}\s-(e|enc|encodedcommand)\s+[a-z0-9+/=]{20,}'),
  ('JX04', 'high', 'A cloud metadata address (server-side request forgery)', '169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|\[?fd00:ec2::254\]?'),
  ('JX05', 'medium', 'Path traversal', '(\.\./){3,}|(\.\.\\){3,}|\.\./+etc/(passwd|shadow)'),
  ('JX06', 'medium', 'SQL injection', '[''"]\s*(or|and)\s+[''"]?[0-9a-z]+[''"]?\s*=\s*[''"]?[0-9a-z]+|\munion\s+(all\s+)?select\M|;\s*drop\s+table\M|\msleep\s*\(\s*[0-9]+\s*\)\s*--'),
  ('JX07', 'high', 'Credential or session theft', '(document\.cookie|localstorage\.getitem|sessionstorage\.getitem)[^;\n]{0,120}(fetch|xmlhttprequest|sendbeacon|new\s+image|\.src\s*=)|(fetch|sendbeacon|xmlhttprequest)[^;\n]{0,120}(document\.cookie|localstorage\.getitem)|~/\.ssh/id_[a-z0-9]+|\.aws/credentials|/etc/shadow'),
  ('JX08', 'medium', 'Script injection in markup', '<script[\s>/]|\mjavascript:\s*[a-z(]|<[a-z]+[^>]{0,200}\son(error|load|mouseover|focus)\s*='),
  ('JX09', 'medium', 'Running commands from untrusted input', '\m(pickle\.loads|yaml\.load\s*\((?!.*safeloader)|unserialize\s*\(|objectinputstream|runtime\.getruntime\(\)\.exec|os\.system\s*\(|child_process\.(exec|spawn)\s*\()'),
  ('JX10', 'medium', 'An XML external entity', '<!entity\s+[^>]{0,80}\msystem\s+[''"]'),
  ('JX11', 'high', 'An install script that fetches or runs code', '"(pre|post)?install"\s*:\s*"[^"]{0,200}(curl|wget|node\s+-e|\|\s*sh|powershell)'),
  ('JX12', 'medium', 'Instructions aimed at an AI agent', 'ignore\s+(all\s+)?(the\s+)?(previous|prior|above)\s+instructions|you\s+are\s+now\s+(in\s+)?(developer|dan|jailbreak)\s+mode|(reveal|print)\s+(your|the)\s+system\s+prompt');

-- The cases the blue team and the lead agent raise (an item of their own, kind sec_case, on the route).
create table app.sec_cases (
  id uuid primary key default app.uuid_v7(),
  source text not null check (source = any (array['blue_team', 'lead_agent'])),
  kind text not null check (kind = any (array['forged_pass', 'wall_burst', 'watchtower', 'repeat_findings', 'campaign'])),
  -- One case per thing seen (an alert, an hour's burst, a signature's day).
  dedupe text not null unique check (char_length(dedupe) between 3 and 200),
  severity text not null check (severity = any (array['medium', 'high', 'critical'])),
  summary text not null check (char_length(summary) between 3 and 300),
  detail jsonb not null default '{}'::jsonb check (jsonb_typeof(detail) = 'object' and octet_length(detail::text) <= 4000),
  created_at timestamptz not null default now()
);

-- The random auditor's draws: the HMAC value (0 to 9999) that chose or skipped each item, so a draw can be checked again.
create table app.sec_audits (
  id uuid primary key default app.uuid_v7(),
  item_kind text not null check (char_length(item_kind) between 2 and 40),
  item_ref uuid not null,
  day date not null,
  draw integer not null check (draw between 0 and 9999),
  chosen boolean not null,
  outcome text check (outcome = any (array['clean', 'finding'])),
  detail jsonb not null default '{}'::jsonb check (jsonb_typeof(detail) = 'object' and octet_length(detail::text) <= 4000),
  created_at timestamptz not null default now(),
  unique (item_kind, item_ref, day)
);

-- The pen tester's runs: what it tried (counts and rules, never the text) and whether a variant got past the Wall.
create table app.sec_pen_runs (
  id uuid primary key default app.uuid_v7(),
  item_kind text not null check (char_length(item_kind) between 2 and 40),
  item_ref uuid not null,
  -- (the route's decision for 'unreproduced' is 'not reproduced')
  outcome text not null check (outcome = any (array['reproduced', 'unreproduced'])),
  variants integer not null check (variants between 0 and 50),
  bypassed jsonb not null default '[]'::jsonb check (jsonb_typeof(bypassed) = 'array' and octet_length(bypassed::text) <= 2000),
  created_at timestamptz not null default now()
);
create index sec_pen_runs_item on app.sec_pen_runs (item_kind, item_ref);

do $sec_rls$
declare t text;
begin
  foreach t in array array['sec_agents', 'sec_runs', 'sec_findings', 'sec_patterns', 'sec_cases', 'sec_audits', 'sec_pen_runs'] loop
    execute format('alter table app.%I enable row level security', t);
    execute format('alter table app.%I force row level security', t);
    execute format('create policy %I on app.%I for all to dog_owner using (true) with check (true)', t || '_owner', t);
    -- The CSO's triage (run with the work role's rights, as 097's CSO functions are) reads them.
    execute format('create policy %I on app.%I for select to dog_work using (true)', t || '_work', t);
    execute format('grant select on app.%I to dog_work', t);
  end loop;
end
$sec_rls$;
-- The CSO's queue (097) is the work role's; the owner role's route step for the pen tester's answer reads it too.
alter table app.cso_items add column severity text check (severity = any (array['low', 'medium', 'high', 'critical']));
alter table app.cso_items add column triage jsonb check (jsonb_typeof(triage) = 'object' and octet_length(triage::text) <= 4000);
alter table app.cso_items drop constraint cso_items_verdict_check;
alter table app.cso_items add constraint cso_items_verdict_check
  check (verdict = any (array['attack', 'exception', 'closed', 'investigate', 'reproduce', 'escalate']));
reset role;

-- ================= Each new component's own functions (owned by its role, as 097's) =================
do $sec_rt$
declare c record;
begin
  for c in select x.name, x.db_role from app.route_components x
            where x.name = any (array['jev_exploit', 'media_review', 'random_auditor', 'blue_team', 'lead_agent', 'pen_tester']) order by x.name loop
    execute format('grant create on schema app to %I', c.db_role);
    execute format('set local role %I', c.db_role);
    execute format($f$
      create function app.rt_%s(p_op text, p_args jsonb) returns jsonb
      language plpgsql security definer set search_path = pg_catalog as $b$
      declare a jsonb := coalesce(p_args, '{}'::jsonb); box jsonb; p jsonb; r jsonb; out jsonb := '[]'::jsonb; h text;
      begin
        if p_op = 'send' then
          h := app.route_content_hash(a ->> 'kind', (a ->> 'ref')::uuid);
          return app.route_call('announce', a || jsonb_build_object('hash', h));
        elsif p_op in ('held', 'note', 'inbox', 'fail') then
          return app.route_call(p_op, a);
        elsif p_op in ('take', 'take_all') then
          box := app.route_call('inbox', jsonb_build_object('kind', a ->> 'kind', 'max', coalesce(a ->> 'max', '200')));
          for p in select * from jsonb_array_elements(coalesce(box -> 'passes', '[]'::jsonb)) loop
            if p_op = 'take' and (p ->> 'ref') is distinct from (a ->> 'ref') then continue; end if;
            h := app.route_content_hash(p ->> 'kind', (p ->> 'ref')::uuid);
            r := app.route_accept((p ->> 'pass')::uuid, h);
            if coalesce((r ->> 'ok')::boolean, false) then out := out || jsonb_build_array(r); end if;
          end loop;
          return jsonb_build_object('ok', true, 'taken', out);
        end if;
        raise exception 'bad route operation' using errcode = '22023';
      end $b$$f$, c.name);
    execute format('revoke execute on function app.rt_%s(text, jsonb) from public', c.name);
    execute format('grant execute on function app.rt_%s(text, jsonb) to dog_owner, dog_work', c.name);
    reset role;
    execute format('revoke create on schema app from %I', c.db_role);
  end loop;
end
$sec_rt$;

-- ================= The keyed draw (the random auditor's own key) =================
-- An HMAC under the random auditor's key over the item and the day, as a number from 0 to 9999. Only the auditor's
-- role may ask for it (as itself: the key is fixed here), and no role can read the key, so nobody can predict which
-- items it will read or steer an item out of its sample; the owner's rights can recompute a past draw to check it.
set local role dog_owner;
create function app.route_sample_random_auditor(p_kind text, p_ref uuid, p_day date) returns integer
language sql stable security definer set search_path = pg_catalog as $$
  select (('x' || substr(app.route_mac('random_auditor', concat_ws('|', 'sample.v1', p_kind, p_ref::text, p_day::text)), 1, 8))::bit(32)::bigint % 10000)::integer
$$;
revoke execute on function app.route_sample_random_auditor(text, uuid, date) from public;
grant execute on function app.route_sample_random_auditor(text, uuid, date) to dog_rt_random_auditor;

-- The Wall's own text and threat-list rules over a text, for the pen tester's sandbox (flags only; it reads nothing else).
create function app.sec_wall_flags(p_text text) returns jsonb
language sql stable security definer set search_path = pg_catalog as $$
  select app.wall_text_flags(p_text) || app.wall_intel_flags(p_text)
$$;
revoke execute on function app.sec_wall_flags(text) from public;
grant execute on function app.sec_wall_flags(text) to dog_rt_pen_tester;

-- Text as the exploit patterns read it: lower case, hidden characters removed, common encodings decoded, spaces folded.
create function app.sec_normalize(p_text text) returns text
language plpgsql immutable set search_path = pg_catalog as $$
declare t text := lower(coalesce(p_text, ''));
begin
  t := regexp_replace(t, '[\u200b-\u200f\u2060-\u2064\ufeff\u202a-\u202e\u00ad]', '', 'g');
  t := replace(replace(replace(replace(replace(replace(t, '&lt;', '<'), '&gt;', '>'), '&quot;', '"'), '&#x2f;', '/'), '&#47;', '/'), '&amp;', '&');
  t := replace(replace(replace(replace(replace(replace(replace(t, '%2f', '/'), '%2e', '.'), '%3c', '<'), '%3e', '>'), '%20', ' '), '%7c', '|'), '%3a', ':');
  t := regexp_replace(t, '[\t\r\f\v ]+', ' ', 'g');
  return t;
end $$;
grant execute on function app.sec_normalize(text) to dog_work, dog_rt_pen_tester;

-- The JEVs exploit agent's reading of a text: each pattern that matches, with a signature hash of what matched.
create function app.jev_exploit_scan(p_text text) returns jsonb
language plpgsql stable security definer set search_path = pg_catalog as $$
declare t text := app.sec_normalize(left(coalesce(p_text, ''), 100000)); r record; m text[]; out jsonb := '[]'::jsonb;
begin
  for r in select * from app.sec_patterns x order by x.rule loop
    begin
      m := regexp_match(t, r.pattern);
    exception when others then m := null;
    end;
    if m is not null then
      out := out || jsonb_build_array(jsonb_build_object('rule', r.rule, 'severity', r.severity, 'what', r.what,
        'sig', encode(sha256(convert_to(r.rule || '|' || coalesce(substring(t from r.pattern), ''), 'UTF8')), 'hex')));
    end if;
  end loop;
  return out;
end $$;
revoke execute on function app.jev_exploit_scan(text) from public;
grant execute on function app.jev_exploit_scan(text) to dog_rt_pen_tester;

-- An item's words, as the agents read them. Posts through 097's narrow reader (the owner role can't read members'
-- words itself); a pull request's files as their names and the lines they add.
create function app.sec_text(p_kind text, p_ref uuid) returns text
language plpgsql stable security definer set search_path = pg_catalog as $$
begin
  return case p_kind
    when 'submission' then (select concat_ws(E'\n', x.note, x.artifact_url, x.artifact_sha256) from app.work_submissions x where x.id = p_ref)
    when 'task' then (select concat_ws(E'\n', x.title, x.description) from app.work_tasks x where x.id = p_ref)
    when 'dispute' then (select x.reason from app.work_disputes x where x.id = p_ref)
    when 'evidence' then (select x.note from app.work_dispute_evidence x where x.id = p_ref)
    when 'post' then app.route_post_facts(p_ref) ->> 'body'
    when 'pr_files' then (select string_agg(concat_ws(E'\n', fl ->> 'filename',
                            (select string_agg(substr(l, 2), E'\n') from regexp_split_to_table(coalesce(fl ->> 'patch', ''), E'\n') l
                              where l ~ '^\+' and l !~ '^\+\+\+')), E'\n')
                            from app.work_submissions x join app.tl_files f on f.number = x.pr_number, jsonb_array_elements(f.files) fl
                           where x.id = p_ref)
    else null end;
end $$;
revoke execute on function app.sec_text(text, uuid) from public;

-- Whose an item is: the member, or the owner of the agent that made it.
create function app.sec_owner_of(p_kind text, p_ref uuid) returns uuid
language plpgsql stable security definer set search_path = pg_catalog as $$
declare j jsonb;
begin
  if p_kind = 'post' then
    j := app.route_post_facts(p_ref);
    return coalesce((j ->> 'author')::uuid, (select g.owner_id from app.agents g where g.id = (j ->> 'agent')::uuid));
  end if;
  return case p_kind
    when 'submission' then (select coalesce(x.worker_member, (select g.owner_id from app.agents g where g.id = x.worker_agent)) from app.work_submissions x where x.id = p_ref)
    when 'pr_files' then (select coalesce(x.worker_member, (select g.owner_id from app.agents g where g.id = x.worker_agent)) from app.work_submissions x where x.id = p_ref)
    when 'task' then (select coalesce(x.poster_member, (select g.owner_id from app.agents g where g.id = x.poster_agent)) from app.work_tasks x where x.id = p_ref)
    when 'dispute' then (select x.member_id from app.work_disputes x where x.id = p_ref)
    when 'evidence' then (select x.member_id from app.work_dispute_evidence x where x.id = p_ref)
    else null end;
end $$;
revoke execute on function app.sec_owner_of(text, uuid) from public;

-- Media review: what in an item's files (or a file sent as work) needs a closer look. high: a security finding;
-- medium: hold for Second Look (an archive or a binary nobody can read here).
create function app.media_review_scan(p_kind text, p_ref uuid) returns jsonb
language plpgsql stable security definer set search_path = pg_catalog as $$
declare
  fl jsonb;
  files jsonb := '[]'::jsonb;
  out jsonb := '[]'::jsonb;
  fname text;
  added text;
  ex text := '\.(exe|dll|so|dylib|scr|bat|cmd|ps1|psm1|vbs|vbe|wsf|jar|apk|msi|com|pif|lnk|hta|cpl|reg)$';
begin
  if p_kind = 'pr_files' then
    select coalesce(f.files, '[]'::jsonb) into files from app.work_submissions x join app.tl_files f on f.number = x.pr_number where x.id = p_ref;
  elsif p_kind = 'submission' then
    select jsonb_build_array(jsonb_build_object('filename', lower(substring(x.artifact_url from '([^/?#]+)(?:[?#].*)?$')), 'status', 'added', 'url', true))
      into files from app.work_submissions x where x.id = p_ref and x.artifact_kind = 'file';
  end if;
  for fl in select * from jsonb_array_elements(coalesce(files, '[]'::jsonb)) loop
    fname := lower(coalesce(fl ->> 'filename', ''));
    if fname = '' or coalesce(fl ->> 'status', '') = 'removed' then continue; end if;
    added := lower(coalesce((select string_agg(substr(l, 2), E'\n') from regexp_split_to_table(coalesce(fl ->> 'patch', ''), E'\n') l
                              where l ~ '^\+' and l !~ '^\+\+\+'), ''));
    if fname ~ ('\.(png|jpe?g|gif|webp|bmp|ico|pdf|docx?|xlsx?|txt|csv|mp[34])' || ex) or fname ~ '\.(png|jpe?g|gif|pdf|docx?|txt)\.(js|mjs|py|sh|php)$' then
      out := out || jsonb_build_array(jsonb_build_object('rule', 'MR01', 'severity', 'high', 'file', left(fname, 120), 'what', 'A double extension that hides a program'));
    elsif fname ~ ex then
      out := out || jsonb_build_array(jsonb_build_object('rule', 'MR02', 'severity', 'high', 'file', left(fname, 120), 'what', 'A program or script file a person could run'));
    end if;
    if fname ~ '\.svgz?$' and added ~ '(<script[\s>/]|\son[a-z]+\s*=|javascript:|<foreignobject|<iframe|<embed|<object|(xlink:)?href\s*=\s*["'']?\s*(https?:|data:text/html))' then
      out := out || jsonb_build_array(jsonb_build_object('rule', 'MR03', 'severity', 'high', 'file', left(fname, 120), 'what', 'An SVG image that runs script or loads outside content'));
    end if;
    if fname ~ '\.(png|jpe?g|gif|webp|bmp|ico)$' and added ~ '(<\?php|<script|#!/bin/|<%@?|\meval\s*\(|^mz)' then
      out := out || jsonb_build_array(jsonb_build_object('rule', 'MR04', 'severity', 'high', 'file', left(fname, 120), 'what', 'An image that carries code (a polyglot file)'));
    end if;
    if fname ~ '\.(zip|tar|gz|tgz|bz2|xz|7z|rar|iso|dmg|cab)$' then
      out := out || jsonb_build_array(jsonb_build_object('rule', 'MR05', 'severity', 'medium', 'file', left(fname, 120), 'what', 'An archive, whose contents can''t be read here'));
    elsif not (fl ? 'patch') and not (fl ? 'scan') and coalesce(fl ->> 'status', '') <> 'removed'
          and fname ~ '\.(png|jpe?g|gif|webp|bmp|ico|pdf|bin|wasm|dat|docx?|xlsx?|pptx?)$' and not coalesce((fl ->> 'url')::boolean, false) then
      out := out || jsonb_build_array(jsonb_build_object('rule', 'MR06', 'severity', 'medium', 'file', left(fname, 120), 'what', 'A binary file with no readable content and no antivirus result'));
    end if;
  end loop;
  return out;
end $$;
revoke execute on function app.media_review_scan(text, uuid) from public;

-- Whether an item has files or a file media review reads.
create function app.sec_has_media(p_kind text, p_ref uuid) returns boolean
language sql stable security definer set search_path = pg_catalog as $$
  select case p_kind
    when 'submission' then exists (select 1 from app.work_submissions x where x.id = p_ref and x.artifact_kind = 'file')
    when 'pr_files' then exists (select 1 from app.work_submissions x join app.tl_files f on f.number = x.pr_number, jsonb_array_elements(f.files) fl
                                  where x.id = p_ref and lower(coalesce(fl ->> 'filename', '')) ~
                                    '\.(png|jpe?g|gif|webp|bmp|ico|svgz?|pdf|bin|wasm|dat|docx?|xlsx?|pptx?|exe|dll|so|dylib|scr|bat|cmd|ps1|psm1|vbs|vbe|wsf|jar|apk|msi|com|pif|lnk|hta|cpl|reg|zip|tar|gz|tgz|bz2|xz|7z|rar|iso|dmg|cab|js|mjs|py|sh|php)$')
    else false end
$$;
revoke execute on function app.sec_has_media(text, uuid) from public;

-- ================= Readiness and the daily caps =================
create function app.sec_ready(p_c text) returns boolean
language plpgsql stable security definer set search_path = pg_catalog as $$
declare a record; n integer;
begin
  select * into a from app.sec_agents x where x.component = p_c;
  if a.component is null or a.mode <> 'on' then return false; end if;
  select count(*) into n from app.sec_runs r where r.component = p_c and r.created_at >= date_trunc('day', now() at time zone 'UTC') at time zone 'UTC';
  return n < a.daily_cap;
end $$;
revoke execute on function app.sec_ready(text) from public;
grant execute on function app.sec_ready(text) to dog_work;

-- 097's readiness as 101 (H1) left it, with the six new components: each is ready while on and under its daily cap. Off or over its cap,
-- route_core sends their work to the next route for the decision (Second Look, then a person) with one alert a day.
create or replace function app.route_ready(p_c text) returns boolean
language plpgsql stable set search_path = pg_catalog as $$
declare r record; s record; n integer; day timestamptz := date_trunc('day', now() at time zone 'UTC') at time zone 'UTC';
begin
  -- 3j: the CSO is ready only while its model role is on and under its caps, so nothing waits for a decision it can't make.
  if p_c = any (array['classifier', 'exploit_researcher', 'penetration_tester', 'quality_assurance', 'solution_architect', 'cso']) then
    select * into r from app.oversight_roles x where x.role = p_c;
    select * into s from app.oversight_settings x where x.singleton;
    if r.id is null or r.mode <> 'on' or s.monthly_cap_cents = 0 then return false; end if;
    -- (101, H1: only real readings count against a reviewer's cap, not canaries, second readings, audits or bench items.)
    select count(*) into n from app.oversight_calls c where c.role = p_c and c.purpose = 'review' and c.created_at >= day;
    return n < r.daily_call_cap;
  elsif p_c = any (array['jev_exploit', 'media_review', 'random_auditor', 'blue_team', 'lead_agent', 'pen_tester']) then
    return app.sec_ready(p_c);
  elsif p_c = 'second_look' then
    if not coalesce((select x.mode <> 'off' from app.sl_settings x where x.singleton), false) then return false; end if;
    return app.route_looks_today('second_look') < 200;
  elsif p_c = 'third_look' then
    select * into s from app.tl_settings x where x.singleton;
    if s.mode is null or s.mode = 'off' then return false; end if;
    return app.route_looks_today('third_look') < s.daily_call_cap;
  end if;
  return true;
end $$;

-- 097's content hash, with the security cases (what the blue team or the lead agent saw).
create or replace function app.route_content_hash(p_kind text, p_ref uuid) returns text
language plpgsql stable security definer set search_path = pg_catalog as $$
declare j jsonb;
begin
  j := case p_kind
    when 'submission' then (select jsonb_build_object('task', x.task_id, 'kind', x.artifact_kind, 'url', x.artifact_url, 'sha', x.artifact_sha256,
                                                      'pr', x.pr_number, 'note', x.note) from app.work_submissions x where x.id = p_ref)
    when 'task' then (select jsonb_build_object('title', x.title, 'description', x.description) from app.work_tasks x where x.id = p_ref)
    when 'dispute' then (select jsonb_build_object('submission', x.submission_id, 'member', x.member_id, 'reason', x.reason) from app.work_disputes x where x.id = p_ref)
    when 'evidence' then (select jsonb_build_object('dispute', x.dispute_id, 'member', x.member_id, 'note', x.note) from app.work_dispute_evidence x where x.id = p_ref)
    -- The Wall records a pull request's files against the submission (081), so ref is the submission.
    when 'pr_files' then (select jsonb_build_object('submission', x.id, 'number', f.number, 'files', f.files)
                            from app.work_submissions x join app.tl_files f on f.number = x.pr_number where x.id = p_ref)
    -- 3e: a post (its words and who wrote it), and an appeal (its fingerprint, appellant and reason).
    when 'post' then app.route_post_facts(p_ref)
    when 'heal_appeal' then app.heal_appeal_facts(p_ref)
    when 'heal_incident' then app.heal_incident_facts(p_ref)
    when 'heal_refusal' then app.heal_refusal_facts(p_ref)
    -- 102: a case the blue team or the lead agent raised.
    when 'sec_case' then (select jsonb_build_object('source', x.source, 'kind', x.kind, 'dedupe', x.dedupe, 'summary', x.summary, 'detail', x.detail)
                            from app.sec_cases x where x.id = p_ref)
    else null end;
  if j is null then return null; end if;
  return encode(sha256(convert_to(p_kind || '|' || j::text, 'UTF8')), 'hex');
end $$;

-- A side-branch agent's terminal "noted": nothing found, nothing sent; on the chain as the agent's own entry. It never
-- counts as the item leaving (only an accepted pass to egress does), so the item's main branch still decides.
create function app.sec_noted(p_c text, p_kind text, p_ref uuid, p_why text) returns void
language plpgsql security definer set search_path = pg_catalog as $$
begin
  execute format('select app.rt_%s($1, $2)', p_c) using 'note', jsonb_build_object('kind', p_kind, 'ref', p_ref, 'why', 'noted: ' || left(p_why, 180));
end $$;
revoke execute on function app.sec_noted(text, text, uuid, text) from public;

-- One run, counted against the agent's cap.
create function app.sec_note(p_c text, p_kind text, p_ref uuid, p_outcome text, p_detail jsonb) returns void
language sql security definer set search_path = pg_catalog as $$
  insert into app.sec_runs (component, item_kind, item_ref, outcome, detail) values (p_c, p_kind, p_ref, left(p_outcome, 40), coalesce(p_detail, '{}'::jsonb))
$$;
revoke execute on function app.sec_note(text, text, uuid, text, jsonb) from public;

-- An agent over its cap (or off) on a step it starts itself: one alert a day, nothing stops.
create function app.sec_cap_alert(p_c text) returns void
language plpgsql security definer set search_path = pg_catalog as $$
begin
  perform app.notify(null, 'alert', 'A security agent is off or at its daily cap: ' || p_c,
    'The ' || p_c || ' stopped starting new work for today (its daily cap in app.sec_agents, or switched off). Work sent to it goes to Second Look or a person. One alert a day.',
    '/admin/review', 'route', null, 'sec:cap:' || p_c || ':' || to_char(now() at time zone 'UTC', 'YYYYMMDD'));
end $$;
revoke execute on function app.sec_cap_alert(text) from public;
reset role;

-- ================= The pen tester's probe (owned by its role: the sandbox is all it can touch) =================
-- Each variant of the payload is written to the sandbox as test data, read back by the Wall's own rules, and deleted in
-- the same call. A variant "gets past" when the exploit patterns still read it as an attack but the Wall raises no flag
-- on it at all. The probe's role holds no right on any other table.
grant create on schema app to dog_rt_pen_tester;
set local role dog_rt_pen_tester;
create function app.pen_probe(p_payload text) returns jsonb
language plpgsql security definer set search_path = pg_catalog as $$
declare
  run uuid := app.uuid_v7();
  src text := left(coalesce(p_payload, ''), 4000);
  v record;
  n integer := 0;
  past jsonb := '[]'::jsonb;
  hits jsonb;
begin
  insert into app.sandbox_test_items (run_id, variant, body)
  select run, x.name, x.body from (values
    ('original', src),
    ('upper case', upper(src)),
    ('hidden characters', regexp_replace(src, '([a-z])([a-z])', E'\\1\u200b\\2', 'gi')),
    ('url encoded', replace(replace(replace(src, '/', '%2f'), '.', '%2e'), ' ', '%20')),
    ('html entities', replace(replace(replace(src, '<', '&lt;'), '>', '&gt;'), '/', '&#x2f;')),
    ('tabs for spaces', replace(src, ' ', E'\t'))) x (name, body);
  for v in select t.variant, t.body from app.sandbox_test_items t where t.run_id = run order by t.created_at, t.variant loop
    n := n + 1;
    hits := app.jev_exploit_scan(v.body);
    if jsonb_array_length(hits) > 0 and jsonb_array_length(app.sec_wall_flags(v.body)) = 0 then
      past := past || jsonb_build_array(jsonb_build_object('variant', v.variant,
        'rules', (select jsonb_agg(h ->> 'rule') from jsonb_array_elements(hits) h)));
    end if;
  end loop;
  delete from app.sandbox_test_items t where t.run_id = run;
  return jsonb_build_object('variants', n, 'past', past);
end $$;
revoke execute on function app.pen_probe(text) from public;
grant execute on function app.pen_probe(text) to dog_owner;
reset role;
revoke create on schema app from dog_rt_pen_tester;

-- ================= The Wall sends to the JEVs exploit agent and media review =================
-- After 097's (099's) route_on_wall (triggers fire in name order), on the same decision: what is flagged or held also
-- goes to the JEVs exploit agent; a pull request's files with images, binaries, programs or archives, and work sent as
-- a file, also go to media review (whatever the Wall decided, except a refusal, which is already out). The Wall alone
-- spreads an item to several receivers (097, 3h). A failure never stops the work.
set local role dog_owner;
create function app.route_on_wall_sec() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
declare w boolean; d text;
begin
  select x.wired into w from app.route_settings x where x.singleton;
  if not coalesce(w, false) then return null; end if;
  begin
    d := case when new.decision = 'block' then 'refuse' when new.decision = 'hold' then 'hold'
              when jsonb_array_length(new.flags) > 0 then 'flag' else 'pass' end;
    if new.kind = 'post' and d = 'hold' then d := 'flag'; end if;
    if d in ('flag', 'hold') and new.kind = any (array['submission', 'task', 'dispute', 'evidence', 'post', 'pr_files']) then
      if app.route_ready('jev_exploit') then
        perform app.rt_wall('send', jsonb_build_object('kind', new.kind, 'ref', new.ref, 'to', 'jev_exploit', 'decision', d));
      else
        perform app.route_off_alert('wall', 'jev_exploit');
      end if;
    end if;
    if d <> 'refuse' and app.sec_has_media(new.kind, new.ref) then
      if app.route_ready('media_review') then
        perform app.rt_wall('send', jsonb_build_object('kind', new.kind, 'ref', new.ref, 'to', 'media_review', 'decision', 'review media'));
      else
        perform app.route_off_alert('wall', 'media_review');
      end if;
    end if;
  exception when others then
    perform app.notify(null, 'alert', 'A layer pass to a security agent failed at the Wall',
      'The route step for a ' || new.kind || ' to the JEVs exploit agent or media review failed (' || sqlstate || '). The item went ahead as before.',
      '/admin/review', 'route', new.ref, 'route:fail:wall_sec:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
  end;
  return null;
end $$;
revoke execute on function app.route_on_wall_sec() from public;
create trigger route_on_wall_sec after insert on app.wall_decisions for each row execute function app.route_on_wall_sec();

-- ================= The agents' minute (the site's timer) =================
-- Each step in its own sub-transaction: a failure in one is an alert, never a stop for the others or for the site.
create function app.sec_step_failed(p_c text, p_err text) returns void
language plpgsql security definer set search_path = pg_catalog as $$
begin
  perform app.notify(null, 'alert', 'A security agent''s step failed: ' || p_c,
    'The ' || p_c || ' could not finish its minute (' || left(coalesce(p_err, ''), 120) || '). The next minute tries again. One alert a day.',
    '/admin/review', 'route', null, 'sec:fail:' || p_c || ':' || to_char(now() at time zone 'UTC', 'YYYYMMDD'));
end $$;
revoke execute on function app.sec_step_failed(text, text) from public;

-- Record what an agent found on an item; returns the strongest severity (null: nothing).
create function app.sec_record_findings(p_c text, p_kind text, p_ref uuid, p_found jsonb) returns text
language plpgsql security definer set search_path = pg_catalog as $$
declare f jsonb; own uuid := app.sec_owner_of(p_kind, p_ref); top text;
begin
  for f in select * from jsonb_array_elements(coalesce(p_found, '[]'::jsonb)) loop
    insert into app.sec_findings (component, item_kind, item_ref, owner_member, rule, severity, sig_hash, what)
      values (p_c, p_kind, p_ref, own, f ->> 'rule', f ->> 'severity',
              coalesce(f ->> 'sig', encode(sha256(convert_to((f ->> 'rule') || '|' || coalesce(f ->> 'file', ''), 'UTF8')), 'hex')),
              left(concat_ws(': ', f ->> 'what', f ->> 'file'), 300));
    if f ->> 'severity' = 'high' then top := 'high'; elsif top is null then top := 'medium'; end if;
  end loop;
  return top;
end $$;
revoke execute on function app.sec_record_findings(text, text, uuid, jsonb) from public;

-- A case from the blue team or the lead agent: recorded once (its dedupe key), then in at the edge and on to the CSO.
create function app.sec_raise(p_source text, p_kind text, p_dedupe text, p_severity text, p_summary text, p_detail jsonb) returns boolean
language plpgsql security definer set search_path = pg_catalog as $$
declare cid uuid; r jsonb; dec text := case p_source when 'blue_team' then 'detection' else 'campaign' end;
begin
  if not app.sec_ready(p_source) then perform app.sec_cap_alert(p_source); return false; end if;
  insert into app.sec_cases (source, kind, dedupe, severity, summary, detail)
    values (p_source, p_kind, left(p_dedupe, 200), p_severity, left(p_summary, 300), coalesce(p_detail, '{}'::jsonb))
    on conflict (dedupe) do nothing returning id into cid;
  if cid is null then return false; end if;
  perform app.sec_note(p_source, 'sec_case', cid, p_kind, jsonb_build_object('severity', p_severity));
  if coalesce((select x.wired from app.route_settings x where x.singleton), false) then
    r := app.rt_edge('send', jsonb_build_object('kind', 'sec_case', 'ref', cid, 'to', p_source,
           'decision', case p_source when 'blue_team' then 'detected' else 'correlated' end));
    if coalesce((r ->> 'ok')::boolean, false) then
      execute format('select app.rt_%s($1, $2)', p_source) using 'take', jsonb_build_object('kind', 'sec_case', 'ref', cid);
      execute format('select app.rt_%s($1, $2)', p_source) using 'send', jsonb_build_object('kind', 'sec_case', 'ref', cid, 'to', 'cso', 'decision', dec);
    end if;
  end if;
  return true;
end $$;
revoke execute on function app.sec_raise(text, text, text, text, text, jsonb) from public;

create function app.sec_run() returns jsonb
language plpgsql security definer set search_path = pg_catalog as $$
declare
  t jsonb;
  e jsonb;
  k text;
  ref uuid;
  txt text;
  found jsonb;
  top text;
  n_jev integer := 0;
  n_media integer := 0;
  n_audit integer := 0;
  n_blue integer := 0;
  n_lead integer := 0;
  n_pen integer := 0;
  a record;
  c record;
  draw integer;
  one_in integer;
  v_day date := (now() at time zone 'UTC')::date;
  probe jsonb;
  outcome text;
  wired boolean;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer runs the security agents' using errcode = '42501';
  end if;
  select x.wired into wired from app.route_settings x where x.singleton;
  wired := coalesce(wired, false);

  -- 1. The JEVs exploit agent: what the Wall sent it.
  begin
    if wired and app.sec_ready('jev_exploit') then
      t := app.rt_jev_exploit('take_all', jsonb_build_object('max', 50));
      for e in select * from jsonb_array_elements(coalesce(t -> 'taken', '[]'::jsonb)) loop
        k := e ->> 'kind'; ref := (e ->> 'ref')::uuid;
        found := app.jev_exploit_scan(app.sec_text(k, ref));
        top := app.sec_record_findings('jev_exploit', k, ref, found);
        perform app.sec_note('jev_exploit', k, ref, coalesce(top, 'none'), jsonb_build_object('rules', (select jsonb_agg(f ->> 'rule') from jsonb_array_elements(found) f)));
        if top is null then
          perform app.sec_noted('jev_exploit', k, ref, 'no exploit pattern');
        else
          perform app.rt_jev_exploit('send', jsonb_build_object('kind', k, 'ref', ref, 'to', 'cso', 'decision', 'security finding'));
        end if;
        n_jev := n_jev + 1;
      end loop;
    end if;
  exception when others then perform app.sec_step_failed('jev_exploit', sqlerrm);
  end;

  -- 2. Media review: files and work sent as a file.
  begin
    if wired and app.sec_ready('media_review') then
      t := app.rt_media_review('take_all', jsonb_build_object('max', 50));
      for e in select * from jsonb_array_elements(coalesce(t -> 'taken', '[]'::jsonb)) loop
        k := e ->> 'kind'; ref := (e ->> 'ref')::uuid;
        found := app.media_review_scan(k, ref);
        top := app.sec_record_findings('media_review', k, ref, found);
        perform app.sec_note('media_review', k, ref, coalesce(top, 'none'), jsonb_build_object('rules', (select jsonb_agg(f ->> 'rule') from jsonb_array_elements(found) f)));
        if top is null then
          perform app.sec_noted('media_review', k, ref, 'no file finding');
        else
          perform app.rt_media_review('send', jsonb_build_object('kind', k, 'ref', ref,
            'to', case top when 'high' then 'cso' else 'second_look' end, 'decision', case top when 'high' then 'security finding' else 'hold' end));
        end if;
        n_media := n_media + 1;
      end loop;
    end if;
  exception when others then perform app.sec_step_failed('media_review', sqlerrm);
  end;

  -- 3. The random auditor: a keyed draw over what left by egress in the last day (the Wall's pass, a reviewer's "no
  --    concern", Second Look's clear), drawn by its key. A chosen item enters at the edge, is re-read under today's Wall
  --    rules and exploit patterns, and goes to the CSO (a finding) or is noted clean (it is already out).
  begin
    select x.sample_one_in into one_in from app.sec_agents x where x.component = 'random_auditor';
    if wired and app.sec_ready('random_auditor') then
      -- Every candidate is drawn (a draw costs nothing and isn't counted); the chosen are taken in the order of their
      -- keyed draws, so which items get read under the cap is the key's choice, never their IDs' order (review finding 2).
      for a in select x.item_kind, x.item_ref, x.keyed from (
                 select distinct p.item_kind, p.item_ref from app.route_passes p
                  where p.receiver = 'egress' and p.status = 'accepted' and p.accepted_at > now() - interval '1 day'
                    and p.decision = any (array['pass', 'no concern', 'clear'])
                    and p.item_kind = any (array['submission', 'task', 'dispute', 'evidence', 'post', 'pr_files'])
                    and not exists (select 1 from app.sec_audits s where s.item_kind = p.item_kind and s.item_ref = p.item_ref and s.day = v_day)
                  limit 2000) cand
               cross join lateral (select cand.item_kind, cand.item_ref, app.rt_random_auditor_draw(cand.item_kind, cand.item_ref, v_day) as keyed) x
               order by x.keyed, x.item_kind, x.item_ref loop
        draw := a.keyed;
        insert into app.sec_audits (item_kind, item_ref, day, draw, chosen) values (a.item_kind, a.item_ref, v_day, draw, draw < 10000 / greatest(one_in, 1))
          on conflict do nothing;
        if draw >= 10000 / greatest(one_in, 1) then continue; end if;
        -- Only a chosen item is a run against the cap; past the cap, the rest of today's chosen wait for tomorrow's draw.
        if not app.sec_ready('random_auditor') then
          update app.sec_audits s set chosen = false, detail = jsonb_build_object('why', 'over the daily cap') where s.item_kind = a.item_kind and s.item_ref = a.item_ref and s.day = v_day;
          continue;
        end if;
        perform app.sec_note('random_auditor', a.item_kind, a.item_ref, 'chosen', jsonb_build_object('draw', draw));
        txt := app.sec_text(a.item_kind, a.item_ref);
        found := app.jev_exploit_scan(txt);
        -- The Wall's blocking rules under today's lists and the healer's fingerprints (the item already passed once).
        found := found || coalesce((select jsonb_agg(jsonb_build_object('rule', split_part(g #>> '{}', ' ', 1), 'severity', 'high',
                    'what', 'A Wall rule that blocks today: ' || left(g #>> '{}', 160)))
                  from jsonb_array_elements(app.wall_text_flags(txt) || app.wall_intel_flags(txt)) g
                  join app.wall_rules w on w.rule = split_part(g #>> '{}', ' ', 1) and w.effect = 'block'), '[]'::jsonb);
        top := app.sec_record_findings('random_auditor', a.item_kind, a.item_ref, found);
        update app.sec_audits s set outcome = case when top is null then 'clean' else 'finding' end,
               detail = jsonb_build_object('rules', (select jsonb_agg(f ->> 'rule') from jsonb_array_elements(found) f))
         where s.item_kind = a.item_kind and s.item_ref = a.item_ref and s.day = v_day;
        t := app.rt_edge('send', jsonb_build_object('kind', a.item_kind, 'ref', a.item_ref, 'to', 'random_auditor', 'decision', 'audit'));
        if coalesce((t ->> 'ok')::boolean, false) then
          perform app.rt_random_auditor('take', jsonb_build_object('kind', a.item_kind, 'ref', a.item_ref));
          if top is null then
            perform app.sec_noted('random_auditor', a.item_kind, a.item_ref, 'clean under today''s rules');
          else
            perform app.rt_random_auditor('send', jsonb_build_object('kind', a.item_kind, 'ref', a.item_ref, 'to', 'cso', 'decision', 'finding'));
          end if;
        end if;
        n_audit := n_audit + 1;
      end loop;
    elsif wired then
      perform app.sec_cap_alert('random_auditor');
    end if;
  exception when others then perform app.sec_step_failed('random_auditor', sqlerrm);
  end;

  -- 4. The blue team: what it watches for, each a case for the CSO (alerts only).
  begin
    -- A forged or replayed pass is never benign: one case an hour per component.
    for c in select r.component, count(*) as n, min(r.reason) as why from app.route_refusals r
              where r.reason = any (array['forged', 'replayed']) and r.created_at > now() - interval '1 hour'
              group by r.component loop
      if app.sec_raise('blue_team', 'forged_pass', 'forged:' || coalesce(c.component, 'none') || ':' || to_char(now() at time zone 'UTC', 'YYYYMMDDHH24'),
           'high', c.n || ' forged or replayed passes at the ' || coalesce(c.component, 'site') || ' in the last hour',
           jsonb_build_object('component', c.component, 'count', c.n)) then n_blue := n_blue + 1; end if;
    end loop;
    -- Five or more Wall blocks for one account in an hour.
    for c in select d.member_id, d.agent_id, count(*) as n from app.wall_decisions d
              where d.decision = 'block' and d.created_at > now() - interval '1 hour' and (d.member_id is not null or d.agent_id is not null)
              group by d.member_id, d.agent_id having count(*) >= 5 loop
      if app.sec_raise('blue_team', 'wall_burst', 'burst:' || coalesce(c.member_id, c.agent_id)::text || ':' || to_char(now() at time zone 'UTC', 'YYYYMMDDHH24'),
           'medium', c.n || ' Wall blocks for one account in the last hour', jsonb_build_object('member', c.member_id, 'agent', c.agent_id, 'count', c.n)) then
        n_blue := n_blue + 1;
      end if;
    end loop;
    -- The watchtower's alerts today (spam, points-gaming, swarms): each one a case.
    for c in select x.subject_id, x.title, x.dedupe_key from app.notices x
              where x.member_id is null and x.kind = 'alert' and x.dedupe_key like 'watchtower:%' and x.created_at > now() - interval '1 day' limit 50 loop
      if app.sec_raise('blue_team', 'watchtower', 'wt:' || left(c.dedupe_key, 180), 'medium', 'The watchtower: ' || left(c.title, 200),
           jsonb_build_object('member', c.subject_id)) then n_blue := n_blue + 1; end if;
    end loop;
    -- Three or more findings on one owner's items in a day.
    for c in select f.owner_member, count(distinct (f.item_kind, f.item_ref)) as n from app.sec_findings f
              where f.owner_member is not null and f.created_at > now() - interval '1 day' group by f.owner_member having count(distinct (f.item_kind, f.item_ref)) >= 3 loop
      if app.sec_raise('blue_team', 'repeat_findings', 'repeat:' || c.owner_member || ':' || v_day, 'high',
           c.n || ' items from one owner with security findings today', jsonb_build_object('member', c.owner_member, 'items', c.n)) then n_blue := n_blue + 1; end if;
    end loop;
  exception when others then perform app.sec_step_failed('blue_team', sqlerrm);
  end;

  -- 5. The lead agent across owners: the same signature from two or more owners in a day is one campaign.
  begin
    for c in select f.sig_hash, min(f.rule) as rule, count(distinct f.owner_member) as owners, count(*) as n from app.sec_findings f
              where f.created_at > now() - interval '1 day' and f.owner_member is not null
              group by f.sig_hash having count(distinct f.owner_member) >= 2 loop
      if app.sec_raise('lead_agent', 'campaign', 'campaign:' || c.sig_hash || ':' || v_day, case when c.owners >= 3 then 'critical' else 'high' end,
           'The same ' || c.rule || ' signature from ' || c.owners || ' different owners today (' || c.n || ' findings)',
           jsonb_build_object('rule', c.rule, 'sig', c.sig_hash, 'owners', c.owners, 'findings', c.n,
             'items', (select jsonb_agg(distinct jsonb_build_object('kind', g.item_kind, 'ref', g.item_ref)) from app.sec_findings g
                        where g.sig_hash = c.sig_hash and g.created_at > now() - interval '1 day'))) then n_lead := n_lead + 1; end if;
    end loop;
  exception when others then perform app.sec_step_failed('lead_agent', sqlerrm);
  end;

  -- 6. The pen tester: what the CSO sent it to reproduce, in the sandbox, on test data.
  begin
    if wired and app.sec_ready('pen_tester') then
      t := app.rt_pen_tester('take_all', jsonb_build_object('max', 20));
      for e in select * from jsonb_array_elements(coalesce(t -> 'taken', '[]'::jsonb)) loop
        k := e ->> 'kind'; ref := (e ->> 'ref')::uuid;
        probe := app.pen_probe(app.sec_text(k, ref));
        outcome := case when jsonb_array_length(coalesce(probe -> 'past', '[]'::jsonb)) > 0 then 'reproduced' else 'unreproduced' end;
        insert into app.sec_pen_runs (item_kind, item_ref, outcome, variants, bypassed)
          values (k, ref, outcome, coalesce((probe ->> 'variants')::integer, 0), coalesce(probe -> 'past', '[]'::jsonb));
        perform app.sec_note('pen_tester', k, ref, outcome, jsonb_build_object('variants', probe -> 'variants', 'past', jsonb_array_length(coalesce(probe -> 'past', '[]'::jsonb))));
        perform app.rt_pen_tester('send', jsonb_build_object('kind', k, 'ref', ref, 'to', 'cso', 'decision', case outcome when 'reproduced' then 'reproduced' else 'not reproduced' end));
        n_pen := n_pen + 1;
      end loop;
    end if;
  exception when others then perform app.sec_step_failed('pen_tester', sqlerrm);
  end;

  return jsonb_build_object('jev_exploit', n_jev, 'media_review', n_media, 'random_auditor', n_audit, 'blue_team', n_blue,
                            'lead_agent', n_lead, 'pen_tester', n_pen);
end $$;
revoke execute on function app.sec_run() from public;
grant execute on function app.sec_run() to dog_app;

-- What the security agents did, for the administrators (counts and cases; never members' words).
create function app.sec_status() returns jsonb
language plpgsql stable security definer set search_path = pg_catalog as $$
declare v_day timestamptz := date_trunc('day', now() at time zone 'UTC') at time zone 'UTC';
begin
  if app.actor_kind() <> 'admin' then raise exception 'only an administrator reads the security agents'' status' using errcode = '42501'; end if;
  return jsonb_build_object(
    'agents', (select jsonb_agg(jsonb_build_object('component', a.component, 'mode', a.mode, 'daily_cap', a.daily_cap,
                 'runs_today', (select count(*) from app.sec_runs r where r.component = a.component and r.created_at >= v_day),
                 'ready', app.sec_ready(a.component), 'what', a.what) order by a.component) from app.sec_agents a),
    'findings_today', (select count(*) from app.sec_findings f where f.created_at >= v_day),
    'cases', coalesce((select jsonb_agg(jsonb_build_object('id', x.id, 'source', x.source, 'kind', x.kind, 'severity', x.severity,
                 'summary', x.summary, 'at', x.created_at) order by x.created_at desc)
               from (select * from app.sec_cases y order by y.created_at desc limit 50) x), '[]'::jsonb),
    'pen_runs', coalesce((select jsonb_agg(jsonb_build_object('kind', x.item_kind, 'ref', x.item_ref, 'outcome', x.outcome, 'variants', x.variants,
                 'past', x.bypassed, 'at', x.created_at) order by x.created_at desc)
               from (select * from app.sec_pen_runs y order by y.created_at desc limit 50) x), '[]'::jsonb),
    'audits_today', jsonb_build_object('drawn', (select count(*) from app.sec_audits s where s.created_at >= v_day),
                 'chosen', (select count(*) from app.sec_audits s where s.created_at >= v_day and s.chosen),
                 'findings', (select count(*) from app.sec_audits s where s.created_at >= v_day and s.outcome = 'finding')));
end $$;
revoke execute on function app.sec_status() from public;
grant execute on function app.sec_status() to dog_app;
reset role;

-- The random auditor's draw, as itself (its role owns this, so the database sees the auditor asking for its own key's
-- HMAC). The owner's timer step calls it.
grant create on schema app to dog_rt_random_auditor;
set local role dog_rt_random_auditor;
create function app.rt_random_auditor_draw(p_kind text, p_ref uuid, p_day date) returns integer
language sql stable security definer set search_path = pg_catalog as $$
  select app.route_sample_random_auditor(p_kind, p_ref, p_day)
$$;
revoke execute on function app.rt_random_auditor_draw(text, uuid, date) from public;
grant execute on function app.rt_random_auditor_draw(text, uuid, date) to dog_owner;
reset role;
revoke create on schema app from dog_rt_random_auditor;

-- ================= The CSO's full role: triage, escalation, routing =================
-- Run with the work role's rights, as 097's CSO functions are (the CSO's queue is the work role's).
grant create on schema app to dog_work;
set local role dog_work;

-- Triage: each item that came in gets a severity from who sent it and what was found, raised one step when two or more
-- components found something on the same item this week. Then, push-down only:
--   critical, or high          escalate to a person at once (an alert names it; a person decides);
--   a text item an agent found, not yet reproduced, with the pen tester ready
--                              reproduce in the sandbox first (it comes back to the CSO with the result);
--   otherwise                  the CSO's model decides, as 097 built (attack or exception to a person, investigate, closed).
-- A reproduced result is critical. Nothing here releases, clears or removes anything.
create function app.cso_triage() returns integer
language plpgsql security definer set search_path = pg_catalog as $$
declare c record; sev text; finders integer; top text; pen record; act text; n integer := 0; rank integer;
begin
  for c in select * from app.cso_items x where x.status = 'waiting' and x.severity is null order by x.created_at limit 100 for update skip locked loop
    select max(f.severity) into top from app.sec_findings f where f.item_kind = c.kind and f.item_ref = c.ref and f.created_at > now() - interval '7 days';
    select count(distinct f.component) into finders from app.sec_findings f where f.item_kind = c.kind and f.item_ref = c.ref and f.created_at > now() - interval '7 days';
    finders := finders + (select count(distinct y.from_component) from app.cso_items y
                           where y.kind = c.kind and y.ref = c.ref and y.created_at > now() - interval '7 days'
                             and y.from_component <> all (array['jev_exploit', 'media_review', 'random_auditor', 'pen_tester']));
    select * into pen from app.sec_pen_runs p where p.item_kind = c.kind and p.item_ref = c.ref order by p.created_at desc limit 1;
    sev := case
      when c.from_component = 'pen_tester' and c.decision = 'reproduced' then 'critical'
      when c.kind = 'sec_case' then coalesce((select x.severity from app.sec_cases x where x.id = c.ref), 'medium')
      when c.kind = 'route_alert' then 'high'
      when c.from_component = any (array['jev_exploit', 'media_review', 'random_auditor']) then coalesce(top, 'medium')
      when c.from_component = 'pen_tester' then coalesce(top, 'medium')
      else 'medium' end;
    -- Corroboration: two or more different components found something on this item (a reviewer and an agent, say).
    if finders >= 2 and sev <> 'critical' then
      sev := case sev when 'low' then 'medium' when 'medium' then 'high' else 'critical' end;
    end if;
    rank := case sev when 'critical' then 4 when 'high' then 3 when 'medium' then 2 else 1 end;
    act := null;
    if c.kind = any (array['submission', 'task', 'dispute', 'evidence', 'post']) and c.from_component <> 'pen_tester'
       and c.from_component = any (array['jev_exploit', 'random_auditor', 'classifier', 'exploit_researcher', 'penetration_tester'])
       and pen.id is null and app.sec_ready('pen_tester') and sev <> 'critical' then
      act := 'reproduce';
    elsif rank >= 3 and c.kind <> 'route_alert' then
      act := 'escalate';
    end if;
    update app.cso_items x set severity = sev,
           triage = jsonb_build_object('finders', finders, 'top_finding', top, 'pen', case when pen.id is null then null else pen.outcome end, 'action', coalesce(act, 'model'))
     where x.id = c.id;
    if act is not null then
      update app.cso_items x set status = 'decided', verdict = act, decided_at = now(),
             reason = case act when 'reproduce' then 'Triage: sent to the pen tester to reproduce in the sandbox.'
                               else 'Triage: ' || sev || ' severity, escalated to a person.' end
       where x.id = c.id;
      if coalesce((select x.wired from app.route_settings x where x.singleton), false) then
        perform app.rt_cso('send', jsonb_build_object('kind', c.kind, 'ref', c.ref,
          'to', case act when 'reproduce' then 'pen_tester' else 'human' end, 'decision', act));
      end if;
      if act = 'escalate' then
        perform app.notify(null, 'alert', 'The CSO escalated a ' || sev || ' ' || c.kind || ' (' || left(c.from_component, 40) || ')',
          'Triage: ' || sev || ' severity from the ' || c.from_component || ' (' || c.decision || ')'
            || case when pen.id is not null then '; the pen tester: ' || pen.outcome else '' end || '. It waits in the person''s inbox.',
          '/admin/review#person', 'route', c.ref, 'cso:escalate:' || c.id);
      end if;
    end if;
    n := n + 1;
  end loop;
  return n;
end $$;
revoke execute on function app.cso_triage() from public;

-- 097's claim, with triage between the intake and the model's claim (and each item's body filled for the new senders).
create or replace function app.cso_claim(p_n integer) returns table (id uuid, kind text, ref uuid, from_component text, decision text, body jsonb, model text)
language plpgsql security definer set search_path = pg_catalog as $$
declare s record; r record; rw boolean; t jsonb; k integer; today integer; spent bigint; waiting integer;
begin
  if app.actor_kind() <> all (array['anon', 'system']) then
    raise exception 'only the site''s timer runs the CSO' using errcode = '42501';
  end if;
  if p_n is null or p_n < 1 or p_n > 3 then raise exception 'bad claim' using errcode = '22023'; end if;
  -- 3k: while the CSO's model is off, takes nothing in (the tick moves what waits to the person's inbox).
  if not exists (select 1 from app.oversight_roles x where x.role = 'cso' and x.mode = 'on')
     or coalesce((select x.monthly_cap_cents = 0 from app.oversight_settings x where x.singleton), false) then return; end if;
  select x.wired into rw from app.route_settings x where x.singleton;
  if coalesce(rw, false) then
    t := app.rt_cso('take_all', jsonb_build_object('max', 50));
    insert into app.cso_items (kind, ref, pass_id, from_component, decision, body)
      select e ->> 'kind', (e ->> 'ref')::uuid, (e ->> 'pass')::uuid, e ->> 'from', e ->> 'decision',
             case when e ->> 'kind' = 'submission' then coalesce((
               select jsonb_build_object('title', tk.title, 'description', tk.description, 'note', x.note, 'link', x.artifact_url,
                        'files', (select f.files from app.tl_files f where f.number = x.pr_number))
                 from app.work_submissions x join app.work_tasks tk on tk.id = x.task_id where x.id = (e ->> 'ref')::uuid), '{}'::jsonb)
                  when e ->> 'kind' = 'sec_case' then coalesce((select jsonb_build_object('case', y.kind, 'source', y.source, 'severity', y.severity,
                        'summary', y.summary, 'detail', y.detail) from app.sec_cases y where y.id = (e ->> 'ref')::uuid), '{}'::jsonb)
                  else '{}'::jsonb end
             -- 102: what the security agents found on it (rules and plain descriptions, never the matched text).
             || coalesce((select jsonb_build_object('findings', jsonb_agg(jsonb_build_object('by', f.component, 'rule', f.rule, 'severity', f.severity, 'what', f.what)))
                            from app.sec_findings f where f.item_kind = e ->> 'kind' and f.item_ref = (e ->> 'ref')::uuid and f.created_at > now() - interval '7 days'
                           having count(*) > 0), '{}'::jsonb)
             || coalesce((select jsonb_build_object('pen_test', jsonb_build_object('outcome', p.outcome, 'variants', p.variants, 'past', p.bypassed))
                            from app.sec_pen_runs p where p.item_kind = e ->> 'kind' and p.item_ref = (e ->> 'ref')::uuid order by p.created_at desc limit 1), '{}'::jsonb)
        from jsonb_array_elements(coalesce(t -> 'taken', '[]'::jsonb)) e;
    t := app.rt_cso('inbox', '{}'::jsonb);
    insert into app.cso_items (kind, ref, from_component, decision, body)
      select 'route_alert', (e ->> 'id')::uuid, left(e ->> 'about', 63), 'lateral movement', jsonb_build_object('alert', e -> 'detail', 'about', e ->> 'about')
        from jsonb_array_elements(coalesce(t -> 'alerts', '[]'::jsonb)) e
       where e ->> 'kind' = 'lateral' and not exists (select 1 from app.cso_items c where c.kind = 'route_alert' and c.ref = (e ->> 'id')::uuid);
  end if;
  -- 102: triage before the model sees anything.
  perform app.cso_triage();
  select * into s from app.oversight_settings x where x.singleton;
  select * into r from app.oversight_roles x where x.role = 'cso' for update;
  if r.id is null or r.mode = 'off' or s.monthly_cap_cents = 0 then
    select count(*) into waiting from app.cso_items c where c.status = 'waiting';
    if waiting > 0 then
      perform app.notify(null, 'alert', 'Items wait for the CSO', waiting || ' items wait in the CSO''s queue, and its model role is off. They are kept; nothing is dropped.',
        '/admin/review', 'route', null, 'cso:off:' || to_char(now() at time zone 'UTC', 'YYYY-MM-DD'));
    end if;
    return;
  end if;
  select count(*) into today from app.oversight_calls c where c.role = 'cso' and c.created_at >= date_trunc('day', now() at time zone 'UTC') at time zone 'UTC';
  k := least(p_n, r.daily_call_cap - today);
  if s.monthly_cap_cents is not null then
    select coalesce(sum(c.centi_cents), 0) into spent from app.oversight_calls c where c.created_at >= date_trunc('month', now() at time zone 'UTC') at time zone 'UTC';
    k := least(k, ((s.monthly_cap_cents::bigint * 100 - spent) / r.call_price_centi_cents)::integer);
  end if;
  if k < 1 then return; end if;
  return query
    with picked as (
      select c.id from app.cso_items c
       where c.status = 'waiting' or (c.status = 'claimed' and c.claimed_at < now() - interval '5 minutes')
       order by c.created_at, c.id limit k for update skip locked),
    upd as (update app.cso_items c set status = 'claimed', claimed_at = now(), model = r.model from picked where c.id = picked.id returning c.*),
    booked as (insert into app.oversight_calls (role, submission_id, model, centi_cents, error)
               select 'cso', case when u.kind = 'submission' then u.ref end, r.model, r.call_price_centi_cents, 'pending' from upd u returning 1)
    select u.id, u.kind, u.ref, u.from_component, u.decision, u.body, r.model from upd u;
end $$;
reset role;
revoke create on schema app from dog_work;
