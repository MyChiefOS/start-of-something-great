-- 124: the agents act on Aaron's role files.
--
-- Aaron, Dec 21, 2026: "What MD file is the CSO using to act? The ones I provide put them on the hook and act and
-- lead?" and "I want the agents to know the story of Jesus and keep integrity top of mind. But I also want them to be
-- world class at their security functions."
--
-- Until now nothing loaded them. Four role files Aaron wrote sat on main (roles/), one of them a 226-line CSO charter
-- carrying his standing instruction to read the Story of Jesus on invocation before acting, and the CSO ran on seven
-- sentences written in oversight/roles.js. scripts/role-files.js now carries each role file's exact text and its
-- SHA-256 into oversight/rolefiles.js, and the CSO's system prompt is the role file.
--
-- That changes the CSO component's source, so its digest changes. This migration pins the new digest, as
-- db/README.md ("Pinning a component's digest") requires: until it is applied, a function deployed with the new code
-- is not isolated and the site keeps doing its step with alerts only.
--
-- The charter was also reconciled in the same change: it still carried "checks alert, never lock out" (Oct 23, 2026),
-- which Aaron replaced on Dec 19 ("the system should respond to threats"). Loading it unreconciled would have
-- instructed the CSO that it may never block, undoing the Dec 19 decision. The superseded line stays on the record in
-- the charter and in harness/FACTS.md.

reset role;
set local role dog_owner;
-- pins:begin (written by scripts/function-digests.js from db/component-digests.json; do not edit)
insert into app.route_fn_expected (component, digest) values
  ('audit_copy', 'a9849992c9783306e6b4702596648e96d138258e26d1b16dc2125b5265722e39'),
  ('classifier', '0cc7b11ca04a03eeb8731d5b276593d9fd6e5b87c97b4f20881dfb13cb9c7774'),
  ('cso', '3c6ae15cd4bf9f461ae392a50ad37084cc7b74adb6de0ec7df174225fad6a2dc'),
  ('exploit_researcher', '72178c75de038f57cbeace856795d2de1b135b7840e97d9c2040cc8233bf5fdd'),
  ('penetration_tester', '32b3fed3e8c7ba82a1d88c898c11536d7f61e098f00cb5cea818244411aa9ff1'),
  ('quality_assurance', 'bbbfadd1eb09946e5d4b786600018fd95a7f6ea685bfc825efc0f1855cc4ac9a'),
  ('second_look', '54cc651ff4a5d473178b6ee36dea2f9ab235f62d0c2f14c4eabb2e825fcbeb81'),
  ('solution_architect', '226d0401c7c3e92df941309afc3003238d88131ef0594e29848471234de6d322'),
  ('third_look', '02c31e72bbd20722ce51ff3680649f78370dfcee2f4982e842091d8da303895a')
on conflict (component) do update set digest = excluded.digest, set_at = now();
-- pins:end
reset role;
