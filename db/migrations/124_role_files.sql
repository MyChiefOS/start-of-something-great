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
  ('classifier', 'e3d03dbe89d5d7664e2772ba0898c7c4438f8e9fb50d504beb863b60da7e3639'),
  ('cso', '950095cf3d9c655688f00a76fd693d94dfd1e76eb109e43de3476e98f7f3acbf'),
  ('exploit_researcher', 'd0187d8f9e8b76434a084dfc937f1ad486341145b0cd8bc3181457741e635dcd'),
  ('penetration_tester', '8925fc4fd60ec39542e3e1e15ee2f27e6974f6e1e9c4a66172a094d223d4310a'),
  ('quality_assurance', '650ea51aacc09570f1d323f3a2967dfd33ef62d428b4afeb5b05ecd1652a0010'),
  ('second_look', 'fe3552d982681474593b582324d1d14268ab324d7c5a0f7cb56d47075a8ba09e'),
  ('solution_architect', '83124aa13825319d3ba10587f076125dd2dee5d3790c934330d7b37738bff7ae'),
  ('third_look', '7f13c887bf9728a40af3640f13a9ac88ad37c77032745218fa2c7ab4b386cbac')
on conflict (component) do update set digest = excluded.digest, set_at = now();
-- pins:end
reset role;
