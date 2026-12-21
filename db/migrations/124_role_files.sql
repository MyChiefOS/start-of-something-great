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
  ('classifier', 'b29aeae58385ffa659ae96dc6550f9f5955af153725204d0533cbb14b447519e'),
  ('cso', 'd33404e778fe4ff226f3197eac2bc4188080abcc539858b29f02778f0d0a2b8d'),
  ('exploit_researcher', 'e190b59bb8042cb9efd820a31bfcd6099edbce802d3c6eb147e242eedf674ba3'),
  ('penetration_tester', 'bb87fc1687915d8c4dc147268c8a85f4acba2e90b517d29f9cc63fb466a50a0c'),
  ('quality_assurance', '94bc26b9126ef27fe0fd179ddc162ee05a7ad0649e1c265ed9b7f3178362d75d'),
  ('second_look', '30dc54606ee23451d32ed89b713f5c9981005f51d0ea34daf2e517bbe9f3018a'),
  ('solution_architect', '9a5548c63ed3f765d1f538d692523f864de4d5fe715430f5feee633f125ba60b'),
  ('third_look', 'e3494ec8b0da3d0f1a3509ee8b00183786630246d217f5913952e57b6da761c9')
on conflict (component) do update set digest = excluded.digest, set_at = now();
-- pins:end
reset role;
