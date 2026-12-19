-- 111 Re-pins the components' digests after the backup model call asks OpenRouter not to keep or train on what we
-- send (Aaron, Dec 19: the backup AI provider is OpenRouter). oversight/retry.js is shared with every dog-rt-*
-- function, so their digests change; until this applies, a function deployed with the new code isn't isolated and
-- the site keeps doing its step (db/README, "Pinning a component's digest").

reset role;
set local role dog_owner;
-- pins:begin (written by scripts/function-digests.js from db/component-digests.json; do not edit)
insert into app.route_fn_expected (component, digest) values
  ('audit_copy', 'a9849992c9783306e6b4702596648e96d138258e26d1b16dc2125b5265722e39'),
  ('classifier', '896e992f388230cdb9cb7d4717e71cfe97d8ffe1b69f933a088aa312f921ce24'),
  ('cso', 'b41ae477a135c67ab1402efac1df498faa723660f9b79fc7e1532fc839c7b1b9'),
  ('exploit_researcher', 'c460b71ce520dc3f16be7cfdadba92f43f1e030ed50e05a443fd2c4d73f2ec77'),
  ('penetration_tester', '79cee3ede955d0f26b1f4dff5f95b531666ad2309b763da4be01abd7ae02b2fa'),
  ('quality_assurance', '211ffceba672d31f68ba89d1423013ce0377973fc05930e660a91f14447fec7f'),
  ('second_look', '8c51aa3ba2ab7b74a43cd62037645bbcc07fd882b15a01399d5522eda30bbbf5'),
  ('solution_architect', '87fb2649c9511e3fd2a44a8a722d5470733471a90f109be52a201282b3aacd77'),
  ('third_look', 'c5f28f4d3f18e197bfa5bea08d71ce4332f1acb325373ca888523d9f04996c5e')
on conflict (component) do update set digest = excluded.digest, set_at = now();
-- pins:end
reset role;
