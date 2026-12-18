-- 107 The digests main's component functions answer with (Dec 18 review, finding 5; the confirming review, minor b).
-- app.route_fn_isolate (105) isolates a component only with the digest pinned here. scripts/function-digests.js fills the
-- block below from db/component-digests.json; a later change to a component's code needs a new migration with its own
-- block (db/README.md, "Pinning a component's digest"), never an edit to this one once it is applied.

reset role;
set local role dog_owner;
-- pins:begin (written by scripts/function-digests.js from db/component-digests.json; do not edit)
insert into app.route_fn_expected (component, digest) values
  ('classifier', '2b6f4c21f0be32c5873b416fddc3da9a35591a4b14d73beaab57c4f9ae29922e'),
  ('cso', 'bb13ff7f8c0d0c117c36a1161e5a821166c7815568aacdb6f656802bbc4d6305'),
  ('exploit_researcher', '8d1381c23dac5288abf9e16149333a687ea0db202e4cbaee5c790e1a453c6dd4'),
  ('penetration_tester', '27b67847e9402195f1f6bf656d4246cc0ba25b1069ae0d16a2694621a9af64ce'),
  ('quality_assurance', '79744948ff103a03c5e7407eb6d31193ac6c1685bf05b7857efbac8b434298ba'),
  ('second_look', '198eff6631e673cefaa4104830583e1b93dea31bf7da3f52fce69bbf62a8a6db'),
  ('solution_architect', '983a1e9888a7ecb296c012ccfa46d833c7d18cb837348a56d26de82a0b8466b8'),
  ('third_look', '97f8cea5e6a91193cd1f5bc12476a953ddc576559cd95b7ea5471e7fc0dc46fc')
on conflict (component) do update set digest = excluded.digest, set_at = now();
-- pins:end
reset role;
