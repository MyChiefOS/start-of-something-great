-- 098 The CSO's model on. 097 built the CSO route with its model off; that was Claude's default, not Aaron's decision.
--   Aaron, Nov 26 (with passcode 3213): "pay-as-you-go for every paid part with monthly cap blockers removed". The CSO
--   is a paid part, so it runs like the other reviewers: on, on Ministral 14B (a model the team's AI Gateway serves on
--   its current tier, 091), with 097's daily call cap of 200 kept as the brake on a runaway loop (at 10 centi-cents a
--   call, at most about $0.20 a day). While it is on and under its cap, findings and lateral-movement alerts go to the
--   CSO; when it is off or over its cap, 097's fallback sends them to a person.

reset role;
alter table app.oversight_roles disable row level security;
update app.oversight_roles set mode = 'on' where role = 'cso';
alter table app.oversight_roles enable row level security;
