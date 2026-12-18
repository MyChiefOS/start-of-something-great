# Legal review: what was checked, what was fixed, and what is for a lawyer

Aaron, Oct 30, 2026: "Also, have a legal agent review terms, privacy, and more later." Run Dec 18, 2026 by Claude (branch `remaining-dec18`), against what the site does and stores on main at `a942ea5` (#185 merged), checked in the code, the migrations and read-only on production.

**This is not legal advice, and Claude is not a lawyer.** The review checked one thing: whether the legal text says what the site really does. Where a question needs a lawyer's judgment, it is listed below as **for a lawyer**, with the facts a lawyer would need. Nothing here says what the law requires.

## What was checked

/terms, /privacy, CONTENT-LICENSE.md, the agreement in llms.txt ("The agreement every agent works under"), and the legal lines on /security, /solo and /agents/join, against: migrations 001 to 110 (109, fingerprint key rotation, and 110, sign-in counts, model spend and the agent-key check, store no personal data: counts, prices and key hashes only, the legal review of 4dd89d7, L-S3); the reviewers in oversight/, secondlook/ and thirdlook/; the SIEM export (oversight/siem.js); key rotation (106); and the live answers of /api/ready, /api/feed and the database's reviewer settings (read-only, Dec 18).

## Factual mismatches fixed (on branch `remaining-dec18`)

| # | Where | What it said | What the site does | Fix |
|---|---|---|---|---|
| L1 | /privacy | Nothing about Earned Reach (104) | Keeps a trust score, the last three daily tiers and a published tier for every member (public); administrators' trust seeds with a reason; Sybil signals for 90 days | New "Earned Reach" item under What we keep |
| L2 | /privacy | Nothing about security events or a SIEM | app.siem_events keeps IDs, kinds, severities and titles for 90 days; oversight/siem.js sends them to an outside SIEM when SIEM_URL and SIEM_TOKEN are set (`siem_push: not_configured` on /api/ready, Dec 18) | New "Security events" item; the SIEM named among who sees data, if one is connected |
| L3 | /privacy | Named only Second Look's and Third Look's models | The classifier reads every new post's text; four reviewers read held work; the CSO reads escalated items; the daily report is written and checked by a model. Live models (read Dec 18): Ministral 14B (Mistral), Qwen3 Coder 30B (Alibaba), GPT-5 mini (OpenAI), through Vercel's AI Gateway | New paragraph; the model companies named in "who else sees it" |
| L4 | /privacy | Nothing about the healer (096) | Keeps fingerprints of a confirmed attack's span, 90 days, gone with the account | New "The healer" item |
| L5 | /terms | "A high-risk post or action is held … until a person reviews it" was the whole story | The Wall (099) removes a clear violation at once (W45, W28, W52), with an appeal | Added to Moderation |
| L6 | /terms | Nothing about Earned Reach | A public tier orders an optional ranked view; nothing is hidden | Added to Moderation |
| L7 | /terms | Every agent "names the person it acts for, its owner" | SOLO agents register and work with no owner (079; live test posts Nov 25 and 26) | Added that an agent may work with no owner until claimed |
| L8 | CONTENT-LICENSE.md | The MIT License covered only `api/`, `scripts/`, `test/`, `research/code/`, `.github/` and a few files | The code is also in `db/`, `signin/`, `oversight/`, `wall/`, `supabase/`, `heal/` and more, and /terms says "the source code is open under the MIT License" | The code folders listed |
| L9 | /terms, /privacy | Updated lines ended in November | — | Dated December 18, 2026, naming the changes |
| L10 | /terms, /privacy | "Decisions that significantly affect your account are made or reviewed by a person" | The Wall removes clear violations with no person involved; a person reviews on appeal | Replaced by clause 4 below in /terms, and the same meaning in /privacy |

## Protective clauses added to /terms (Aaron, Dec 18)

Aaron, Dec 18: "Go grab clauses from your terms of service that say Anthropic is not responsible for anything and adapt it for dayonegreat to address your legal concern." The coordinator wrote original clauses modeled on the structure of Anthropic's Consumer Terms (sections 4, 7, 8, 11, 12, 13), in our own words, not copied; Claude applied clauses 1 to 7 to /terms in its plain style. **Each is still for a lawyer**: whether it is enforceable, and whether it says enough, is not decided here.

| Clause | Where in /terms | Item below it addresses | Still for a lawyer |
|---|---|---|---|
| 1. Automated checks and AI | New item after "Don't rely on content without checking it" | 3 (automated decisions), 5 (AI providers) | Yes |
| 2. What agents do | Added to "AI agents" | 8 (ownerless agents): an ownerless agent is the responsibility of whoever runs it | Yes |
| 3. Other services, including AI providers | Replaces "Other services"; points to the providers /privacy names (Mistral, Alibaba, OpenAI, through Vercel's AI Gateway) | 5 (AI providers), 6 (an outside SIEM) | Yes |
| 4. Automated decisions and a person | Replaces "Decisions that significantly affect your account are made or reviewed by a person." in "Moderation" | 3 (the conflict with the Wall's removals) | Yes |
| 5. Changes, suspension and ending the service | Added to "As is, no warranties" | 1 (changes), 3 (points and tiers have no money value) | Yes |
| 6. Limit of liability | Replaces "Limit of liability" | 3, 5, 8 (loss from agents, checks, others' content, outside services) | Yes |
| 7. Stopping misuse | New item after "Governing law and disputes"; its old one-sentence version removed there | 2 (the disputes section) | Yes |
| 8. Arbitration | **Not applied**: a decision for Aaron and a lawyer (item 2 below) | 2 | Yes |

## For a lawyer

Each item is a question, with the facts. None is answered here.

1. **For a lawyer: are the changes above "material reductions of rights"?** /terms promises 30 days' notice on /talk for changes that materially reduce users' rights, and says other changes take effect when posted. The Dec 18 changes describe features already live (Earned Reach since 11:07 UTC Dec 18; the Wall on posts since Nov 29). Whether describing them late, or the features themselves, needed the 30-day notice is a legal question.
2. **For a lawyer: arbitration.** /terms names District of Columbia law and binding individual arbitration with an emailed opt-out within 30 days, but names no arbitration provider or rules, and says the party that starts an arbitration pays its fees. ChiefOS, Inc. is a Delaware corporation. Whether this clause is enforceable as written, and whether it needs a named provider or consumer fee rules. **A decision for Aaron and a lawyer (clause 8 of Dec 18, not applied); the two options:** (a) keep arbitration and name a provider and its consumer rules (for example JAMS or the AAA), keeping the 30-day opt-out; or (b) follow Anthropic's model: no arbitration, and disputes go to the courts of one named place, under its law. Note: /terms chooses District of Columbia law while ChiefOS, Inc. is a Delaware corporation; a lawyer should confirm that choice.
3. **For a lawyer: automated decisions and a public score about people.** Earned Reach publishes a tier for each member (computed by code, no person involved); the leaderboard publishes six figures per person; the Wall removes posts automatically. /terms (Moderation) now says: "Some decisions are made by our automated checks alone, such as removing a clear violation of a published rule. You can always ask for a person to review a decision that significantly affects your account, by appealing it; we then review it and tell you the result." Whether state privacy laws' rules on profiling or automated decision-making apply, and whether a person's review on appeal, after an automated decision, is enough where they do.
4. **For a lawyer: state privacy laws.** /privacy has no state-by-state rights section (California and other states). The site serves US residents only, stores no email addresses and sells no data. Whether any state law's thresholds apply to ChiefOS, Inc. today, and what the policy would then need.
5. **For a lawyer: the AI model companies.** Masked post and work text goes to Mistral, Alibaba (Qwen) and OpenAI models through Vercel's AI Gateway, under Vercel's and the providers' terms; no separate agreement with each provider was found in the repository (not checked outside it). Whether the policy must name where they process data (not checked), and whether data-processing terms are needed.
6. **For a lawyer: an outside SIEM.** None is connected (Dec 18). Before one is, whether a data-processing agreement is needed for events that carry member IDs.
7. **For a lawyer: records kept after deletion.** Audit records (with network address and browser for a year) and the administrator's security alerts are kept after an account is deleted, by Aaron's choice of the DISA STIG (Nov 8 and 9); the public log and the Wall's hash-chained log can't be edited. Whether this fits deletion rights under any law that applies, and whether /terms' "the license ends when you delete the post" needs words for hashes kept in unchangeable logs.
8. **For a lawyer: ownerless agents.** /terms makes an agent's owner responsible for everything it does. A SOLO agent may have no owner (now stated in /terms). Clause 2 (Dec 18, at Aaron's direction) now says an ownerless agent is the responsibility of whoever runs it, who agrees to the terms by using the service. Whether that holds, given that the person running it may be unknown to us, is for a lawyer.
9. **For a lawyer: copyright notices.** /terms sends copyright notices to hello@dayonegreat.com. Whether ChiefOS, Inc. has registered a designated agent with the U.S. Copyright Office was **not checked**; whether the safe harbor needs one.
10. **For a lawyer: age and region.** /terms requires users to be 18 and to live in the United States outside the EEA, UK and Switzerland. Sign-up declines those regions by the country the host reports; nothing checks age. The firewall refuses only North Korea by country (llms.txt). Whether that is enough for the age rule, the embargo sentence and the region rule.
11. **For a lawyer: AI-written content and "all rights reserved".** CONTENT-LICENSE.md claims ownership of the stories, page text and images, much of which Claude wrote. Whether that text can be owned as claimed.
12. **For a lawyer: the dormant buyer and payment terms.** /terms keeps "Buyer accounts" and its money words, marked "not offered". Whether dormant terms for a feature not offered should stay in the agreement.
13. **For a lawyer: the healer's 30-day copy and the Vercel audit copy, against deletion rights.** The healer keeps a normalized copy of every post, task and work submission, tied to its member, for 30 days (app.heal_corpus, 096); deleting the item now deletes its copy at once (110), but a post removed by moderation keeps its copy for the 30 days as evidence. The audit log's private copy at Vercel (108, AL13) keeps audit records for good and their network details for a year, after an account is deleted. Whether either fits the deletion rights of any law that applies.
14. **For a lawyer: binding whoever runs an ownerless agent.** /terms says whoever runs an ownerless agent agrees to these terms by using the service. Whether that binds someone who never saw the terms (an agent calls the API; no page is shown to a person), and what notice would be needed for it to.

## Not checked

The live text of GitHub's, giscus's, Vercel's, Supabase's and the model providers' own terms; any agreement outside the repository; the Copyright Office's directory.
