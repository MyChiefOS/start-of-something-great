// The JEVs gate (USE-CASES.md row 16): JEVs wrapped around the database. It accepts one caller, the "JEVs" workflow
// (.github/workflows/jevs.yml) running on main, proved by a GitHub identity token, and only for the GitHub events
// that workflow handles. It scores the event in one transaction as dog_jevs and answers with the decision, which the
// workflow carries out on GitHub (a reply to /agent commands, an alert, and in enforce mode hiding a post). When the
// ban list changes on main, the same workflow sends the list and the gate carries it to the site (060).
// Deployed from the merged commit with Supabase's own JWT check off (supabase/config.toml), like dog-migrate.
// Only dog_jevs has grants or row-level security policies on the gh_* tables (016_github_jevs.sql), so nothing else,
// the site's own login included (dog_web, which holds only dog_app; harness/PLAN.md fix 5), can write them.
import postgres from "npm:postgres@3.4.9";
import { Refused, verify } from "../_shared/github-oidc.mjs";
import { tokenUsed } from "../dog-migrate/core.mjs";
import { BadEvent, handle } from "./gate.mjs";
import { SOURCE_DIGEST } from "./source-digest.mjs";
import { install, offList } from "../_shared/outbound.mjs";

// Guardrails round 2: the hosts this function sends requests to (../_shared/outbound.mjs; alerts only).
install("jevs", ["token.actions.githubusercontent.com"]);

const AUDIENCE = "https://nksagchwpyljvjiwolmp.supabase.co/functions/v1/jevs";
// GitHub allows 65,536 characters; in JSON, writing outside Latin script can take up to 6 bytes a character.
const MAX_REQUEST = 400_000;
const KEY_NAMES = ["dog_fingerprint_key_1", "dog_fingerprint_key_2", "dog_fingerprint_key_3", "dog_fingerprint_key_4", "dog_fingerprint_key_5"];
// x-source-digest on every answer (R-3): the SHA-256 digest of this function's source files on the commit it was
// deployed from (./source-digest.mjs), read by the daily watch (.github/workflows/watch.yml).
const reply = (status: number, body: unknown) => Response.json(body, { status, headers: { "x-source-digest": SOURCE_DIGEST, "x-outbound-off-list": String(offList()) } });

// The fingerprint keys from Supabase Vault (dog_fingerprint_key_1 to _5), never logged or returned. 109: read again when
// a minute old, so a key added by a rotation (keyops.fingerprint_key_rotate) reaches this instance within a minute,
// before the site's (the key broker's answer, at most 10 minutes old): a code the site hashes with a new key is always
// one the gate can claim.
const KEYS_MAX_AGE_MS = 60_000;
let hashKeys: { version: number; key: string }[] | null = null;
let keysAt = 0;

Deno.serve(async (req) => {
  if (req.method !== "POST") return reply(405, { ok: false, error: "POST only" });
  if (Number(req.headers.get("content-length") || "0") > MAX_REQUEST) return reply(413, { ok: false, error: "request too large" });
  const sql = postgres(Deno.env.get("SUPABASE_DB_URL")!, { max: 1, prepare: false, idle_timeout: 5, onnotice: () => {} });
  try {
    let claims: { event_name?: string };
    try {
      claims = await verify((req.headers.get("authorization") || "").replace(/^Bearer /, ""), {
        audience: AUDIENCE,
        workflow: ".github/workflows/jevs.yml",
        // "push" is the ban list changing on main (060): jevs.yml's bans job, which sends only the list.
        events: ["discussion", "discussion_comment", "push"],
        seen: (jti: string) => tokenUsed(sql, jti),
      });
    } catch (e) {
      if (e instanceof Refused) return reply(401, { ok: false, error: "refused: " + e.message });
      throw e;
    }
    const text = await req.text();
    if (text.length > MAX_REQUEST) return reply(413, { ok: false, error: "request too large" });
    let ev;
    try { ev = JSON.parse(text); } catch { return reply(400, { ok: false, error: "body must be JSON" }); }
    // The ban list is sent only by the run a change to it on main starts, and that run sends nothing else (060).
    if ((ev && ev.event === "bans") !== (claims.event_name === "push")) return reply(400, { ok: false, error: "bad event: event" });
    if (!hashKeys || Date.now() - keysAt > KEYS_MAX_AGE_MS) {
      const rows = await sql`select name, decrypted_secret as k from vault.decrypted_secrets where name = any(${KEY_NAMES})`;
      const found = rows.filter((r: { k?: string }) => typeof r.k === "string" && r.k.length >= 32)
        .map((r: { name: string; k: string }) => ({ version: Number(r.name.slice(-1)), key: r.k }))
        .sort((a: { version: number }, b: { version: number }) => b.version - a.version);
      if (!found.some((k: { version: number }) => k.version === 1)) throw new Error("hash key missing from Vault");
      hashKeys = found;
      keysAt = Date.now();
    }
    return reply(200, await handle(sql, ev, { keys: hashKeys! }));
  } catch (e) {
    if (e instanceof BadEvent) return reply(400, { ok: false, error: "bad event: " + e.message });
    // Only the error's kind, never its text: it could carry post content.
    return reply(500, { ok: false, error: "JEVs failed (" + String((e as { code?: string; name?: string }).code || (e as Error).name || "error").slice(0, 32) + ")" });
  } finally {
    await sql.end({ timeout: 5 });
  }
});
