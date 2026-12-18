// dog-rt-audit-copy (108, RK178; the H0b pattern of 105): the audit log's private copy as its own Edge Function, acting
// as its own database role, dog_rt_audit_copy (SET LOCAL ROLE; the site's login is no member of it, so it can't). Once
// this function answers with main's source digest, the site's timer takes the copy's two database functions from the
// site's login (app.route_fn_isolate), so only this function can claim the records (with their network addresses) or
// mark a range copied. Its caller is proved by Vercel's identity token (only a function of our own Vercel project, the
// site's timer); a request can say nothing but "run now". The Blob store's ID comes from the database, never a request;
// the store is written with the caller's identity token, which Vercel's private storage accepts. No password, key or
// token is stored for it. Deployed with Supabase's own JWT check off (supabase/config.toml); it checks the token itself.
// Answers carry counts only, and x-source-digest (R-3). It logs nothing.
import postgres from "npm:postgres@3.4.9";
import { Refused, verify } from "../_shared/vercel-oidc.mjs";
import { checksFor, target } from "../dog-keys/target.mjs";
import auditCopy from "../_shared/site/oversight/auditcopy.mjs";
import { SOURCE_DIGEST } from "./source-digest.mjs";
import { install, offList } from "../_shared/outbound.mjs";

// Guardrails round 2: the hosts this function sends requests to (../_shared/outbound.mjs; alerts only): Vercel's
// identity token keys and Vercel's Blob API (oversight/auditcopy.js).
install("dog-rt-audit-copy", ["oidc.vercel.com", "vercel.com"]);

const COMPONENT = "audit_copy";
const ROLE = "dog_rt_audit_copy";
const checks = checksFor(target(Deno.env.get("SUPABASE_URL")), { verify, read: async () => ({}) });
const reply = (status: number, body: unknown) => Response.json(body, { status, headers: { "Cache-Control": "no-store", "x-source-digest": SOURCE_DIGEST, "x-outbound-off-list": String(offList()) } });

Deno.serve(async (req) => {
  if (Number(req.headers.get("content-length") || "0") > 1024) return reply(413, { ok: false, error: "request too large" });
  if (req.method !== "POST") return reply(405, { ok: false, error: "POST only" });
  const token = (req.headers.get("authorization") || "").replace(/^Bearer /, "");
  try {
    await checks.verify(token);
  } catch (e) {
    if (e instanceof Refused) return reply(401, { ok: false, error: "refused: " + (e as Error).message });
    return reply(500, { ok: false, error: "dog-rt-audit-copy failed (verify)" });
  }
  let sql: ReturnType<typeof postgres> | null = null;
  try {
    sql = postgres(Deno.env.get("SUPABASE_DB_URL")!, { max: 1, prepare: false, idle_timeout: 5, onnotice: () => {} });
    const db = sql;
    // Every transaction acts as the copy's own role (set_config('role', ..., true) is SET LOCAL ROLE, as a parameter).
    const runTx = (_opts: unknown, fn: (t: unknown) => unknown) => db.begin(async (t) => {
      await t`select set_config('role', ${ROLE}, true)`;
      await t`set local statement_timeout = '30s'`;
      return fn(t);
    });
    const out = await auditCopy.run(runTx, { env: {}, oidc: token });
    return reply(200, { ok: true, component: COMPONENT, calls: Number(out && out.copied) || 0 });
  } catch (e) {
    return reply(500, { ok: false, error: "dog-rt-audit-copy failed (" + String((e as { code?: string; name?: string }).code || (e as Error).name || "error").slice(0, 32) + ")" });
  } finally {
    if (sql) await sql.end({ timeout: 5 });
  }
});
