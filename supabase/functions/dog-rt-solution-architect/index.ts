// dog-rt-solution-architect (H0b, migration 105): the "solution_architect" layer-pass component as its own Edge Function, acting as its own database role
// (../_shared/rt-component.mjs says how). Its component is fixed here, never read from a request. It accepts only a
// function of our own Vercel project, proved by Vercel's identity token, and checks that itself, so it is deployed
// with Supabase's own JWT check off (supabase/config.toml), like dog-keys. Every answer carries x-source-digest. It
// logs nothing.
import postgres from "npm:postgres@3.4.9";
import { Refused, verify } from "../_shared/vercel-oidc.mjs";
import { checksFor, target } from "../dog-keys/target.mjs";
import { handle } from "../_shared/rt-component.mjs";
import { SOURCE_DIGEST } from "./source-digest.mjs";
import { install, offList, settingHost } from "../_shared/outbound.mjs";

// Guardrails round 2: the hosts this function sends requests to (../_shared/outbound.mjs; alerts only).
install("dog-rt-solution-architect", ["oidc.vercel.com", "ai-gateway.vercel.sh", settingHost(Deno.env.get("MODEL_BACKUP_URL"))]);

const COMPONENT = "solution_architect";
const checks = checksFor(target(Deno.env.get("SUPABASE_URL")), { verify, read: async () => ({}) });
const reply = (status: number, body: unknown) => Response.json(body, { status, headers: { "Cache-Control": "no-store", "x-source-digest": SOURCE_DIGEST, "x-outbound-off-list": String(offList()) } });

Deno.serve(async (req) => {
  if (Number(req.headers.get("content-length") || "0") > 1024) return reply(413, { ok: false, error: "request too large" });
  const token = (req.headers.get("authorization") || "").replace(/^Bearer /, "");
  let sql: ReturnType<typeof postgres> | null = null;
  try {
    const out = await handle(COMPONENT, { method: req.method, token }, {
      verify: (t: string) => checks.verify(t),
      Refused,
      db: () => (sql ??= postgres(Deno.env.get("SUPABASE_DB_URL")!, { max: 1, prepare: false, idle_timeout: 5, onnotice: () => {} })),
    });
    return reply(out.status, out.body);
  } catch (e) {
    return reply(500, { ok: false, error: "dog-rt-solution-architect failed (" + String((e as { code?: string; name?: string }).code || (e as Error).name || "error").slice(0, 32) + ")" });
  } finally {
    if (sql) await (sql as ReturnType<typeof postgres>).end({ timeout: 5 });
  }
});
