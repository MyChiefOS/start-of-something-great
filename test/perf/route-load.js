// H0 (097, review finding 5): a burst on the layer passes, to size the route log's one lock (RISKS.md RK168).
// 1,000 announce-and-accept pairs (edge to the Wall), then 200 refusals, sent by 10 connections at once, on a fresh
// throwaway database. Prints the total and the per-call times (median, 95th percentile, worst) and the chain check.
//   TEST_DATABASE_URL=postgres://... node test/perf/route-load.js
'use strict';
const crypto = require('crypto');
const postgres = require('postgres');
const { migrate } = require('../../scripts/migrate');

const N = 1000, REFUSALS = 200, WORKERS = 10;
const pct = (xs, p) => xs.slice().sort((a, b) => a - b)[Math.min(xs.length - 1, Math.floor(xs.length * p))];

async function main() {
  const base = process.env.TEST_DATABASE_URL;
  if (!base) throw new Error('TEST_DATABASE_URL is not set');
  const name = 'dog_routeload_' + crypto.randomBytes(4).toString('hex');
  const server = postgres(base, { max: 1, onnotice: () => {} });
  await server.unsafe('create database ' + name);
  const u = new URL(base); u.pathname = '/' + name;
  const su = postgres(u.toString(), { max: WORKERS + 1, onnotice: () => {} });
  try {
    await migrate(su);
    const as = (role, f) => su.begin(async (t) => { await t.unsafe('set local role ' + role); return f(t); });
    const pair = [], refuse = [];
    const t0 = Date.now();
    let next = 0;
    await Promise.all(Array.from({ length: WORKERS }, async () => {
      while (next < N) {
        next++;
        const ref = crypto.randomUUID(), h = crypto.createHash('sha256').update(ref).digest('hex');
        const s = process.hrtime.bigint();
        const [a] = await as('dog_rt_edge', (t) => t`select app.route_announce('test', ${ref}::uuid, ${h}, 'wall', 'submitted') as r`);
        const [b] = await as('dog_rt_wall', (t) => t`select app.route_accept(${a.r.pass}::uuid, ${h}) as r`);
        if (!a.r.ok || !b.r.ok) throw new Error('a pass failed: ' + JSON.stringify([a.r, b.r]));
        pair.push(Number(process.hrtime.bigint() - s) / 1e6);
      }
    }));
    const tPairs = Date.now() - t0;
    let k = 0;
    const t1 = Date.now();
    await Promise.all(Array.from({ length: WORKERS }, async () => {
      while (k < REFUSALS) {
        k++;
        const s = process.hrtime.bigint();
        const [r] = await as('dog_rt_third_look', (t) => t`select app.route_accept(${crypto.randomUUID()}::uuid, ${'0'.repeat(64)}) as r`);
        if (r.r.ok) throw new Error('a refusal passed');
        refuse.push(Number(process.hrtime.bigint() - s) / 1e6);
      }
    }));
    const tRefusals = Date.now() - t1;
    const [{ n }] = await su`select count(*)::int as n from app.route_log`;
    const [{ ok }] = await su.begin(async (t) => { await t`set local role dog_owner`; return t`select app.route_chain_ok() as ok`; });
    const ms = (xs) => 'median ' + pct(xs, 0.5).toFixed(1) + ' ms, p95 ' + pct(xs, 0.95).toFixed(1) + ' ms, worst ' + Math.max(...xs).toFixed(1) + ' ms';
    console.log(`${N} announce+accept pairs, ${WORKERS} connections: ${tPairs} ms in all (${(N / tPairs * 1000).toFixed(0)} pairs/s); per pair ${ms(pair)}`);
    console.log(`${REFUSALS} refusals: ${tRefusals} ms in all; per refusal ${ms(refuse)}`);
    console.log(`route_log entries: ${n}; chain unbroken: ${ok}`);
  } finally {
    await su.end();
    await server.unsafe(`drop database if exists ${name} with (force)`);
    await server.end();
  }
}
main().catch((e) => { console.error(e); process.exit(1); });
