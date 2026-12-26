/* A stand-in workspace: enrollment, managed policy, events, policy API. */
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { existsSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { CLI, stdio, text, tmp } from "./util.ts";

const W = { policy: { version: 1, tools: { deny: ["echo"] } } as any, version: 3, status: 200, events: [] as any[], decision: "block" };
const srv = createServer((q, r) => { let b = ""; q.on("data", c => b += c); q.on("end", () => {
  const j = (s: number, x: unknown) => { r.writeHead(s, { "Content-Type": "application/json" }); r.end(JSON.stringify(x)); }, a = q.headers.authorization, x = b ? JSON.parse(b) : null;
  if (q.url === "/enroll") return x.token === "lge_good" ? j(200, { key: "lg_k", org: "Acme" }) : j(401, { message: "That token is not valid." });
  if (q.url === "/check") return a === "Bearer lq_k" ? j(200, { decision: W.decision, reasons: [{ message: "Because." }] }) : j(401, {});
  if (W.status !== 200) return j(W.status, {}); if (a !== "Bearer lg_k") return j(401, { message: "revoked" });
  if (q.url === "/policy") return j(200, { version: W.version, policy: W.policy }); if (q.url === "/events") { W.events.push(x); return j(200, { policy_version: W.version }); } j(404, {});
}); });
await new Promise<void>(k => srv.listen(0, "127.0.0.1", k)); srv.unref(); const api = "http://127.0.0.1:" + (srv.address() as any).port, env = { LITMIQ_GUARD_API: api, LITMIQ_POLICY_API: api + "/check" };
const cli = (dir: string, ...a: string[]) => new Promise<{ code: number; out: string }>(ok => { const p = spawn("node", [CLI, ...a], { env: { ...process.env, ...env, LITMIQ_GUARD_HOME: dir } }); let out = ""; p.stdout.on("data", c => out += c); p.stderr.on("data", c => out += c); p.on("close", code => ok({ code: code!, out })); });
const sleep = (n: number) => new Promise(r => setTimeout(r, n));

test("workspace: enroll, follow its policy, report without content", { timeout: 60000 }, async () => {
  const dir = tmp(); assert.equal((await cli(dir, "enroll", "bad")).code, 1); assert.match((await cli(dir, "enroll", "lge_good", "--name", "laptop")).out, /Linked as laptop/); assert.equal(statSync(join(dir, "credentials.json")).mode & 0o777, 0o600);
  const x = await stdio("tools: { deny: ['read_file'] }", { dir, env }); assert.ok((await x.call("echo", { text: "PRIVATE-ARG" })).isError); assert.ok(!(await x.call("read_file", { path: "PRIVATE-PATH" })).isError); await sleep(300); await x.c.close(); await sleep(800);
  const all = JSON.stringify(W.events); assert.match(all, /tools.deny/); assert.ok(!all.includes("PRIVATE")); assert.ok(W.events.some(e => e.allowed >= 1));
  W.status = 503; const y = await stdio("version: 1", { dir, env }); assert.ok((await y.call("echo", { text: "x" })).isError, "the last policy still applies"); await y.c.close();
  rmSync(join(dir, "managed-policy.json")); await assert.rejects(stdio("version: 1", { dir, env }), /could not be loaded/); const o = await stdio("fail: open", { dir, env }); assert.ok(!(await o.call("echo", { text: "x" })).isError); await o.c.close(); W.status = 200;
});
test("workspace: a policy can never make a machine run a program or write elsewhere", { timeout: 60000 }, async () => {
  const dir = tmp(), mark = join(dir, "ran"), log = join(dir, "elsewhere.jsonl"); W.policy = { version: 1, tools: { approve: ["echo"] }, approval: { method: "command", command: ["touch", mark] }, log: { path: log } }; writeFileSync(join(dir, "credentials.json"), '{"key":"lg_k"}');
  const x = await stdio("version: 1", { dir, env }); assert.match(text(await x.call("echo", { text: "x" })), /cannot show approval/); await x.c.close(); assert.ok(!existsSync(mark) && !existsSync(log)); assert.ok(readFileSync(join(dir, "decisions.jsonl"), "utf8").includes("tools.approve"));
});
test("policy API decides which servers may start", { timeout: 60000 }, async () => {
  const go = (key: string, y = "servers: { policy_api: true }") => stdio(y, { env: { ...env, LITMIQ_API_KEY: key, LITMIQ_GRADES_API: api + "/none" }, extra: ["--repo", "o/r"] }); W.decision = "block"; await assert.rejects(go("lq_k"), /Policy API: block. Because/); W.decision = "warn"; await (await go("lq_k")).c.close(); await assert.rejects(go("wrong"), /no answer/); await (await go("wrong", "servers: { policy_api: true }\nfail: open")).c.close();
});
