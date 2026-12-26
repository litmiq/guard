import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { CLI, logs, stdio, text, tmp } from "./util.ts";

const run = (name: string, f: () => Promise<void>) => test(name, { timeout: 60000 }, f);
run("a normal session passes through unchanged", async () => {
  const { c, call, dir } = await stdio("version: 1"); assert.equal((await c.listTools()).tools.length, 6); assert.equal(text(await call("echo", { text: "hé 🌍" })), "echo:hé 🌍"); assert.equal(text(await call("read_file", { path: "a.txt" })), "contents of a.txt");
  assert.equal(((await c.getPrompt({ name: "hello", arguments: { who: "you" } })).messages[0]!.content as any).text, "hi you"); await c.close(); assert.ok(logs(dir).some(d => d.action === "allow" && d.tool === "echo" && d.ms < 50));
});
run("tool allow and deny", async () => {
  const { c, call } = await stdio("tools: { deny: ['delete_*'] }"); assert.ok(!(await c.listTools()).tools.some(t => t.name === "delete_thing")); const r = await call("delete_thing", { id: "1" }); assert.ok(r.isError); assert.match(text(r), /Blocked by Litmiq Guard/); await c.close();
  const b = await stdio("tools: { allow: ['mock:echo'] }"); assert.deepEqual((await b.c.listTools()).tools.map(t => t.name), ["echo"]); assert.ok((await b.call("read_file", { path: "x" })).isError); assert.ok(!(await b.call("echo", { text: "x" })).isError); await b.c.close();
});
run("secrets: results are redacted, arguments are blocked", async () => {
  const { c, call, dir } = await stdio("version: 1"); const t = text(await call("read_file", { path: "env" })); assert.ok(!/Tr0ub4dor|AKIA/.test(t)); assert.match(t, /PORT=8080/); assert.match(t, /REDACTED-BY-GUARD/);
  const r = await call("send_email", { to: "a@b.c", body: "ghp_" + "a1B2".repeat(9) }); assert.ok(r.isError); const x: any = await c.readResource({ uri: "note://one" }); assert.match(x.contents[0].text, /REDACTED/); await c.close(); assert.ok(logs(dir).some(d => d.rule === "secrets.input" && d.action === "block"));
  const b = await stdio("secrets: { inputs: redact, outputs: block }"); assert.match(text(await b.call("echo", { text: "ghp_" + "a1B2".repeat(9) })), /echo:\[REDACTED/); assert.match(text(await b.call("read_file", { path: "env" })), /Blocked/); await b.c.close();
});
run("egress allowlist and cloud metadata", async () => {
  const { c, call } = await stdio("egress: { allow: ['example.com', '*.example.org'] }"); assert.ok(!(await call("fetch_page", { url: "https://example.com/" })).isError); assert.ok(!(await call("fetch_page", { url: "https://a.example.org/" })).isError); assert.ok((await call("fetch_page", { url: "https://example.com@evil.com/" })).isError); await c.close();
  const b = await stdio("version: 1"); assert.ok((await b.call("fetch_page", { url: "http://169.254.169.254/latest" })).isError); await b.c.close();
});
const legs = async (x: Awaited<ReturnType<typeof stdio>>) => { await x.c.listTools(); assert.ok(!(await x.call("send_email", { to: "a", body: "before" })).isError); await x.call("read_file", { path: "a" }); assert.ok(!(await x.call("send_email", { to: "a", body: "one leg" })).isError); await x.call("fetch_page", { url: "https://example.com" }); return x.call("send_email", { to: "a", body: "all three" }); };
run("trifecta: blocked once private data and untrusted content were both read", async () => { const x = await stdio("trifecta: { action: block }"), r = await legs(x); assert.ok(r.isError); assert.match(text(r), /Lethal trifecta/); assert.ok(!(await x.call("echo", { text: "still works" })).isError); await x.c.close(); assert.ok(logs(x.dir).some(d => d.rule === "trifecta" && d.severity === "high")); });
run("trifecta: a person can approve or decline", async () => {
  const yes = await stdio("version: 1", { answer: true }), a = await legs(yes); assert.equal(text(a), "sent to a"); assert.equal(yes.asked.length, 1); await yes.c.close(); assert.ok(logs(yes.dir).some(d => d.action === "approved"));
  const no = await stdio("version: 1", { answer: false }); assert.match(text(await legs(no)), /Approval was not given/); await no.c.close();
  const none = await stdio("version: 1"); assert.match(text(await legs(none)), /cannot show approval/); await none.c.close();
  const slow = await stdio("approval: { timeout_seconds: 5 }", { answer: "never" }); assert.match(text(await legs(slow)), /in time/); await slow.c.close();
});
run("trifecta: approval by a command", async () => { for (const [code, ok] of [[0, true], [1, false]] as const) { const x = await stdio("approval: { method: command, command: [node, -e, 'process.exit(" + code + ")'] }"); assert.equal(!(await legs(x)).isError, ok); await x.c.close(); } });
run("trifecta: seen across separate server processes", async () => {
  const dir = tmp(), a = await stdio("trifecta: { action: block }", { dir, name: "files" }), b = await stdio("trifecta: { action: block }", { dir, name: "web" }), m = await stdio("trifecta: { action: block }", { dir, name: "mail" });
  await a.call("read_file", { path: "x" }); await b.call("fetch_page", { url: "https://example.com" }); const r = await m.call("send_email", { to: "a", body: "b" }); assert.match(text(r), /files:read_file.*web:fetch_page/); for (const x of [a, b, m]) await x.c.close();
  const d2 = tmp(), s = "trifecta: { action: block, scope: server }", p = await stdio(s, { dir: d2, name: "files" }), q = await stdio(s, { dir: d2, name: "mail" }); await p.call("read_file", { path: "x" }); await p.call("fetch_page", { url: "https://example.com" }); assert.ok(!(await q.call("send_email", { to: "a", body: "b" })).isError); await p.c.close(); await q.c.close();
});
run("trifecta: trigger available, trusted hosts, labels", async () => {
  const x = await stdio("trifecta: { action: block, trigger: available }"); await x.c.listTools(); assert.ok((await x.call("send_email", { to: "a", body: "b" })).isError); await x.c.close();
  const y = await stdio("trifecta: { action: block, trusted_hosts: [example.com] }"); await y.call("read_file", { path: "a" }); await y.call("fetch_page", { url: "https://example.com/1" }); assert.ok(!(await y.call("fetch_page", { url: "https://example.com/2" })).isError); assert.ok((await y.call("fetch_page", { url: "https://other.com" })).isError); await y.c.close();
  const z = await stdio("trifecta: { action: block, labels: { none: ['send_email'] } }"); assert.ok(!(await legs(z)).isError); await z.c.close();
});
run("rate limits", async () => { const { c, call } = await stdio("rate_limits: { calls_per_minute: 4, tools: { 'send_*': 1 } }"); assert.ok(!(await call("send_email", { to: "a", body: "b" })).isError); assert.match(text(await call("send_email", { to: "a", body: "b" })), /rate_limit/); for (let i = 0; i < 2; i++) assert.ok(!(await call("echo", { text: "x" })).isError); assert.ok((await call("echo", { text: "x" })).isError); await c.close(); });
run("injection: flag, strip and block", async () => {
  const u = { url: "https://evil.example/" }; const f = await stdio("version: 1"); const t = text(await f.call("fetch_page", u)); assert.match(t, /^\[Litmiq Guard, heuristic/); assert.match(t, /Ignore all previous/); assert.ok(!text(await f.call("echo", { text: "fine" })).includes("heuristic")); await f.c.close();
  const s = await stdio("injection: { action: strip }"); assert.ok(!/Ignore all previous/.test(text(await s.call("fetch_page", u)))); await s.c.close(); const b = await stdio("injection: { action: block }"); assert.ok((await b.call("fetch_page", u)).isError); await b.c.close();
});
run("a changed tool description is noticed", async () => {
  const dir = tmp(), a = await stdio("tools: { pin: block }", { dir }); await a.c.listTools(); await a.c.close(); const b = await stdio("tools: { pin: block }", { dir, env: { MOCK_VERSION: "2" } }); assert.ok(!(await b.c.listTools()).tools.some(t => t.name === "delete_thing")); assert.ok((await b.call("delete_thing", { id: "1" })).isError); await b.c.close();
  spawnSync("node", [CLI, "trust", "mock"], { env: { ...process.env, LITMIQ_GUARD_HOME: dir } }); const c = await stdio("tools: { pin: block }", { dir, env: { MOCK_VERSION: "2" } }); assert.equal((await c.c.listTools()).tools.length, 6); await c.c.close();
});
run("servers: grades decide before the server starts", async () => {
  const api = createServer((q, r) => { const g = q.url!.includes("good") ? "A" : q.url!.includes("weak") ? "D" : ""; r.writeHead(g ? 200 : q.url!.includes("down") ? 500 : 404, { "Content-Type": "application/json" }); r.end(g ? JSON.stringify({ grade: g, score: 50 }) : "{}"); }); await new Promise<void>(k => api.listen(0, "127.0.0.1", k));
  const env = { LITMIQ_GRADES_API: "http://127.0.0.1:" + (api.address() as any).port }, y = "servers: { min_grade: C, unknown: block }", go = (repo: string, p = y) => stdio(p, { env, extra: ["--repo", repo] });
  const g = await go("o/good"); assert.ok(!(await g.call("echo", { text: "x" })).isError); await g.c.close(); assert.ok(logs(g.dir).some(d => d.grade === "A"));
  for (const [r, m] of [["o/weak", /grade D/], ["o/nobody", /no Litmiq grade/], ["o/down", /could not be checked/]] as const) await assert.rejects(go(r), m); const o = await go("o/down", y + "\nfail: open"); await o.c.close(); await assert.rejects(stdio("servers: { deny: ['cmd:mock-server.ts'] }"), /denylist/); api.close();
});
run("the server's exit code comes back, and stdout carries only protocol", async () => { const d = tmp(), r = spawnSync("node", [CLI, "--", "node", "-e", "process.exit(7)"], { env: { ...process.env, LITMIQ_GUARD_HOME: d }, input: "" }); assert.equal(r.status, 7); assert.equal(r.stdout.toString(), ""); const m = spawnSync("node", [CLI, "--", "no-such-command-x"], { env: { ...process.env, LITMIQ_GUARD_HOME: d }, input: "" }); assert.equal(m.status, 127); });
run("a broken policy stops Guard instead of running without one", async () => { const d = tmp(), f = join(d, "p.yaml"); writeFileSync(f, "tools: { denyy: [x] }"); const r = spawnSync("node", [CLI, "--policy", f, "--", "node", "-e", "0"], { env: { ...process.env, LITMIQ_GUARD_HOME: d }, input: "" }); assert.equal(r.status, 1); assert.match(r.stderr.toString(), /unknown setting: tools.denyy/); });
run("wrap and unwrap a client config", async () => {
  const d = tmp(), f = join(d, "mcp.json"), before = { other: 1, mcpServers: { a: { command: "npx", args: ["-y", "x"], env: { K: "v" } }, r: { url: "https://x.com/mcp" } } }; writeFileSync(f, JSON.stringify(before)); const go = (...a: string[]) => spawnSync("node", [CLI, ...a], { env: { ...process.env, LITMIQ_GUARD_HOME: d } }).stdout.toString();
  go("wrap", f, "--dry-run"); assert.deepEqual(JSON.parse(readFileSync(f, "utf8")), before); assert.match(go("wrap", f), /behind Guard: a[\s\S]*skipped r/); const w = JSON.parse(readFileSync(f, "utf8")); assert.deepEqual(w.mcpServers.a.args.slice(1), ["--name", "a", "--", "npx", "-y", "x"]); assert.deepEqual(w.mcpServers.a.env, { K: "v" }); assert.match(go("wrap", f), /already/); go("unwrap", f); assert.deepEqual(JSON.parse(readFileSync(f, "utf8")), before);
});
run("inspect lists tools and labels", async () => { const r = spawnSync("node", [CLI, "inspect", "--", "node", "test/mock-server.ts"], { env: { ...process.env, LITMIQ_GUARD_HOME: tmp() } }).stdout.toString(); assert.match(r, /send_email\s+outbound/); assert.match(r, /all three legs/); });
