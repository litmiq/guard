import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { request, type Server } from "node:http";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { SSEClientTransport } from "@modelcontextprotocol/sdk/client/sse.js";
import { httpMock } from "./mock-server.ts";
import { CLI, client, logs, policy, text, tmp } from "./util.ts";

let up: Server, base = ""; const kids: ChildProcess[] = [];
before(async () => { up = await httpMock(); base = "http://127.0.0.1:" + (up.address() as any).port; });
after(() => { kids.forEach(k => k.kill()); up.closeAllConnections(); up.close(); });
const run = (name: string, f: () => Promise<void>) => test(name, { timeout: 60000 }, f);
async function guard(args: string[], yaml: string, env: Record<string, string> = {}) {
  const dir = tmp(), f = policy(dir, yaml), k = spawn("node", [CLI, ...args, "--policy", f, "--port", "0"], { env: { ...process.env, LITMIQ_GUARD_HOME: dir, ...env }, stdio: ["ignore", "ignore", "pipe"] }); kids.push(k); let e = "";
  const port = await new Promise<number>((ok, no) => { k.stderr!.on("data", c => { e += c; const m = /http:\/\/127\.0\.0\.1:(\d+)/.exec(e); if (m) ok(+m[1]!); }); k.on("close", () => no(new Error(e))); }); return { port, dir, url: "http://127.0.0.1:" + port };
}
const connect = async (u: string, answer?: boolean, headers: Record<string, string> = {}) => { const x = client(answer); await x.c.connect(new StreamableHTTPClientTransport(new URL(u), { requestInit: { headers } }) as any); return { ...x, call: (name: string, a: object = {}) => x.c.callTool({ name, arguments: a as any }) }; };
for (const kind of ["mcp", "json"]) run("Streamable HTTP (" + kind + " answers): policies and approvals", async () => {
  const g = await guard(["http", "--upstream", base + "/" + kind, "--name", "m"], "tools: { deny: ['delete_*'] }"), x = await connect(g.url + "/mcp", true); assert.equal((await x.c.listTools()).tools.length, 5); assert.equal(text(await x.call("echo", { text: "hi" })), "echo:hi"); assert.ok((await x.call("delete_thing", { id: "1" })).isError);
  assert.match(text(await x.call("read_file", { path: "env" })), /REDACTED/); assert.match(text(await x.call("fetch_page", { url: "https://evil.example" })), /heuristic/); assert.equal(text(await x.call("send_email", { to: "z", body: "b" })), "sent to z"); assert.equal(x.asked.length, 1); await x.c.close(); assert.ok(logs(g.dir).some(d => d.rule === "trifecta" && d.action === "approved"));
  const y = await connect(g.url + "/mcp"); assert.ok((await y.call("send_email", { to: "z", body: "b" })).isError); await y.c.close();
});
run("the older HTTP+SSE transport", async () => { const g = await guard(["http", "--upstream", base + "/sse"], "tools: { deny: ['delete_*'] }"), x = client(true); await x.c.connect(new SSEClientTransport(new URL(g.url + "/sse")) as any); const call = (name: string, a: any) => x.c.callTool({ name, arguments: a }); assert.equal(text(await call("echo", { text: "hi" })), "echo:hi"); assert.ok((await call("delete_thing", { id: "1" })).isError); assert.match(text(await call("read_file", { path: "env" })), /REDACTED/); await call("fetch_page", { url: "https://example.com" }); assert.equal(text(await call("send_email", { to: "z", body: "b" })), "sent to z"); assert.equal(x.asked.length, 1); await x.c.close(); });
const raw = (port: number, h: Record<string, string>, path = "/mcp") => new Promise<{ status: number; body: string }>((ok, no) => { const q = request({ host: "127.0.0.1", port, path, method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", ...h } }, r => { let b = ""; r.on("data", c => b += c); r.on("end", () => ok({ status: r.statusCode!, body: b })); }); q.on("error", no); q.end('{"jsonrpc":"2.0","id":1,"method":"ping"}'); });
run("other websites and rebinding hosts are refused, redirects are not followed", async () => { const g = await guard(["http", "--upstream", base + "/redirect"], "version: 1"); assert.equal((await raw(g.port, { Host: "evil.com" })).status, 403); assert.equal((await raw(g.port, { Origin: "https://evil.com" })).status, 403); const r = await raw(g.port, {}); assert.equal(r.status, 502); assert.match(r.body, /redirect/); });
run("gateway: client tokens, upstream keys, shared trifecta state", async () => {
  const A = "alice-token-0123456789-abcdef", B = "bob-token-0123456789-abcdefgh";
  const g = await guard(["gateway", "--config", policy(tmp(), "gateway:\n  clients:\n    - { name: alice, token_env: A }\n    - { name: bob, token_env: B }\n  servers:\n    files: { url: '" + base + "/mcp', headers_env: { Authorization: UPSTREAM } }\n    web: { url: '" + base + "/json' }\n    mail: { url: '" + base + "/mcp' }\n")], "trifecta: { action: block }", { A, B, UPSTREAM: "Bearer upstream-only" });
  assert.equal((await raw(g.port, {}, "/files/mcp")).status, 401); assert.equal((await raw(g.port, { Authorization: "Bearer nope" }, "/files/mcp")).status, 401); const h = (t: string) => ({ Authorization: "Bearer " + t });
  const f = await connect(g.url + "/files/mcp", undefined, h(A)), w = await connect(g.url + "/web/mcp", undefined, h(A)), m = await connect(g.url + "/mail/mcp", undefined, h(A)), b = await connect(g.url + "/mail/mcp", undefined, h(B));
  const seen = text(await f.call("whoami")); assert.ok(!seen.includes(A)); assert.match(seen, /upstream-only|REDACTED/); assert.ok(!text(await m.call("whoami")).includes(A)); await f.call("read_file", { path: "x" }); await w.call("fetch_page", { url: "https://example.com" }); assert.match(text(await m.call("send_email", { to: "a", body: "b" })), /files:read_file/); assert.ok(!(await b.call("send_email", { to: "a", body: "b" })).isError);
  const sid = (m.c.transport as any).sessionId; assert.equal((await raw(g.port, { ...h(B), "Mcp-Session-Id": sid }, "/mail/mcp")).status, 403); assert.ok(logs(g.dir).some(d => d.client === "alice" && d.rule === "trifecta")); for (const x of [f, w, m, b]) await x.c.close();
});
run("a gateway without client tokens refuses to start", async () => { await assert.rejects(guard(["gateway", "--config", policy(tmp(), "gateway: { servers: { a: { url: '" + base + "/mcp' } } }")], "version: 1"), /at least one client/); });
