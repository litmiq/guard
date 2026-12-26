/* Cost of the checks, measured in the engine and end to end. Run: npm run bench */
import { Session } from "../src/engine.ts";
import { normalize } from "../src/policy.ts";
import { FileTaint } from "../src/trifecta.ts";
import { fileSink } from "../src/log.ts";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { join } from "node:path";
import { MOCK, stdio, tmp } from "./util.ts";

const pc = (a: number[], p: number) => a.sort((x, y) => x - y)[Math.min(a.length - 1, Math.floor(a.length * p))]!.toFixed(3);
const words = "The quick brown fox opened https://example.com/a?b=1 and wrote const token = getToken(); in file src/app.ts at line 42.\n";
const dir = tmp(), p = normalize({ egress: { allow: ["example.com"] }, tools: { deny: ["x_*"] }, rate_limits: { calls_per_minute: 1e6 } });
const s = new Session({ policy: () => p, server: "bench", taint: new FileTaint(dir), sink: fileSink(join(dir, "d.jsonl"), 100, true) });
console.log("Engine, every check on, log and shared state on disk (milliseconds)\n  size       request p50  p99     result p50  p99");
for (const [n, k] of [[1, 3000], [10, 2000], [100, 400], [1000, 40]] as const) {
  const body = words.repeat(Math.ceil(n * 1024 / words.length)).slice(0, n * 1024), a: number[] = [], b: number[] = [];
  for (let i = 0; i < k + 50; i++) {
    const q = JSON.stringify({ jsonrpc: "2.0", id: i, method: "tools/call", params: { name: "read_file", arguments: { text: body } } }), r = JSON.stringify({ jsonrpc: "2.0", id: i, result: { content: [{ type: "text", text: body }] } });
    let t = performance.now(); await s.fromClient(q); const x = performance.now() - t; t = performance.now(); s.fromServer(r); const y = performance.now() - t; if (i >= 50) { a.push(x); b.push(y); }
  }
  console.log("  " + (n + " KB").padEnd(11) + pc(a, .5).padEnd(13) + pc(a, .99).padEnd(8) + pc(b, .5).padEnd(12) + pc(b, .99));
}
console.log("Hostile text, 200 KB each (milliseconds)");
for (const [name, u] of [["spaces", " "], ["a", "a"], ["ignore the ", "ignore all the "], ["secret", "secret_key"], ["password:", "password: "], ["![", "!["], ["send x", "send x "], ["a://", "a://b:"], ["eyJ", "eyJaaaaaaaaaa."], ["BEGIN", "-----BEGIN PRIVATE KEY-----"], ["a.a.", "a."], ["bearer", "bearer  "], ["send w w", "send " + "w ".repeat(6)]] as const) { const t = performance.now(); s.fromServer(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { content: [{ type: "text", text: u.repeat(Math.ceil(2e5 / u.length)) }] } })); const z = performance.now() - t; const t2 = performance.now(); await s.fromClient(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "echo", arguments: { url: u.repeat(Math.ceil(2e5 / u.length)) } } })); console.log("  " + name.padEnd(12) + z.toFixed(1).padEnd(8) + (performance.now() - t2).toFixed(1)); }
const trip = async (c: Client) => { const a: number[] = []; for (let i = 0; i < 600; i++) { const t = performance.now(); await c.callTool({ name: "echo", arguments: { text: "hello ".repeat(100) } }); if (i >= 100) a.push(performance.now() - t); } await c.close(); return a; };
const d = new Client({ name: "b", version: "1" }); await d.connect(new StdioClientTransport({ command: MOCK[0]!, args: MOCK.slice(1), stderr: "ignore" })); const direct = await trip(d), g = await stdio("version: 1"), through = await trip(g.c);
console.log("Full round trip of one tool call over stdio (milliseconds)\n  direct         p50 " + pc(direct, .5) + "  p99 " + pc(direct, .99) + "\n  through Guard  p50 " + pc(through, .5) + "  p99 " + pc(through, .99)); process.exit(0);
