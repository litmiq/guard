import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { mkdtempSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
export const tmp = () => mkdtempSync(join(tmpdir(), "guard-test-"));
export const CLI = "dist/cli.js", MOCK = ["node", "test/mock-server.ts"];
export const text = (r: any): string => r.content.map((c: any) => c.text).join("\n");
export const policy = (dir: string, yaml: string) => { const f = join(dir, "p.yaml"); writeFileSync(f, yaml); return f; };
export const logs = (dir: string): any[] => { const f = join(dir, "decisions.jsonl"); return existsSync(f) ? readFileSync(f, "utf8").trim().split("\n").map(l => JSON.parse(l)) : []; };
export function client(answer?: boolean | "never") {
  const c = new Client({ name: "test", version: "1" }, { capabilities: answer === undefined ? {} : { elicitation: {} } }), asked: string[] = [];
  if (answer !== undefined) c.setRequestHandler(ElicitRequestSchema, async q => { asked.push(q.params.message); if (answer === "never") await new Promise(() => {}); return answer ? { action: "accept", content: { approve: true } } : { action: "decline" }; });
  return { c, asked };
}
export async function stdio(yaml: string, o: { dir?: string; answer?: boolean | "never"; name?: string; env?: Record<string, string>; cmd?: string[]; extra?: string[] } = {}) {
  const dir = o.dir ?? tmp(), f = policy(dir, yaml), { c, asked } = client(o.answer);
  await c.connect(new StdioClientTransport({ command: "node", args: [CLI, "--policy", f, "--name", o.name ?? "mock", ...(o.extra ?? []), "--", ...(o.cmd ?? MOCK)], env: { ...process.env as Record<string, string>, LITMIQ_GUARD_HOME: dir, ...o.env }, stderr: "ignore" }));
  return { c, dir, asked, call: (name: string, args: Record<string, unknown> = {}) => c.callTool({ name, arguments: args }) };
}
