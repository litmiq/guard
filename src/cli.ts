import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { edit } from "./clients.ts";
import { enroll, VERSION } from "./control.ts";
import { identify } from "./grades.ts";
import { checkUrl, gatewayConfig, serveHttp } from "./http.ts";
import { normalize, readYaml } from "./policy.ts";
import { home, note, Runtime } from "./runtime.ts";
import { runStdio } from "./stdio.ts";
import { classify, type Tool } from "./trifecta.ts";
import STARTER from "../examples/policy.yaml";

const HELP = `litmiq-guard ${VERSION}: a policy firewall between AI agents and MCP servers

  litmiq-guard [options] -- <command> [args]   run a local MCP server behind Guard
  litmiq-guard http --upstream <url>           local proxy for one remote server (port 8787)
  litmiq-guard gateway --config <file>         shared gateway for a team
  litmiq-guard wrap <client>                   put Guard in front of a client's servers
  litmiq-guard unwrap <client>                 undo it (clients: claude, cursor, claude-code, project, or a file)
  litmiq-guard inspect -- <command> [args]     list a server's tools and how Guard labels them
  litmiq-guard init | check [file]             write a starter policy | validate one
  litmiq-guard logs [--blocked] [-n 20]        show recent decisions
  litmiq-guard trust <server|*>                accept changed tool descriptions
  litmiq-guard enroll <token> [--name <name>]  link to a Litmiq workspace (optional)

Options: --policy <file>  --name <server name>  --repo <owner/repo>
         --port <n>  --host <address>  --header-env <Header=ENV_VAR>  --dry-run

Guard reduces risk. It is not a guarantee: see the threat model in docs/threat-model.md.`;

function args(a: string[]) {
  const i = a.indexOf("--"), cmd = i < 0 ? [] : a.slice(i + 1), head = i < 0 ? a : a.slice(0, i), pos: string[] = [], o: Record<string, string[]> = {};
  const flags = new Set(["blocked", "dry-run", "help", "version"]), values = new Set(["policy", "name", "repo", "port", "host", "header-env", "config", "upstream", "n"]);
  for (let k = 0; k < head.length; k++) { const x = head[k]!; if (!x.startsWith("-") || x === "-") { pos.push(x); continue; } const [n0, v0] = x.replace(/^--?/, "").split(/=(.*)/s), n = n0 === "h" ? "help" : n0 === "v" ? "version" : n0!; if (flags.has(n)) o[n] = ["1"]; else if (values.has(n)) { const v = v0 ?? head[++k]; if (v === undefined) throw new Error("--" + n + " needs a value"); (o[n] ??= []).push(v); } else throw new Error("unknown option " + x); }
  return { pos, cmd, one: (n: string) => o[n]?.at(-1), many: (n: string) => o[n] ?? [] };
}
async function main(): Promise<number> {
  const a = args(process.argv.slice(2)), say = (s: string) => void process.stdout.write(s + "\n"), c = a.pos[0];
  if (a.one("version")) return say(VERSION), 0; if (a.one("help") || (!c && !a.cmd.length)) return say(HELP), a.one("help") ? 0 : 2;
  const idOpt = { ...(a.one("name") ? { name: a.one("name")! } : {}), ...(a.one("repo") ? { repo: a.one("repo")! } : {}) };
  if (!c) return runStdio(new Runtime(a.one("policy")), a.cmd, identify(a.cmd, idOpt));
  if (c === "http" || c === "gateway") {
    const rt = new Runtime(a.one("policy") ?? (c === "gateway" ? a.one("config") : undefined)); let o;
    if (c === "gateway") { const f = a.one("config") ?? a.one("policy"); if (!f) throw new Error("gateway needs --config <file>"); o = gatewayConfig(readYaml(f)); }
    else { const u = a.one("upstream"); if (!u) throw new Error("http needs --upstream <url>"); const headers: Record<string, string> = {}; for (const h of a.many("header-env")) { const [k, v] = h.split("="), s = v ? process.env[v] : undefined; if (!k || !s) throw new Error("--header-env takes Header=ENV_VAR, and the variable must be set"); headers[k.toLowerCase()] = s; } const url = checkUrl(u); o = { host: "127.0.0.1", port: 8787, upstreams: [{ name: idOpt.name ?? new URL(url).hostname, url, headers, ...(idOpt.repo ? { repo: idOpt.repo } : {}) }], clients: [], origins: [], single: true }; }
    if (a.one("host")) o.host = a.one("host")!; if (a.one("port")) o.port = Number(a.one("port"));
    const s = await serveHttp(rt, o), addr = s.address() as { port: number }; for (const u of o.upstreams) note("http://" + o.host + ":" + addr.port + (o.single ? "" : "/" + u.name) + "/mcp -> " + new URL(u.url).host); note("policy: " + (rt.control?.policy ? "workspace, version " + rt.control.version : rt.source));
    await new Promise<void>(r => { for (const sig of ["SIGINT", "SIGTERM"] as const) process.once(sig, () => r()); }); s.close(); s.closeAllConnections(); await rt.stop(); return 0;
  }
  if (c === "wrap" || c === "unwrap") { if (!a.pos[1]) throw new Error(c + " needs a client: claude, cursor, claude-code, project, or a file path"); const r = edit(a.pos[1], c === "unwrap", !!a.one("dry-run")); say(r.file); for (const n of r.changed) say("  " + (c === "wrap" ? "behind Guard: " : "restored: ") + n); for (const n of r.skipped) say("  skipped " + n); if (a.one("dry-run")) say("Nothing was changed (dry run)."); else if (r.backup) say("Backup: " + r.backup + "\nRestart the client to apply it."); return 0; }
  if (c === "init") { const f = a.one("policy") ?? join(home(), "policy.yaml"); if (existsSync(f)) throw new Error(f + " already exists"); mkdirSync(dirname(f), { recursive: true, mode: 0o700 }); writeFileSync(f, STARTER, { mode: 0o600 }); say("Wrote " + f); return 0; }
  if (c === "check") { const f = a.pos[1] ?? a.one("policy") ?? join(home(), "policy.yaml"), d = readYaml(f), p = normalize(d); if (d.gateway) gatewayConfig(d); say(f + " is valid. Mode: " + p.mode + ", on errors: fail " + p.fail + "."); return 0; }
  if (c === "logs") { const p = new Runtime(a.one("policy")).local.log.path ?? join(home(), "decisions.jsonl"); if (!existsSync(p)) return say("No decisions yet."), 0; const l = readFileSync(p, "utf8").trim().split("\n").flatMap(x => { try { return [JSON.parse(x)]; } catch { return []; } }).filter(d => !a.one("blocked") || d.action === "block" || d.would_block).slice(-Number(a.one("n") ?? 20)); for (const d of l) say(d.ts + "  " + String(d.action).padEnd(8) + "  " + d.server + (d.tool ? ":" + d.tool : "") + (d.rule !== "none" ? "  [" + d.rule + "] " + (d.reason ?? "") : "")); return 0; }
  if (c === "trust") { if (!a.pos[1]) throw new Error("trust needs a server name, or *"); const n = new Runtime(a.one("policy")).pins.forget(a.pos[1]); say("Forgot " + n + " stored tool description(s). The next start stores them again."); return 0; }
  if (c === "enroll") { const t = a.pos[1]; if (!t) throw new Error("enroll needs the token from app.litmiq.com/guard"); const r = await enroll(home(), t, a.one("name")); say("Linked as " + r.name + ". Guard now follows the workspace policy and reports what it blocks. Arguments and results are never sent."); return 0; }
  if (c === "inspect") return inspect(new Runtime(a.one("policy")), a.cmd, idOpt, say);
  throw new Error("unknown command " + c + ". Try litmiq-guard --help");
}
/* Starts the server, reads its tool list and stops it. No tool is called. */
async function inspect(rt: Runtime, cmd: string[], o: { name?: string; repo?: string }, say: (s: string) => void): Promise<number> {
  if (!cmd.length) throw new Error("inspect needs a command after --"); const id = identify(cmd, o), v = await rt.check(id); say(id.name + (v.ctx().repo ? "  (" + v.ctx().repo + (v.ctx().grade ? ", grade " + v.ctx().grade : ", no grade") + ")" : "  (no public repository found)")); if (!v.ok) return 3;
  const ch = spawn(cmd[0]!, cmd.slice(1), { stdio: ["pipe", "pipe", "inherit"], shell: process.platform === "win32" }), put = (m: unknown) => ch.stdin.write(JSON.stringify(m) + "\n"); let b = ""; const tools: Tool[] = [];
  await new Promise<void>((ok, no) => {
    const t = setTimeout(() => no(new Error("the server did not answer in 60 seconds")), 60000); ch.on("error", no); ch.on("close", () => { clearTimeout(t); ok(); }); ch.stdout.setEncoding("utf8");
    ch.stdout.on("data", (c: string) => { b += c; let i; while ((i = b.indexOf("\n")) >= 0) { let m: any; try { m = JSON.parse(b.slice(0, i)); } catch {} b = b.slice(i + 1); if (m?.id === 1) { put({ jsonrpc: "2.0", method: "notifications/initialized" }); put({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }); } else if (m?.id === 2) { tools.push(...(m.result?.tools ?? [])); if (m.result?.nextCursor) put({ jsonrpc: "2.0", id: 2, method: "tools/list", params: { cursor: m.result.nextCursor } }); else { clearTimeout(t); ch.kill(); ok(); } } } });
    put({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "litmiq-guard-inspect", version: VERSION } } });
  });
  const legs = new Set<string>(); for (const t of tools) { const k = classify(t, id.name, rt.policy().trifecta.labels); for (const l of k.legs) legs.add(l); say("  " + t.name.padEnd(34) + ([...k.legs].join(", ") || "none").padEnd(32) + (k.source === "guess" ? "guess" : "your label")); }
  say(legs.size === 3 ? "This server alone covers all three legs of the lethal trifecta." : "Legs covered by this server: " + ([...legs].join(", ") || "none") + "."); say("Fix a wrong guess under trifecta.labels in your policy."); return 0;
}
main().then(c => { process.exitCode = c; const t = setTimeout(() => process.exit(c), 500); t.unref(); if (c === 3 || c === 0) process.stdin.destroy?.(); }, e => { note(String(e?.message ?? e)); process.exit(1); });
