/* Puts Guard in front of the servers in an MCP client's config file, and takes it out again. */
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, realpathSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { home } from "./runtime.ts";

export function configPath(which: string): string {
  const h = homedir(), app = process.platform === "darwin" ? join(h, "Library", "Application Support") : process.platform === "win32" ? process.env.APPDATA ?? join(h, "AppData", "Roaming") : join(h, ".config");
  return ({ claude: join(app, "Claude", "claude_desktop_config.json"), cursor: join(h, ".cursor", "mcp.json"), "claude-code": join(h, ".claude.json"), project: resolve(".mcp.json") } as Record<string, string>)[which] ?? resolve(which);
}
/* The client runs a private copy of this one file, so starting a server needs no download and cannot change under you. */
function install(): string { const d = join(home(), "bin"), f = join(d, "litmiq-guard.mjs"), me = realpathSync(process.argv[1]!); mkdirSync(d, { recursive: true, mode: 0o700 }); if (me !== f) { copyFileSync(me, f + ".new"); chmodSync(f + ".new", 0o755); renameSync(f + ".new", f); } return f; }
const guarded = (e: any) => Array.isArray(e?.args) && typeof e.args[0] === "string" && /litmiq-guard(?:\.mjs)?$/.test(e.args[0]);
export interface Change { file: string; changed: string[]; skipped: string[]; backup?: string }
export function edit(which: string, undo: boolean, dry: boolean): Change {
  const file = configPath(which); if (!existsSync(file)) throw new Error("no config file at " + file);
  let doc: any; const before = readFileSync(file, "utf8"); try { doc = JSON.parse(before); } catch { throw new Error(file + " is not plain JSON, so it was left alone. Add Guard by hand: see the README."); }
  const map = doc.mcpServers ?? doc.servers, out: Change = { file, changed: [], skipped: [] }; if (!map || typeof map !== "object") throw new Error("no MCP servers in " + file);
  const bin = undo || dry ? join(home(), "bin", "litmiq-guard.mjs") : install();
  for (const [name, e] of Object.entries<any>(map)) {
    if (undo) { const i = guarded(e) ? e.args.indexOf("--") : -1; if (i < 0) { out.skipped.push(name + ": not behind Guard"); continue; } e.command = e.args[i + 1]; e.args = e.args.slice(i + 2); out.changed.push(name); continue; }
    if (guarded(e)) { out.skipped.push(name + ": already behind Guard"); continue; }
    if (typeof e?.command !== "string") { out.skipped.push(name + ": remote server, use \"litmiq-guard http\""); continue; }
    e.args = [bin, "--name", name, "--", e.command, ...(Array.isArray(e.args) ? e.args : [])]; e.command = process.execPath; out.changed.push(name);
  }
  if (out.changed.length && !dry) { out.backup = file + ".before-guard-" + new Date().toISOString().replace(/[:.]/g, "-"); copyFileSync(file, out.backup); const real = realpathSync(file), t = real + ".guard-tmp"; writeFileSync(t, JSON.stringify(doc, null, 2) + "\n", { mode: 0o600 }); renameSync(t, real); }
  return out;
}
