/* Shared start-up for every mode: directories, policy, log, workspace link and server check. */
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { Control } from "./control.ts";
import { Session, Rates, type Ctx, type Pins } from "./engine.ts";
import { askPolicyApi, Grades, judge, type Identity, type ServerVerdict } from "./grades.ts";
import { fileSink, type Decision, type Sink } from "./log.ts";
import { loadPolicy, normalize, type Policy } from "./policy.ts";
import { existsSync } from "node:fs";
import { FileTaint, MemoryTaint, type Taint } from "./trifecta.ts";

export const home = () => process.env.LITMIQ_GUARD_HOME ?? join(homedir(), ".litmiq-guard");
export const note = (s: string) => void process.stderr.write("[litmiq-guard] " + s + "\n");   // stdout belongs to the MCP protocol
export class FilePins implements Pins {
  private f: string; private d: Record<string, string> = {};
  constructor(dir: string) { this.f = join(dir, "pins.json"); this.read(); }
  private read() { try { this.d = JSON.parse(readFileSync(this.f, "utf8")); } catch { this.d = {}; } }
  get(k: string) { return this.d[k]; }
  private write() { const t = this.f + "." + process.pid; writeFileSync(t, JSON.stringify(this.d), { mode: 0o600 }); renameSync(t, this.f); }
  set(k: string, v: string) { this.read(); this.d[k] = v; this.write(); }
  forget(server: string) { let n = 0; for (const k of Object.keys(this.d)) if (server === "*" || k.startsWith(server + ":")) { delete this.d[k]; n++; } this.write(); return n; }
}
export interface Server { ok: boolean; reason: string; ctx: (extra?: Partial<Ctx>) => Ctx }
export class Runtime {
  readonly dir = home(); readonly local: Policy; readonly control: Control | null; readonly pins: FilePins; readonly grades: Grades; private sinks: Sink[] = []; readonly source: string;
  constructor(policyPath?: string) {
    mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    const f = policyPath ?? process.env.LITMIQ_GUARD_POLICY ?? join(this.dir, "policy.yaml"), found = existsSync(f);
    if (!found && (policyPath || process.env.LITMIQ_GUARD_POLICY)) throw new Error("policy file not found: " + f);
    this.local = found ? loadPolicy(f) : normalize({}); this.source = found ? f : "built-in defaults";
    this.pins = new FilePins(this.dir); this.grades = new Grades(this.dir); this.control = Control.open(this.dir);
    if (this.control) this.sinks.push(this.control.sink);
    const l = this.local.log; this.sinks.unshift(fileSink(l.path ? l.path.replace(/^~(?=[\\/])/, homedir()) : join(this.dir, "decisions.jsonl"), l.max_mb, l.allowed));
  }
  async start() { if (this.control) { await this.control.start(); if (!this.control.policy) note(this.control.blocked || "no workspace policy yet"); } }
  /* Linked to a workspace: its policy replaces the local one, except for the log file and the approval command. A workspace can never name a program to run here. Without one, the local policy applies. */
  private merged?: { from: Policy; p: Policy };
  policy = (): Policy => {
    const w = this.control?.policy; if (!w) return this.local;
    if (this.merged?.from !== w) { const own = this.local.approval, method = own.method === "command" ? "command" : w.approval.method === "command" ? "elicit" : w.approval.method; this.merged = { from: w, p: { ...w, log: this.local.log, approval: { ...w.approval, method, command: own.command } } }; }
    return this.merged.p;
  };
  sink = (d: Decision) => { for (const s of this.sinks) s(d); };
  taint(scope?: string): Taint { return this.policy().trifecta.scope === "machine" ? new FileTaint(this.dir, scope ?? process.env.LITMIQ_GUARD_SESSION ?? "default") : new MemoryTaint(); }
  async check(id: Identity): Promise<Server> {
    const p = this.policy(), lost = !!this.control && !this.control.policy && !this.control.reached && p.fail === "closed", g = await this.grades.lookup(id, p.servers.cache_hours); let v: ServerVerdict = lost ? { ok: p.mode !== "enforce", rule: "policy.unavailable", reason: "The workspace policy could not be loaded, and this Guard is set to fail closed.", log: true } : judge(p, id, g); const repo = g.repo ?? id.repo;
    if (v.ok && p.servers.policy_api) v = await askPolicyApi(p, id, repo) ?? v;
    const ctx = (extra: Partial<Ctx> = {}): Ctx => ({ policy: this.policy, server: id.name, ...(repo ? { repo } : {}), ...(g.grade ? { grade: g.grade } : {}), pins: this.pins, sink: this.sink, ...extra });
    if (v.log) new Session(ctx()).log({ action: v.ok ? "log" : "block", rule: v.rule, method: "startup", direction: "startup", severity: v.ok ? "low" : "high", reason: v.reason });
    if (v.log) note((v.ok ? "" : "BLOCKED: ") + v.reason);
    return { ok: v.ok, reason: v.reason, ctx };
  }
  async stop() { await this.control?.stop(); }
}
export { Rates };
