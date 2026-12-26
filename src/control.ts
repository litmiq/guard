/* Optional link to a Litmiq workspace: managed policy down, decisions up. Never sends arguments or results. */
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { hostname, platform } from "node:os";
import { join } from "node:path";
import { normalize, type Policy } from "./policy.ts";
import type { Decision } from "./log.ts";

declare const __VERSION__: string;
export const VERSION = typeof __VERSION__ === "string" ? __VERSION__ : "dev";
const API = () => (process.env.LITMIQ_GUARD_API ?? "https://app.litmiq.com/api/guard").replace(/\/+$/, "");
const save = (f: string, s: string) => { const t = f + "." + process.pid + ".tmp"; writeFileSync(t, s, { mode: 0o600 }); chmodSync(t, 0o600); renameSync(t, f); };
async function call(path: string, key: string, body?: unknown, ms = 5000): Promise<{ status: number; body: any }> {
  const r = await fetch(API() + path, { method: body ? "POST" : "GET", headers: { "User-Agent": "litmiq-guard/" + VERSION, ...(key ? { Authorization: "Bearer " + key } : {}), ...(body ? { "Content-Type": "application/json" } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}), signal: AbortSignal.timeout(ms), redirect: "error" });
  return { status: r.status, body: await r.json().catch(() => null) };
}
export async function enroll(dir: string, token: string, name?: string): Promise<{ name: string; org?: string }> {
  const n = (name ?? hostname()).slice(0, 80), r = await call("/enroll", "", { token, name: n, version: VERSION, platform: platform() }, 15000);
  if (r.status !== 200 || !r.body?.key) throw new Error(r.body?.message ?? "Enrollment failed (http " + r.status + ").");
  mkdirSync(dir, { recursive: true, mode: 0o700 }); save(join(dir, "credentials.json"), JSON.stringify({ key: r.body.key, name: n, api: API() }) + "\n"); return { name: n, org: r.body.org };
}
export class Control {
  policy: Policy | null = null; version = 0; blocked = ""; reached = false;
  private key: string; private dir: string; private file: string; private queue: Decision[] = []; private allowed = 0; private counted = Date.now(); private dropped = 0; private timer?: NodeJS.Timeout; private poll?: NodeJS.Timeout; private busy = false;
  constructor(dir: string, key: string) { this.dir = dir; this.key = key; this.file = join(dir, "managed-policy.json"); }
  static open(dir: string): Control | null {
    let key = process.env.LITMIQ_GUARD_KEY ?? "";
    if (!key && existsSync(join(dir, "credentials.json"))) key = JSON.parse(readFileSync(join(dir, "credentials.json"), "utf8")).key ?? "";
    return key ? new Control(dir, key) : null;
  }
  async start(): Promise<void> {
    mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    try { const c = JSON.parse(readFileSync(this.file, "utf8")); this.policy = normalize(c.policy); this.version = c.version; } catch {}
    await this.pull();
    this.poll = setInterval(() => void this.pull(), 10 * 60000); this.poll.unref();
    this.timer = setInterval(() => { if (this.queue.length || Date.now() - this.counted > 5 * 60000) void this.flush(); }, 5000); this.timer.unref();
  }
  /* A policy this version cannot read keeps the last good one. With none, Runtime.check applies the local fail setting. */
  async pull(): Promise<void> {
    try {
      const r = await call("/policy", this.key); if (r.status < 500) this.reached = true;
      if (r.status === 401 || r.status === 402) { this.blocked = r.body?.message ?? "This Guard is not linked to an active workspace."; return; }
      if (r.status !== 200) return; this.blocked = "";
      if (!r.body.policy) { this.policy = null; this.version = 0; return; }
      const p = normalize(r.body.policy); this.policy = p; this.version = r.body.version; save(this.file, JSON.stringify({ version: this.version, policy: r.body.policy }));
    } catch (e) { process.stderr.write("[litmiq-guard] workspace policy not refreshed: " + String((e as Error).message).slice(0, 160) + "\n"); }
  }
  sink = (d: Decision): void => { if (d.action === "allow") { this.allowed++; return; } if (this.queue.length >= 1000) { this.queue.shift(); this.dropped++; } this.queue.push(d); if (this.queue.length >= 50 || (d.action === "block" && d.severity === "high")) void this.flush(); };
  async flush(ms = 5000): Promise<void> {
    if (this.busy || (!this.queue.length && !this.allowed)) return; this.busy = true; this.counted = Date.now();
    const events = this.queue.splice(0, 100), allowed = this.allowed, dropped = this.dropped; this.allowed = 0; this.dropped = 0;
    try {
      const r = await call("/events", this.key, { version: VERSION, allowed, dropped, events }, ms);
      if (r.status >= 500 || r.status === 429) throw new Error("http " + r.status);
      if (r.status === 200 && typeof r.body?.policy_version === "number" && r.body.policy_version !== this.version) void this.pull();
    } catch { this.queue.unshift(...events); this.allowed += allowed; this.dropped += dropped; if (this.queue.length > 1000) { this.dropped += this.queue.length - 1000; this.queue.length = 1000; } }
    finally { this.busy = false; }
  }
  async stop(): Promise<void> { clearInterval(this.timer); clearInterval(this.poll); const end = Date.now() + 2000; while (this.busy && Date.now() < end) await new Promise(r => setTimeout(r, 25)); for (let i = 0; i < 3 && this.queue.length + this.allowed && Date.now() < end; i++) await this.flush(1500); }
}
