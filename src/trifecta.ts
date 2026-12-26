/* Lethal trifecta: private data + untrusted content + a way to send data out, together in one agent session.
 * Labels in the policy always win. Without a label, the tool's name and description are used, which is a guess: run "litmiq-guard inspect" to review it. */
import { appendFileSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync } from "node:fs";
import { join } from "node:path";
import { anyGlob } from "./json.ts";
import type { Leg, Policy } from "./policy.ts";

export interface Tool { name: string; description?: string; annotations?: Record<string, unknown> }
export const LEGS: Leg[] = ["private", "untrusted", "outbound"];
const words = (s: string) => " " + s.replace(/([a-z0-9])([A-Z])/g, "$1 $2").replace(/[^A-Za-z0-9]+/g, " ").toLowerCase().trim() + " ";
const has = (w: string, list: string) => new RegExp(" (?:" + list + ") ").test(w);
const READ = "read|get|list|search|query|find|view|show|describe|select|export|dump|load|open|lookup|retrieve|recall|summarize|cat|download|fetch";
const PRIVATE_THING = "files?|director(?:y|ies)|folders?|docs?|documents?|sheets?|spreadsheets?|drive|notes?|database|db|sql|tables?|records?|rows?|schema|customers?|contacts?|crm|calendar|events?|emails?|mails?|inbox|messages?|threads?|chats?|dms?|channels?|secrets?|credentials?|env|environment|vault|memory|memories|payments?|invoices?|transactions?|users?|logs?|clipboard|screenshot|contents?|repositor(?:y|ies)|code";
const OUT_VERB = "send|post|publish|reply|comment|tweet|share|forward|notify|submit|upload|broadcast|invite|push|webhook|curl|http|request|navigate|goto|browse|fetch|visit";
const OUT_THING = "create (?:an? )?(?:issue|pull request|pr|gist|comment|page|post|event|ticket|repository|release|webhook|discussion|review)|(?:open|load) (?:url|page|link)|update (?:issue|pull request|page)|add (?:issue )?comment|put object|write (?:to )?(?:s3|bucket)";
const WEB = "fetch|browse|browser|navigate|goto|scrape|crawl|visit|http|curl|web|website|url|webpage|rss|feed|internet|snapshot";
const OTHERS = "emails?|mails?|inbox|messages?|threads?|comments?|issues?|issue|pull request|pull requests|prs?|tickets?|reviews?|discussions?|forum|tweets?|posts?|reddit|slack|attachments?|calendar";

export function classify(t: Tool, server: string, labels: Policy["trifecta"]["labels"]): { legs: Set<Leg>; source: "label" | "guess" } {
  const names = [t.name, server + ":" + t.name], legs = new Set<Leg>();
  for (const l of LEGS) if (anyGlob(labels[l], ...names)) legs.add(l);
  if (legs.size || anyGlob(labels.none, ...names)) return { legs, source: "label" };
  const n = words(t.name), d = words((t.description ?? "").slice(0, 300).split(/\.\s/)[0] ?? "");
  const reads = has(n, READ) || !has(n, OUT_VERB + "|create|update|delete|write|add|set|remove|edit|append|move|copy|rename|toggle|trigger");
  if (reads && has(n, PRIVATE_THING)) legs.add("private");
  if (has(n, WEB) || (reads && has(n, OTHERS))) legs.add("untrusted");
  if (has(n, OUT_VERB) || new RegExp(" (?:" + OUT_THING + ") ").test(n)) legs.add("outbound");
  if (/ (?:run|exec|execute|shell|bash|terminal|command|eval|python|script) /.test(n) && !/ sql | query /.test(n)) { legs.add("private"); legs.add("outbound"); legs.add("untrusted"); }
  if (!legs.size) {                      // the name says nothing, so the first sentence of the description decides
    if (has(d, READ) && has(d, PRIVATE_THING)) legs.add("private");
    if (has(d, "web page|webpage|website|web|url|internet|public issue|incoming email")) legs.add("untrusted");
    if (has(d, "sends?|posts?|publish(?:es)?|uploads?|submits?|https? request|web request")) legs.add("outbound");
  }
  /* Hints come from the server, so they can add a leg and never remove one. */
  const a = t.annotations ?? {};
  if (a.openWorldHint === true) { legs.add("untrusted"); if (a.readOnlyHint === false) legs.add("outbound"); }
  return { legs, source: "guess" };
}

export interface Seen { ts: number; leg: Leg; kind: "used" | "available"; server: string; tool: string }
export interface Taint { add(x: Omit<Seen, "ts">): void; active(kind: Seen["kind"], windowMs: number): Map<Leg, Seen> }
export class MemoryTaint implements Taint {
  protected last = new Map<string, Seen>();
  add(x: Omit<Seen, "ts">) { this.last.set(x.kind + x.leg, { ...x, ts: Date.now() }); }
  active(kind: Seen["kind"], ms: number) { const out = new Map<Leg, Seen>(), now = Date.now(); for (const s of this.last.values()) if (s.kind === kind && now - s.ts <= ms) out.set(s.leg, s); return out; }
}
/* Shared by every Guard process of this user, because a client starts one process per server and the trifecta usually spans several servers.
 * One append-only file per day: no locks and nothing to compact. */
export class FileTaint extends MemoryTaint {
  private dir: string; private size = new Map<string, number>(); private group: string;
  constructor(dir: string, group = "default") {
    super(); this.dir = join(dir, "sessions"); this.group = group.replace(/[^\w.-]/g, "_").slice(0, 60); mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    const keep = [this.file(0), this.file(1)]; for (const f of readdirSync(this.dir)) if (/^\d{8}-/.test(f) && !keep.some(k => k.slice(-f.length).slice(0, 8) === f.slice(0, 8))) try { if (Date.now() - statSync(join(this.dir, f)).mtimeMs > 2 * 864e5) rmSync(join(this.dir, f)); } catch {}
  }
  private file(ago: number) { return join(this.dir, new Date(Date.now() - ago * 864e5).toISOString().slice(0, 10).replaceAll("-", "") + "-" + this.group + ".jsonl"); }
  override add(x: Omit<Seen, "ts">) {
    const k = x.kind + x.leg, old = this.last.get(k); if (old && Date.now() - old.ts < 15000) return;
    super.add(x); appendFileSync(this.file(0), JSON.stringify(this.last.get(k)) + "\n", { mode: 0o600 });
  }
  override active(kind: Seen["kind"], ms: number) {
    for (const f of [this.file(1), this.file(0)]) {
      let n = 0; try { n = statSync(f).size; } catch (e) { if ((e as NodeJS.ErrnoException).code === "ENOENT") continue; throw e; }
      if (this.size.get(f) === n) continue; this.size.set(f, n);
      for (const line of readFileSync(f, "utf8").split("\n")) { if (!line) continue; let s: Seen; try { s = JSON.parse(line); } catch { continue; } const k = s.kind + s.leg, o = this.last.get(k); if (!o || o.ts < s.ts) this.last.set(k, s); }
    }
    return super.active(kind, ms);
  }
}
