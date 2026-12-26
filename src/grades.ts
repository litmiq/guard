/* Who is this MCP server, and what is its Litmiq grade? Sends only a public repository or package name. */
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { anyGlob } from "./json.ts";
import { below, type Policy } from "./schema.ts";

export interface Identity { name: string; ids: string[]; repo?: string; pkg?: { kind: "npm" | "pypi"; name: string } }
const REPO = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/[A-Za-z0-9._-]{1,100}$/;
export const cleanRepo = (s: string) => { const m = /(?:github\.com[/:])?([A-Za-z0-9][A-Za-z0-9-]*\/[A-Za-z0-9._-]+?)(?:\.git)?(?:[/#?].*)?$/.exec(s.trim()); return m && REPO.test(m[1]!) ? m[1]! : undefined; };

export function identify(cmd: string[], o: { name?: string; repo?: string } = {}): Identity {
  const base = (cmd[0] ?? "").replace(/^.*[\\/]/, "").replace(/\.(?:cmd|exe|ps1)$/i, "").toLowerCase(), rest = cmd.slice(1); let ids: string[] = [], pkg: Identity["pkg"], repo: string | undefined;
  const VALUE = /^(?:-p|--package|--from|--with|--python|--index-url|-c|--call|-e|-v|--env|--volume|--name|--network|--mount|-w|--user|--entrypoint|--env-file|--platform)$/;
  const first = (a: string[]) => { for (let i = 0; i < a.length; i++) { const x = a[i]!; if (VALUE.test(x)) { i++; continue; } if (!x.startsWith("-")) return x; } return undefined; };
  const after = (...f: string[]) => { for (let i = 0; i < rest.length; i++) { if (f.includes(rest[i]!)) return rest[i + 1]; const e = f.find(k => rest[i]!.startsWith(k + "=")); if (e) return rest[i]!.slice(e.length + 1); } return undefined; };
  const npm = base === "npx" || base === "bunx" || (["npm", "pnpm", "yarn", "bun"].includes(base) && ["exec", "dlx", "x"].includes(rest[0] ?? ""));
  if (npm) {
    const s = after("-p", "--package") ?? first(base === "npx" || base === "bunx" ? rest : rest.slice(1)) ?? "";
    if (/^(?:github:|git\+|https?:)/.test(s) || (REPO.test(s) && !s.startsWith("@"))) { repo = cleanRepo(s.replace(/^github:/, "")); }
    else if (s) { const n = s.replace(/(.)@[^/]*$/, "$1"); pkg = { kind: "npm", name: n }; ids.push(n, "npm:" + n); }
  } else if (base === "uvx" || base === "pipx" || (base === "uv" && rest[0] === "tool")) {
    const s = after("--from", "--spec") ?? first(base === "uvx" ? rest : base === "pipx" ? rest.slice(1) : rest.slice(2)) ?? "";
    if (/^git\+/.test(s)) repo = cleanRepo(s.replace(/@[^@/]*$/, "")); else if (s) { const n = s.replace(/[\[@=<>~!].*$/, ""); pkg = { kind: "pypi", name: n }; ids.push(n, "pypi:" + n); }
  } else if (["docker", "podman"].includes(base) && rest.includes("run")) { const s = first(rest.slice(rest.indexOf("run") + 1)); if (s) { const n = s.replace(/(?::[^/:]*)?(?:@sha256:.*)?$/, ""); ids.push(n, "docker:" + n); } }
  else { const f = first(rest) ?? cmd[0] ?? "server"; ids.push("cmd:" + f.replace(/^.*[\\/]/, "")); }
  if (o.repo) repo = cleanRepo(o.repo); if (repo) ids.push(repo);
  const name = (o.name ?? (pkg?.name ?? repo ?? ids[0] ?? "server").replace(/^.*[/:]/, "")).slice(0, 80);
  ids = [...new Set([...ids, name])]; return { name, ids, ...(repo ? { repo } : {}), ...(pkg ? { pkg } : {}) };
}
export const identifyUrl = (u: string, o: { name?: string; repo?: string } = {}): Identity => { const h = new URL(u).hostname, repo = o.repo ? cleanRepo(o.repo) : undefined; return { name: o.name ?? h, ids: [h, ...(repo ? [repo] : []), ...(o.name ? [o.name] : [])], ...(repo ? { repo } : {}) }; };

export interface GradeResult { state: "graded" | "unknown" | "unavailable"; grade?: string; score?: number; repo?: string }
export class Grades {
  private file: string; private api: string; private cache: Record<string, { ts: number; r: GradeResult }> = {};
  constructor(dir: string, api = process.env.LITMIQ_GRADES_API ?? "https://litmiq.com/api/v1/grade") { mkdirSync(dir, { recursive: true, mode: 0o700 }); this.file = join(dir, "grades.json"); this.api = api; try { this.cache = JSON.parse(readFileSync(this.file, "utf8")); } catch {} }
  private async json(u: string): Promise<any> { const r = await fetch(u, { headers: { "User-Agent": "litmiq-guard", Accept: "application/json" }, signal: AbortSignal.timeout(4000), redirect: "follow" }); if (r.status === 404) return null; if (!r.ok) throw new Error("http " + r.status); return r.json(); }
  async lookup(id: Identity, hours: number): Promise<GradeResult> {
    const key = (id.repo ?? (id.pkg ? id.pkg.kind + ":" + id.pkg.name : "")).toLowerCase(); if (!key) return { state: "unknown" };
    const c = this.cache[key]; if (c && Date.now() - c.ts < hours * 36e5) return c.r;
    let r: GradeResult;
    try {
      let repo = id.repo;
      if (!repo && id.pkg?.kind === "npm") { const d = await this.json("https://registry.npmjs.org/" + id.pkg.name.replace("/", "%2f") + "/latest"), x = d?.repository; repo = cleanRepo(String((typeof x === "string" ? x : x?.url) ?? "").replace(/^github:/, "")); }
      if (!repo && id.pkg?.kind === "pypi") { const d = await this.json("https://pypi.org/pypi/" + encodeURIComponent(id.pkg.name) + "/json"); for (const u of [d?.info?.home_page, ...Object.values(d?.info?.project_urls ?? {})]) if (typeof u === "string" && /github\.com\//.test(u)) { repo = cleanRepo(u); if (repo) break; } }
      const g = repo ? await this.json(this.api + "/" + repo.toLowerCase() + ".json") : null;
      r = g?.grade ? { state: "graded", grade: String(g.grade), score: Number(g.score), repo: repo! } : { state: "unknown", ...(repo ? { repo } : {}) };
      this.cache[key] = { ts: Date.now(), r }; const t = this.file + "." + process.pid; writeFileSync(t, JSON.stringify(this.cache), { mode: 0o600 }); renameSync(t, this.file);
    } catch { r = c ? c.r : { state: "unavailable" }; }
    return r;
  }
}
export interface ServerVerdict { ok: boolean; rule: string; reason: string; log: boolean }
export function judge(p: Policy, id: Identity, g: GradeResult): ServerVerdict {
  const s = p.servers, ids = [...id.ids, ...(g.repo ? [g.repo] : [])], hard = p.mode === "enforce", no = (rule: string, reason: string, block = true): ServerVerdict => ({ ok: !(block && hard), rule, reason, log: true });
  if (anyGlob(s.deny, ...ids)) return no("servers.deny", id.name + " is on the server denylist.");
  if (anyGlob(s.allow, ...ids)) return { ok: true, rule: "servers.allow", reason: id.name + " is on the server allowlist.", log: false };
  if (s.allow.length) return no("servers.allow", id.name + " is not on the server allowlist.");
  if (g.state === "graded") return s.min_grade && below(g.grade!, s.min_grade) ? no("servers.min_grade", (g.repo ?? id.name) + " has grade " + g.grade + ", below the minimum of " + s.min_grade + ".", s.below_grade === "block") : { ok: true, rule: "none", reason: "", log: false };
  if (g.state === "unavailable") return s.min_grade || s.unknown === "block" ? no("servers.grade_unavailable", "The grade of " + id.name + " could not be checked.", p.fail === "closed") : { ok: true, rule: "servers.grade_unavailable", reason: "The grade of " + id.name + " could not be checked.", log: true };
  return s.unknown === "allow" ? { ok: true, rule: "none", reason: "", log: false } : no("servers.unknown", id.name + " has no Litmiq grade.", s.unknown === "block");
}

/* Optional: ask the Litmiq policy API, which applies the rules a company set once for every gateway. Needs LITMIQ_API_KEY. */
export async function askPolicyApi(p: Policy, id: Identity, repo?: string): Promise<ServerVerdict | null> {
  const key = process.env.LITMIQ_API_KEY, hard = p.mode === "enforce", body = repo ? { server: repo } : id.pkg ? { package: id.pkg.kind + ":" + id.pkg.name } : null; if (!body) return null;
  try {
    if (!key) throw new Error("LITMIQ_API_KEY is not set");
    const r = await fetch(process.env.LITMIQ_POLICY_API ?? "https://app.litmiq.com/api/v1/policy/check", { method: "POST", headers: { Authorization: "Bearer " + key, "Content-Type": "application/json", "User-Agent": "litmiq-guard" }, body: JSON.stringify(body), signal: AbortSignal.timeout(20000), redirect: "error" }), d: any = await r.json().catch(() => null);
    if (r.status !== 200 || !["allow", "warn", "block"].includes(d?.decision)) throw new Error("http " + r.status);
    const why = (d.reasons ?? []).map((x: any) => typeof x === "string" ? x : x?.message).filter(Boolean).join(" ").slice(0, 300); return { ok: d.decision !== "block" || !hard, rule: "servers.policy_api", reason: "Policy API: " + d.decision + ". " + why, log: d.decision !== "allow" };
  } catch (e) { return { ok: p.fail === "open" || !hard, rule: "servers.policy_api", reason: "The policy API gave no answer (" + String((e as Error).message).slice(0, 80) + ").", log: true }; }
}
