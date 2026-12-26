/* Policy: defaults, strict validation, loading. An unknown key or a bad value is an error, never a silent no-op. */
import { readFileSync } from "node:fs";
import { parse as yaml } from "yaml";

export const GRADES = ["F", "D", "C", "B", "A", "A+"] as const;
export type Grade = (typeof GRADES)[number];
export type Leg = "private" | "untrusted" | "outbound";
export interface Policy {
  version: 1;
  mode: "enforce" | "monitor";
  fail: "closed" | "open";
  servers: { min_grade: Grade | null; below_grade: "block" | "log"; unknown: "block" | "log" | "allow"; allow: string[]; deny: string[]; cache_hours: number };
  tools: { allow: string[]; deny: string[]; approve: string[]; pin: "off" | "log" | "block" };
  secrets: { inputs: "off" | "log" | "redact" | "block"; outputs: "off" | "log" | "redact" | "block"; entropy: "off" | "log" | "enforce"; allow: string[]; custom: { name: string; pattern: string }[] };
  egress: { allow: string[]; deny: string[]; private_networks: "allow" | "log" | "block"; action: "block" | "approve" | "log" };
  trifecta: { action: "off" | "log" | "approve" | "block"; trigger: "used" | "available"; scope: "machine" | "server"; window_minutes: number; trusted_hosts: string[]; labels: Record<Leg | "none", string[]> };
  rate_limits: { calls_per_minute: number; tools: Record<string, number> };
  injection: { action: "off" | "log" | "flag" | "strip" | "block" };
  approval: { method: "elicit" | "command" | "none"; command: string[]; timeout_seconds: number };
  log: { path: string | null; allowed: boolean; max_mb: number };
}

export const DEFAULTS: Policy = {
  version: 1, mode: "enforce", fail: "closed",
  servers: { min_grade: null, below_grade: "block", unknown: "log", allow: [], deny: [], cache_hours: 24 },
  tools: { allow: [], deny: [], approve: [], pin: "log" },
  secrets: { inputs: "block", outputs: "redact", entropy: "log", allow: [], custom: [] },
  egress: { allow: [], deny: [], private_networks: "log", action: "block" },
  trifecta: { action: "approve", trigger: "used", scope: "machine", window_minutes: 60, trusted_hosts: [], labels: { private: [], untrusted: [], outbound: [], none: [] } },
  rate_limits: { calls_per_minute: 0, tools: {} },
  injection: { action: "flag" },
  approval: { method: "elicit", command: [], timeout_seconds: 120 },
  log: { path: null, allowed: true, max_mb: 20 },
};

type Check = (v: unknown, at: string) => unknown;
const bad = (at: string, want: string): never => { throw new PolicyError(at + " must be " + want); };
export class PolicyError extends Error {}
const one = (...o: string[]): Check => (v, at) => o.includes(v as string) ? v : bad(at, "one of: " + o.join(", "));
const list: Check = (v, at) => Array.isArray(v) && v.length <= 5000 && v.every(x => typeof x === "string" && x.trim() !== "" && x.length <= 500) ? v.map(x => (x as string).trim()) : bad(at, "a list of text values");
const num = (lo: number, hi: number): Check => (v, at) => typeof v === "number" && Number.isFinite(v) && v >= lo && v <= hi ? v : bad(at, "a number from " + lo + " to " + hi);
const bool: Check = (v, at) => typeof v === "boolean" ? v : bad(at, "true or false");
const MODE3 = one("off", "log", "redact", "block");
const SHAPE: Record<string, Check | Record<string, Check | Record<string, Check>>> = {
  version: (v, at) => v === 1 ? 1 : bad(at, "1"), mode: one("enforce", "monitor"), fail: one("closed", "open"),
  servers: { min_grade: (v, at) => v === null ? null : one(...GRADES)(v, at), below_grade: one("block", "log"), unknown: one("block", "log", "allow"), allow: list, deny: list, cache_hours: num(0, 720) },
  tools: { allow: list, deny: list, approve: list, pin: one("off", "log", "block") },
  secrets: { inputs: MODE3, outputs: MODE3, entropy: one("off", "log", "enforce"), allow: list,
    custom: (v, at) => Array.isArray(v) && v.length <= 100 ? v.map((x, i) => {
      if (!x || typeof x.name !== "string" || !/^[a-z0-9_]{1,40}$/.test(x.name) || typeof x.pattern !== "string" || x.pattern.length > 500 || Object.keys(x).length !== 2) bad(at + "[" + i + "]", "{ name: lower_case_name, pattern: regular expression }");
      try { if (new RegExp(x.pattern).test("")) throw 0; } catch { bad(at + "[" + i + "].pattern", "a valid regular expression that does not match empty text"); }
      return { name: x.name, pattern: x.pattern };
    }) : bad(at, "a list") },
  egress: { allow: list, deny: list, private_networks: one("allow", "log", "block"), action: one("block", "approve", "log") },
  trifecta: { action: one("off", "log", "approve", "block"), trigger: one("used", "available"), scope: one("machine", "server"), window_minutes: num(1, 1440), trusted_hosts: list, labels: { private: list, untrusted: list, outbound: list, none: list } },
  rate_limits: { calls_per_minute: num(0, 1e6), tools: (v, at) => { if (!v || typeof v !== "object" || Array.isArray(v)) bad(at, "a map of tool pattern to calls per minute"); for (const [k, n] of Object.entries(v as object)) num(1, 1e6)(n, at + "." + k); return { ...(v as object) }; } },
  injection: { action: one("off", "log", "flag", "strip", "block") },
  approval: { method: one("elicit", "command", "none"), command: list, timeout_seconds: num(5, 3600) },
  log: { path: (v, at) => v === null || typeof v === "string" ? v : bad(at, "a file path"), allowed: bool, max_mb: num(1, 10000) },
};
function walk(shape: Record<string, any>, base: Record<string, any>, input: unknown, at: string): any {
  if (!input || typeof input !== "object" || Array.isArray(input)) bad(at || "the policy", "a map of settings");
  const out: Record<string, any> = structuredClone(base);
  for (const [k, v] of Object.entries(input as Record<string, unknown>)) {
    const p = at ? at + "." + k : k;
    if (!Object.hasOwn(shape, k)) throw new PolicyError("unknown setting: " + p);
    if (v === undefined || (v === null && k !== "min_grade" && k !== "path")) continue;
    out[k] = typeof shape[k] === "function" ? shape[k](v, p) : walk(shape[k], base[k], v, p);
  }
  return out;
}
/* The gateway block is handled by the gateway, so it is allowed here and ignored. */
export function normalize(input: unknown): Policy {
  const x = { ...((input ?? {}) as Record<string, unknown>) }; if (!Array.isArray(input)) delete x.gateway;
  const p = walk(SHAPE, DEFAULTS, Array.isArray(input) ? input : x, "") as Policy;
  if (p.approval.method === "command" && !p.approval.command.length) throw new PolicyError("approval.command must be set when approval.method is command");
  return p;
}
export function readYaml(path: string): any {
  let text: string; try { text = readFileSync(path, "utf8"); } catch (e) { throw new PolicyError("cannot read " + path + ": " + (e as Error).message); }
  try { return yaml(text, { maxAliasCount: 20 }) ?? {}; } catch (e) { throw new PolicyError(path + " is not valid YAML: " + (e as Error).message.split("\n")[0]); }
}
export const loadPolicy = (path: string): Policy => normalize(readYaml(path));
export const below = (g: string, min: Grade) => { const i = GRADES.indexOf(g as Grade); return i < 0 || i < GRADES.indexOf(min); };
