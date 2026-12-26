/* Decision log: one JSON object per line. Arguments and results are never written, only what was decided and why. */
import { appendFileSync, mkdirSync, renameSync, statSync } from "node:fs";
import { dirname } from "node:path";

export interface Decision {
  ts: string; id: string; session: string; client?: string; server: string; repo?: string; grade?: string;
  direction: "request" | "result" | "startup"; method: string; tool?: string;
  action: "allow" | "block" | "redact" | "flag" | "strip" | "approved" | "log";
  rule: string; severity: "info" | "low" | "medium" | "high"; reason?: string; would_block?: boolean; heuristic?: boolean;
  details?: Record<string, unknown>; ms?: number;
}
export type Sink = (d: Decision) => void;
export function fileSink(path: string, maxMb: number, allowed: boolean): Sink {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  let n = 0;
  return d => {
    if (!allowed && d.action === "allow") return;
    if (n++ % 200 === 0) try { if (statSync(path).size > maxMb * 1048576) renameSync(path, path + ".1"); } catch {}
    appendFileSync(path, JSON.stringify(d) + "\n", { mode: 0o600 });
  };
}
