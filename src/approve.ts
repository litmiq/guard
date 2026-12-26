/* Approval by a person: an MCP elicitation shown by the client, or a command of your own. No answer means no. */
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import type { Ask, Session } from "./engine.ts";
import type { Policy } from "./policy.ts";

export class Asker {
  private waiting = new Map<string, (m: any) => void>();
  /* True when the message answers one of Guard's own questions, so it must not reach the server. */
  take(m: any): boolean { if (!m || typeof m !== "object" || typeof m.id !== "string" || !m.id.startsWith("litmiq-guard:") || m.method) return false; const f = this.waiting.get(m.id); if (f) { this.waiting.delete(m.id); f(m); } return true; }
  ask(p: () => Policy, s: Session, send: ((m: unknown) => void) | null): Ask {
    return (message, d) => {
      const a = p().approval, ms = a.timeout_seconds * 1000;
      if (a.method === "command") return new Promise(done => {
        const c = spawn(a.command[0]!, a.command.slice(1), { stdio: ["pipe", "ignore", "ignore"], timeout: ms });
        c.on("error", () => done({ ok: false, why: "The approval command could not run." })); c.on("close", code => done(code === 0 ? { ok: true, why: "" } : { ok: false, why: "Approval was not given." }));
        c.stdin.on("error", () => {}); c.stdin.end(JSON.stringify({ message, ...d }) + "\n");
      });
      if (a.method === "none" || !send || !s.elicits) return Promise.resolve({ ok: false, why: a.method === "none" ? "Approvals are turned off, so the call was blocked." : "This client cannot show approval questions, so the call was blocked." });
      return new Promise(done => {
        const id = "litmiq-guard:" + randomUUID(), t = setTimeout(() => { this.waiting.delete(id); done({ ok: false, why: "Nobody approved it in time." }); }, ms);
        this.waiting.set(id, m => { clearTimeout(t); done(m.result?.action === "accept" && m.result.content?.approve === true ? { ok: true, why: "" } : { ok: false, why: "Approval was not given." }); });
        send({ jsonrpc: "2.0", id, method: "elicitation/create", params: { message: "Litmiq Guard: " + message, requestedSchema: { type: "object", properties: { approve: { type: "boolean", title: "Allow this one call", default: false } }, required: ["approve"] } } });
      });
    };
  }
}
