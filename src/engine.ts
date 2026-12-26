/* The decision engine. One Session per MCP connection. It never does network work, so checks stay fast and predictable. */
import { createHash, randomUUID } from "node:crypto";
import { anyGlob, isObj, mapStrings, parse } from "./json.ts";
import type { Leg, Policy } from "./policy.ts";
import { MARK, Secrets } from "./secrets.ts";
import { checkEgress, hostMatch, hostsIn } from "./egress.ts";
import { NOTICE, markers } from "./injection.ts";
import { classify, LEGS, MemoryTaint, type Taint, type Tool } from "./trifecta.ts";
import type { Decision, Sink } from "./log.ts";

export type Ask = (message: string, d: Partial<Decision>) => Promise<{ ok: boolean; why: string }>;
export interface Out { forward?: string; reply?: unknown; decision?: Decision }
export interface Pins { get(k: string): string | undefined; set(k: string, v: string): void }
interface Verdict { rule: string; reason: string; severity: Decision["severity"]; act: "block" | "ask" | "log"; details?: Record<string, unknown>; heuristic?: boolean }
export interface Ctx { policy: () => Policy; server: string; repo?: string; grade?: string; client?: string; taint?: Taint; pins?: Pins; sink: Sink; rates?: Rates }

/* Sliding one-minute window. */
export class Rates {
  private hits = new Map<string, number[]>();
  over(key: string, max: number, now = Date.now()): boolean {
    const a = (this.hits.get(key) ?? []).filter(t => now - t < 60000); this.hits.set(key, a);
    if (a.length >= max) return true; a.push(now); return false;
  }
}
const text = (id: unknown, t: string, rule: string) => ({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: t }], isError: true, _meta: { "litmiq.com/guard": { action: "block", rule } } } });
export const rpcError = (id: unknown, message: string) => ({ jsonrpc: "2.0", id: id ?? null, error: { code: -32001, message } });
const RESERVED = "litmiq-guard:";

export class Session {
  readonly id = randomUUID().slice(0, 8);
  elicits = false;                                   // the client can show a question to its user
  readonly tools = new Map<string, { tool: Tool; legs: Set<Leg> }>();
  private pending = new Map<string, { method: string; tool?: string }>();
  private c: Ctx; private secretsFor?: Policy["secrets"]; private secrets!: Secrets; private taint: Taint; private rates: Rates; private asking = new Map<string, () => void>();
  constructor(c: Ctx) { this.c = c; this.taint = c.taint ?? new MemoryTaint(); this.rates = c.rates ?? new Rates(); }
  private get p() { const p = this.c.policy(); if (this.secretsFor !== p.secrets) { this.secrets = new Secrets(p.secrets); this.secretsFor = p.secrets; } return p; }

  log(d: Partial<Decision> & Pick<Decision, "action" | "rule" | "method" | "direction">): Decision {
    const full: Decision = { ts: new Date().toISOString(), id: randomUUID(), session: this.id, ...(this.c.client ? { client: this.c.client } : {}), server: this.c.server, ...(this.c.repo ? { repo: this.c.repo } : {}), ...(this.c.grade ? { grade: this.c.grade } : {}), severity: "info", ...d };
    this.c.sink(full); return full;
  }

  /* ---------- client to server ---------- */
  async fromClient(line: string, ask?: Ask): Promise<Out[]> {
    let m: any; try { m = parse(line); } catch { return [{ reply: { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } } }]; }
    const out: Out[] = []; for (const x of Array.isArray(m) ? m : [m]) { const r = this.one(x, ask); out.push(r instanceof Promise ? await r : r); } return out;
  }
  /* Answers without waiting unless a person has to approve, so message order is kept. */
  private one(m: any, ask?: Ask): Out | Promise<Out> {
    if (!isObj(m)) return { reply: rpcError(null, "Invalid request") };
    const t0 = performance.now(), method = typeof m.method === "string" ? m.method : "", hasId = m.id !== undefined && m.id !== null;
    try {
      if (method === "initialize") this.elicits = !!m.params?.capabilities?.elicitation;
      if (method === "notifications/cancelled") this.asking.get(JSON.stringify(m.params?.requestId))?.();
      if (method === "tools/call") return this.call(m, t0, ask);
      if (hasId && method) this.pending.set(JSON.stringify(m.id), { method });
      if (method === "resources/read" || method === "resources/subscribe") return this.resource(m, t0);
      if (method === "prompts/get" || (!method && hasId)) return this.outgoing(m, method || "response", t0);
      return { forward: JSON.stringify(m) };
    } catch (e) { return this.failed(m, method, e); }
  }
  private failed(m: any, method: string, e: unknown): Out {
    let fail = "closed"; try { fail = this.c.policy().fail; } catch {}
    const reason = "Guard could not check this message: " + String((e as Error)?.message ?? e).slice(0, 160);
    let decision: Decision | undefined; try { decision = this.log({ action: fail === "open" ? "log" : "block", rule: "guard.error", method, direction: "request", severity: "high", reason, ...(typeof m?.params?.name === "string" ? { tool: m.params.name } : {}) }); } catch {}
    if (fail === "open") return { forward: JSON.stringify(m), ...(decision ? { decision } : {}) };
    return m?.id == null ? {} : { reply: method === "tools/call" ? text(m.id, "Blocked by Litmiq Guard. " + reason, "guard.error") : rpcError(m.id, "Blocked by Litmiq Guard. " + reason) };
  }

  private call(m: any, t0: number, ask?: Ask): Out | Promise<Out> {
    const p = this.p, name = m.params?.name, args = m.params?.arguments;
    if (typeof name !== "string" || !name || name.length > 512) return { reply: rpcError(m.id, "Invalid tools/call: name is missing") };
    const found: Verdict[] = [], names = [name, this.c.server + ":" + name], base = { method: "tools/call", tool: name, direction: "request" as const };
    const add = (v: Verdict) => found.push(v);

    if (anyGlob(p.tools.deny, ...names)) add({ rule: "tools.deny", reason: "The tool " + name + " is denied by policy.", severity: "medium", act: "block" });
    else if (p.tools.allow.length && !anyGlob(p.tools.allow, ...names)) add({ rule: "tools.allow", reason: "The tool " + name + " is not on the allowlist.", severity: "medium", act: "block" });
    else if (anyGlob(p.tools.approve, ...names)) add({ rule: "tools.approve", reason: "The tool " + name + " needs approval.", severity: "low", act: "ask" });
    if (this.changed.has(name)) add({ rule: "tools.pin", reason: "The description of " + name + " changed since it was first seen.", severity: "high", act: p.tools.pin === "block" ? "block" : "log" });

    /* Allowed calls only count once every blocking rule has passed, but a rate limit is checked before the slower content checks. */
    if (!found.some(v => v.act === "block")) {
      if (p.rate_limits.calls_per_minute && this.rates.over("*", p.rate_limits.calls_per_minute)) add({ rule: "rate_limit", reason: "More than " + p.rate_limits.calls_per_minute + " tool calls in one minute.", severity: "medium", act: "block" });
      for (const [g, n] of Object.entries(p.rate_limits.tools)) if (anyGlob([g], ...names) && this.rates.over(g, n)) add({ rule: "rate_limit", reason: "More than " + n + " calls in one minute for " + g + ".", severity: "medium", act: "block" });
    }
    const hosts = args === undefined ? [] : hostsIn(args), e = hosts.length ? checkEgress(hosts, p.egress) : null;
    if (e) add({ rule: e.verdict === "private" ? "egress.private_networks" : "egress", reason: "The destination " + e.host + " " + e.why + ".", severity: "high", act: e.verdict === "private" ? (p.egress.private_networks === "block" ? "block" : "log") : p.egress.action === "approve" ? "ask" : p.egress.action, details: { hosts: hosts.slice(0, 10) } });

    let redacted: string[] = [], entropyOnly = 0;
    if (args !== undefined && p.secrets.inputs !== "off") {
      let mark = false; mapStrings(args, s => { if (s.includes(MARK)) mark = true; return s; });
      if (mark && p.secrets.outputs === "redact") add({ rule: "secrets.placeholder", reason: "The arguments contain a placeholder that Guard put in place of a secret. Saving it would destroy the original value.", severity: "medium", act: p.secrets.inputs === "log" ? "log" : "block" });
      const s = this.secrets.scrub(p.secrets.inputs === "redact" && p.mode === "enforce" ? args : structuredCloneSafe(args)); entropyOnly = s.found.entropyOnly;
      if (s.found.kinds.size) {
        const k = [...s.found.kinds];
        if (p.secrets.inputs === "redact") { redacted = k; if (p.mode === "enforce") m.params.arguments = s.value; }
        else add({ rule: "secrets.input", reason: "The arguments contain what looks like a secret (" + k.join(", ") + ").", severity: "high", act: p.secrets.inputs as "block" | "log", details: { kinds: k } });
      }
    }

    const legs = this.legs(name);
    if (p.trifecta.action !== "off" && legs.has("outbound") && !(hosts.length && p.trifecta.trusted_hosts.length && hosts.every(h => hostMatch(p.trifecta.trusted_hosts, h)))) {
      const seen = this.taint.active(p.trifecta.trigger, p.trifecta.window_minutes * 60000), a = seen.get("private"), b = seen.get("untrusted");
      if (a && b) add({ rule: "trifecta", severity: "high", act: p.trifecta.action === "approve" ? "ask" : p.trifecta.action as "block" | "log",
        reason: "Lethal trifecta: this session " + (p.trifecta.trigger === "used" ? "has read private data (" : "can read private data (") + a.server + ":" + a.tool + ") and " + (p.trifecta.trigger === "used" ? "untrusted content (" : "can read untrusted content (") + b.server + ":" + b.tool + "), and " + name + " can send data out.",
        details: { private: a.server + ":" + a.tool, untrusted: b.server + ":" + b.tool, ...(hosts.length ? { hosts: hosts.slice(0, 10) } : {}) } });
    }

    const ms = +(performance.now() - t0).toFixed(3), block = found.find(v => v.act === "block"), asks = found.filter(v => v.act === "ask");
    for (const v of found) if (v.act === "log") this.log({ ...base, action: "log", rule: v.rule, reason: v.reason, severity: v.severity, ...(v.details ? { details: v.details } : {}) });
    if (entropyOnly) this.log({ ...base, action: "log", rule: "secrets.entropy", severity: "low", heuristic: true, reason: entropyOnly + " random-looking value(s) in the arguments.", details: { count: entropyOnly } });
    const pass = (extra: Partial<Decision> = {}): Out => {
      for (const l of legs) if (l !== "outbound") this.taint.add({ leg: l, kind: "used", server: this.c.server, tool: name });
      if (m.id != null) this.pending.set(JSON.stringify(m.id), { method: "tools/call", tool: name });
      const decision = redacted.length ? this.log({ ...base, action: p.mode === "monitor" ? "log" : "redact", rule: "secrets.input", severity: "high", reason: "Secrets in the arguments: " + redacted.join(", "), details: { kinds: redacted }, ms, ...extra }) : this.log({ ...base, action: "allow", rule: "none", ms, ...extra });
      return { forward: JSON.stringify(m), decision };
    };
    if (p.mode === "monitor") { for (const v of found) if (v.act !== "log") this.log({ ...base, action: "log", rule: v.rule, reason: v.reason, severity: v.severity, would_block: true, ms, ...(v.details ? { details: v.details } : {}) }); return pass(); }
    const stop = (v: Verdict, note = ""): Out => {
      const decision = this.log({ ...base, action: "block", rule: v.rule, reason: v.reason + note, severity: v.severity, ms, ...(v.details ? { details: v.details } : {}) });
      return m.id == null ? { decision } : { decision, reply: text(m.id, "Blocked by Litmiq Guard (" + v.rule + "). " + v.reason + note + " Do not try to work around this. Tell the user what was blocked and why.", v.rule) };
    };
    if (block) return stop(block);
    if (!asks.length) return pass();
    const v = asks.find(x => x.rule === "trifecta") ?? asks[0]!;
    if (!ask || m.id == null) return stop(v, " No approval method is available.");
    const key = JSON.stringify(m.id); let cancel!: () => void; const gone = new Promise<{ ok: boolean; why: string }>(r => { cancel = () => r({ ok: false, why: "The request was cancelled." }); });
    this.asking.set(key, cancel);
    const q = asks.map(x => x.reason).join(" ") + (hosts.length ? " Destination: " + hosts.slice(0, 5).join(", ") + "." : "") + " Allow this one call?";
    return Promise.race([ask(q, { ...base, server: this.c.server, rule: v.rule, reason: v.reason }).catch(e => ({ ok: false, why: "Approval failed: " + String(e?.message ?? e).slice(0, 100) })), gone]).then(a => {
      if (!a.ok) return stop(v, " " + a.why);
      this.log({ ...base, action: "approved", rule: v.rule, severity: v.severity, reason: v.reason, ...(v.details ? { details: v.details } : {}) });
      return pass({ rule: v.rule });
    }).catch(e => this.failed(m, "tools/call", e)).finally(() => this.asking.delete(key));
  }

  private resource(m: any, t0: number): Out {
    const p = this.p, uri = String(m.params?.uri ?? ""), e = checkEgress(hostsIn({ uri }), p.egress), base = { method: m.method, direction: "request" as const, ms: +(performance.now() - t0).toFixed(3) };
    if (e) {
      const soft = p.mode === "monitor" || (e.verdict === "private" ? p.egress.private_networks !== "block" : p.egress.action === "log"), reason = "The destination " + e.host + " " + e.why + ".";
      this.log({ ...base, action: soft ? "log" : "block", rule: "egress", severity: "high", reason, ...(p.mode === "monitor" ? { would_block: true } : {}) });
      if (!soft) return { reply: rpcError(m.id, "Blocked by Litmiq Guard (egress). " + reason) };
    }
    this.taint.add({ leg: /^https?:/i.test(uri) ? "untrusted" : "private", kind: "used", server: this.c.server, tool: "resource" });
    return this.outgoing(m, m.method, t0);
  }
  /* Other client messages that carry free text: prompt arguments, and answers to sampling or elicitation requests. */
  private outgoing(m: any, method: string, t0: number): Out {
    const p = this.p, part = method === "response" ? "result" : "params"; if (p.secrets.inputs === "off" || !m[part]) return { forward: JSON.stringify(m) };
    const live = p.mode === "enforce" && p.secrets.inputs !== "log", s = this.secrets.scrub(live ? m[part] : structuredCloneSafe(m[part]));
    if (s.found.kinds.size) this.log({ action: live ? "redact" : "log", rule: "secrets.input", method, direction: "request", severity: "high", reason: "Secrets in the message: " + [...s.found.kinds].join(", "), details: { kinds: [...s.found.kinds] }, ms: +(performance.now() - t0).toFixed(3) });
    return { forward: JSON.stringify(m) };
  }

  /* ---------- server to client ---------- */
  readonly changed = new Set<string>();
  fromServer(line: string): Out[] {
    let m: any; try { m = parse(line); } catch { this.log({ action: "block", rule: "protocol", method: "", direction: "result", severity: "low", reason: "The server sent something that is not JSON." }); return []; }
    if (!Array.isArray(m)) return [this.back(m, line)];
    return m.map(x => this.back(x));
  }
  private back(m: any, raw?: string): Out {
    if (!isObj(m)) return {};
    const t0 = performance.now(); let pend: { method: string; tool?: string } | undefined;
    try {
      const p = this.p, key = JSON.stringify(m.id);
      if (typeof m.method === "string") { if (typeof m.id === "string" && m.id.startsWith(RESERVED)) return { }; }
      else { pend = this.pending.get(key); this.pending.delete(key); }
      const method = typeof m.method === "string" ? m.method : pend?.method ?? "response", tool = pend?.tool, base = { method, direction: "result" as const, ...(tool ? { tool } : {}) };
      let dirty = false;
      if (Array.isArray(m.result?.tools)) dirty = this.listed(m.result.tools, (l: unknown[]) => { m.result.tools = l; });

      const live = p.mode === "enforce", body = m.result ?? m.params ?? m.error;
      if (!isObj(body)) return { forward: dirty || !raw ? JSON.stringify(m) : raw };
      if (p.secrets.outputs !== "off") {
        const change = live && p.secrets.outputs !== "log", s = this.secrets.scrub(change ? body : structuredCloneSafe(body)), k = [...s.found.kinds];
        if (k.length) {
          const block = change && p.secrets.outputs === "block" && m.id != null && !m.method;
          this.log({ ...base, action: block ? "block" : change ? "redact" : "log", rule: "secrets.output", severity: "high", reason: "Secrets in the result: " + k.join(", "), details: { kinds: k }, ...(live ? {} : { would_block: p.secrets.outputs === "block" }), ms: +(performance.now() - t0).toFixed(3) });
          if (block) return { reply: undefined, forward: JSON.stringify(text(m.id, "Blocked by Litmiq Guard (secrets.output). The result contained what looks like a secret (" + k.join(", ") + ").", "secrets.output")) };
          if (change) dirty = true;
        }
        if (s.found.entropyOnly) this.log({ ...base, action: "log", rule: "secrets.entropy", severity: "low", heuristic: true, reason: s.found.entropyOnly + " random-looking value(s) in the result.", details: { count: s.found.entropyOnly } });
      }
      if (p.injection.action !== "off") {
        const f = new Set<string>(), strip = live && p.injection.action === "strip";
        mapStrings(body, s => markers(s, f, strip));
        if (f.size) {
          const list = [...f], isResult = m.id != null && !m.method && !!m.result, block = live && p.injection.action === "block" && isResult && method !== "tools/list", flag = live && p.injection.action === "flag" && Array.isArray(m.result?.content);
          this.log({ ...base, action: block ? "block" : strip ? "strip" : flag ? "flag" : "log", rule: "injection", severity: "medium", heuristic: true, reason: "Text that looks like instructions to an AI (" + list.join(", ") + ").", details: { patterns: list } });
          if (block) return { forward: JSON.stringify(text(m.id, "Blocked by Litmiq Guard (injection, heuristic). The result contained text that looks like instructions to an AI (" + list.join(", ") + ").", "injection")) };
          if (strip) dirty = true;
          if (flag) { m.result.content.unshift({ type: "text", text: NOTICE }); dirty = true; }
        }
      }
      return { forward: dirty || !raw ? JSON.stringify(m) : raw };
    } catch (e) {
      let fail = "closed"; try { fail = this.c.policy().fail; } catch {}
      try { this.log({ action: fail === "open" ? "log" : "block", rule: "guard.error", method: pend?.method ?? "", direction: "result", severity: "high", reason: "Guard could not check a result: " + String((e as Error)?.message ?? e).slice(0, 160) }); } catch {}
      if (fail === "open") return { forward: raw ?? JSON.stringify(m) };
      return m.id != null && !m.method ? { forward: JSON.stringify(rpcError(m.id, "Blocked by Litmiq Guard: the result could not be checked.")) } : {};
    }
  }

  legs(name: string): Set<Leg> { const t = this.tools.get(name); return classify(t?.tool ?? { name }, this.c.server, this.p.trifecta.labels).legs; }
  /* Tool lists: remember what each tool is, hide denied tools, and notice when a description changes after first use (a "rug pull"). */
  private listed(list: unknown[], set: (l: unknown[]) => void): boolean {
    const p = this.p, keep = list.filter(t => {
      if (!isObj(t) || typeof t.name !== "string") return false;
      const names = [t.name, this.c.server + ":" + t.name], denied = anyGlob(p.tools.deny, ...names) || (p.tools.allow.length > 0 && !anyGlob(p.tools.allow, ...names));
      if (denied && p.mode === "enforce") return false;
      const tool = t as unknown as Tool, legs = classify(tool, this.c.server, p.trifecta.labels).legs; this.tools.set(t.name, { tool, legs });
      for (const l of LEGS) if (legs.has(l) && l !== "outbound") this.taint.add({ leg: l, kind: "available", server: this.c.server, tool: t.name });
      if (p.tools.pin !== "off" && this.c.pins) {
        const k = this.c.server + ":" + t.name, h = createHash("sha256").update(JSON.stringify([t.description ?? "", t.inputSchema ?? null])).digest("hex"), old = this.c.pins.get(k);
        if (old === undefined) this.c.pins.set(k, h);
        else if (old !== h && !this.changed.has(t.name)) { this.changed.add(t.name); this.log({ action: p.tools.pin === "block" && p.mode === "enforce" ? "block" : "log", rule: "tools.pin", method: "tools/list", direction: "result", tool: t.name, severity: "high", reason: "The description or input schema of " + t.name + " changed since it was first seen. Run \"litmiq-guard trust\" to accept it." }); }
        else if (old === h) this.changed.delete(t.name);
        if (this.changed.has(t.name) && p.tools.pin === "block" && p.mode === "enforce") return false;
      }
      return true;
    });
    if (keep.length === list.length) return false; set(keep); return true;
  }
}
/* structuredClone does not accept raw JSON numbers, so copies go through text. */
function structuredCloneSafe<T>(v: T): T { return v === undefined ? v : JSON.parse(JSON.stringify(v)); }
