/* HTTP proxy and gateway: Streamable HTTP, plus the older HTTP+SSE transport. */
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server as HttpServer, type ServerResponse } from "node:http";
import { Asker } from "./approve.ts";
import { parse } from "./json.ts";
import { rpcError, Rates, Session, type Out } from "./engine.ts";
import { identifyUrl } from "./grades.ts";
import { note, type Runtime, type Server } from "./runtime.ts";
import { PolicyError } from "./policy.ts";
import type { Taint } from "./trifecta.ts";
import { MemoryTaint } from "./trifecta.ts";

export interface Upstream { name: string; url: string; repo?: string; headers: Record<string, string> }
export interface Client { name: string; hash: string }
export interface HttpOptions { host: string; port: number; upstreams: Upstream[]; clients: Client[]; origins: string[]; single: boolean }
const LOOP = new Set(["127.0.0.1", "localhost", "[::1]", "::1"]), MAX = 32 * 1048576;
export const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const same = (a: string, b: string) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
/* Only what MCP needs goes upstream. Cookies and unknown headers stay here. */
const UP = ["accept", "content-type", "authorization", "mcp-session-id", "mcp-protocol-version", "mcp-method", "mcp-name", "last-event-id"], DOWN = ["mcp-session-id", "mcp-protocol-version", "www-authenticate", "retry-after", "allow"];

/* Reads the gateway block of the policy file. Secrets come from environment variables, or as a SHA-256 for client tokens. */
export function gatewayConfig(doc: any): HttpOptions {
  const g = doc?.gateway, bad = (m: string): never => { throw new PolicyError("gateway: " + m); }; if (!g || typeof g !== "object") bad("the policy file needs a gateway block");
  for (const k of Object.keys(g)) if (!["listen", "allowed_origins", "clients", "servers"].includes(k)) bad("unknown setting " + k);
  const m = /^(.*):(\d{1,5})$/.exec(String(g.listen ?? "127.0.0.1:8787")) ?? bad("listen must be host:port"), env = (n: unknown): string => { const v = typeof n === "string" ? process.env[n] : undefined; return v ? v : bad("environment variable " + String(n) + " is not set"); };
  const clients = (g.clients ?? []).map((c: any): Client => { if (!/^[\w.@-]{1,60}$/.test(c?.name ?? "")) bad("each client needs a simple name"); if (c.token_sha256) { if (!/^[a-f0-9]{64}$/i.test(c.token_sha256)) bad("token_sha256 must be 64 hex characters"); return { name: c.name, hash: c.token_sha256.toLowerCase() }; } const t = env(c.token_env); if (t.length < 24) bad("the token of " + c.name + " must have at least 24 characters"); return { name: c.name, hash: sha(t) }; });
  const upstreams = Object.entries(g.servers ?? {}).map(([name, s]: [string, any]): Upstream => { if (!/^[\w-]{1,60}$/.test(name)) bad("server names use letters, digits, - and _"); return { name, url: checkUrl(s?.url), ...(s.repo ? { repo: s.repo } : {}), headers: Object.fromEntries(Object.entries(s.headers_env ?? {}).map(([h, v]) => [h.toLowerCase(), env(v)])) }; });
  if (!upstreams.length) bad("add at least one server"); if (new Set(clients.map((c: Client) => c.name)).size !== clients.length) bad("client names must be unique");
  if (!clients.length) bad("add at least one client with token_env or token_sha256");
  return { host: m![1]!, port: +m![2]!, upstreams, clients, origins: g.allowed_origins ?? [], single: false };
}
export function checkUrl(u: unknown): string { let x: URL; try { x = new URL(String(u)); } catch { throw new PolicyError("not a valid server URL: " + String(u)); } if (x.protocol !== "https:" && !(x.protocol === "http:")) throw new PolicyError("server URLs must be http or https"); if (x.protocol === "http:" && !LOOP.has(x.hostname)) note("warning: " + x.host + " is reached without TLS"); return x.toString(); }

interface Live { s: Session; owner: string; up: string; at: number }
interface Target { u: Upstream; v: Server }
export async function serveHttp(rt: Runtime, o: HttpOptions): Promise<HttpServer> {
  if (!LOOP.has(o.host) && !o.clients.length) throw new PolicyError("listening on " + o.host + " needs client tokens: use gateway mode");
  await rt.start(); const targets = new Map<string, Target>();
  for (const u of o.upstreams) targets.set(u.name, { u, v: await rt.check(identifyUrl(u.url, { name: u.name, ...(u.repo ? { repo: u.repo } : {}) })) });
  const sessions = new Map<string, Live>(), stateless = new Map<string, Live>(), taints = new Map<string, Taint>(), rates = new Map<string, Rates>(), asker = new Asker(), legacy = new Map<string, Live & { url: string }>();
  const per = <T>(m: Map<string, T>, k: string, f: () => T) => { let v = m.get(k); if (!v) m.set(k, v = f()); return v; };
  const sweep = setInterval(() => { const old = Date.now() - 864e5; for (const m of [sessions, stateless, legacy]) for (const [k, v] of m) if (v.at < old) m.delete(k); }, 6e5); sweep.unref();
  /* One person's sessions share a trifecta state and rate limits across every server behind the gateway. */
  const fresh = (t: Target, who: string): Live => ({ owner: who, up: t.u.name, at: Date.now(), s: new Session(t.v.ctx({ ...(o.single ? {} : { client: who }), taint: per(taints, rt.policy().trifecta.scope === "machine" ? who : who + "|" + t.u.name, () => o.single ? rt.taint() : new MemoryTaint()), rates: per(rates, who + "|" + t.u.name, () => new Rates()) })) });
  const end = (r: ServerResponse, status: number, body: unknown, h: Record<string, string> = {}) => { if (r.headersSent) return void r.end(); r.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store", ...h }); r.end(JSON.stringify(body)); };
  const body = (q: IncomingMessage) => new Promise<string>((ok, no) => { const c: Buffer[] = []; let n = 0; q.on("data", (b: Buffer) => { n += b.length; if (n > MAX) { no(new Error("too_large")); q.destroy(); } else c.push(b); }); q.on("end", () => ok(Buffer.concat(c).toString("utf8"))); q.on("error", no); });

  async function handle(q: IncomingMessage, r: ServerResponse): Promise<void> {
    const url = new URL(q.url ?? "/", "http://x"), host = (q.headers.host ?? "").replace(/:\d+$/, "").toLowerCase(), origin = q.headers.origin;
    if (url.pathname === "/healthz") return end(r, 200, { ok: true });
    if (LOOP.has(o.host) && !LOOP.has(host)) return end(r, 403, { error: "host" });            // stops DNS rebinding
    if (origin && !o.origins.includes(origin)) { let h = ""; try { h = new URL(origin).hostname; } catch {} if (!(LOOP.has(o.host) && LOOP.has(h))) return end(r, 403, { error: "origin" }); }
    let who = "local";
    if (o.clients.length) { const t = sha((q.headers.authorization ?? "").replace(/^Bearer\s+/i, "")), c = o.clients.find(c => same(c.hash, t)); if (!c) return end(r, 401, { error: "unauthorized" }, { "WWW-Authenticate": "Bearer" }); who = c.name; }
    const seg = url.pathname.split("/").filter(Boolean), t = o.single ? [...targets.values()][0]! : targets.get(seg.shift() ?? ""), path = seg.join("/");
    if (!t || !["mcp", "sse", "message", ""].includes(path)) return end(r, 404, { error: "not_found" });
    const headers: Record<string, string> = { "accept-encoding": "identity", "user-agent": "litmiq-guard" }; for (const k of UP) { const v = q.headers[k]; if (typeof v === "string" && !(k === "authorization" && o.clients.length)) headers[k] = v; } Object.assign(headers, t.u.headers);
    const ac = new AbortController(); r.on("close", () => ac.abort());
    if (path === "sse") return q.method === "GET" ? openLegacy(t, who, headers, r, ac) : end(r, 405, { error: "method" });
    if (path === "message") return postLegacy(q, r, url, who, headers);

    const sid = typeof q.headers["mcp-session-id"] === "string" ? q.headers["mcp-session-id"] : "", key = t.u.name + "|" + sid; let live = sid ? sessions.get(key) : undefined;
    if (live && live.owner !== who) return end(r, 403, { error: "session_owner" });
    if (!live) live = sid ? fresh(t, who) : per(stateless, who + "|" + t.u.name, () => fresh(t, who)); if (sid) sessions.set(key, live); live.at = Date.now();
    if (q.method === "GET" || q.method === "DELETE") { if (!t.v.ok) return end(r, 403, rpcError(null, "Blocked by Litmiq Guard. " + t.v.reason)); const x = await go(t.u.url, { method: q.method, headers, signal: ac.signal }); if (q.method === "DELETE") sessions.delete(key); return relay(x, live, r, [], null); }
    if (q.method !== "POST") return end(r, 405, { error: "method" }, { Allow: "GET, POST, DELETE" });
    const raw = await body(q); let m: any; try { m = parse(raw); } catch { return end(r, 400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }); }
    if (asker.take(m)) { r.writeHead(202); r.end(); return; }
    if (!t.v.ok) return end(r, 200, rpcError(m?.id, "Blocked by Litmiq Guard. " + t.v.reason));
    /* A session starts at initialize, so each one keeps its own state even before the server names it. */
    const init = !Array.isArray(m) && m?.method === "initialize"; if (init && !sid) live = fresh(t, who);
    let sse = false; const canStream = /text\/event-stream/.test(q.headers.accept ?? "");
    const send = canStream ? (x: unknown) => { if (!sse) { sse = true; r.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-store", ...(sid ? { "Mcp-Session-Id": sid } : {}) }); } r.write("event: message\ndata: " + JSON.stringify(x) + "\n\n"); } : null;
    const s = live.s, out: Out[] = await s.fromClient(raw, asker.ask(rt.policy, s, send)), fwd = out.flatMap(x => x.forward ? [x.forward] : []), replies = out.flatMap(x => x.reply ? [x.reply] : []);
    if (!fwd.length) { if (sse) { for (const x of replies) send!(x); return void r.end(); } if (!replies.length) { r.writeHead(202); return void r.end(); } return end(r, 200, Array.isArray(m) ? replies : replies[0]); }
    const x = await go(t.u.url, { method: "POST", headers: { ...headers, "content-type": "application/json", accept: "application/json, text/event-stream" }, body: Array.isArray(m) ? "[" + fwd.join(",") + "]" : fwd[0]!, signal: ac.signal });
    const got = x.headers.get("mcp-session-id"); if (init && x.ok) { if (got) sessions.set(t.u.name + "|" + got, live); else stateless.set(who + "|" + t.u.name, live); }
    return relay(x, live, r, replies, sse ? send : null);
  }
  const go = async (u: string, i: RequestInit) => { const x = await fetch(u, { ...i, redirect: "manual" }); if (x.status >= 300 && x.status < 400) { await x.body?.cancel(); throw new Error("the server answered with a redirect, which Guard does not follow"); } return x; };
  const down = (x: Response) => Object.fromEntries(DOWN.flatMap(k => { const v = x.headers.get(k); return v ? [[k, v]] : []; }));
  async function relay(x: Response, live: Live, r: ServerResponse, extra: unknown[], started: ((m: unknown) => void) | null) {
    const type = x.headers.get("content-type") ?? "";
    if (/text\/event-stream/i.test(type) && x.body) {
      if (!r.headersSent) { r.writeHead(x.status, { ...down(x), "Content-Type": "text/event-stream", "Cache-Control": "no-store" }); r.flushHeaders(); } for (const e of extra) r.write("data: " + JSON.stringify(e) + "\n\n");
      await events(x.body, e => { live.at = Date.now(); if (!e.data) { if (e.raw) r.write(e.raw + "\n\n"); return; } const f = live.s.fromServer(e.data).flatMap(o => o.forward ? [o.forward] : []); if (f.length) for (const d of f) r.write(e.head + "data: " + d + "\n\n"); else if (e.head.includes("id:")) r.write(e.head.replace(/^event:.*\n/m, "") + "data:\n\n"); }); return void r.end();
    }
    const t = await limited(x);
    if (/json/i.test(type) && t.trim()) {
      const f = live.s.fromServer(t).flatMap(o => o.forward ? [o.forward] : []); for (const e of extra) f.push(JSON.stringify(e));
      if (started) { for (const d of f) r.write("event: message\ndata: " + d + "\n\n"); return void r.end(); }
      r.writeHead(x.status, { ...down(x), "Content-Type": "application/json", "Cache-Control": "no-store" }); return void r.end(f.length > 1 || t.trimStart().startsWith("[") ? "[" + f.join(",") + "]" : f[0] ?? "");
    }
    if (started) { started(rpcError(null, "The server answered with HTTP " + x.status + ".")); return void r.end(); }
    if (extra.length && x.ok) return end(r, 200, extra.length > 1 ? extra : extra[0]);
    /* Anything else is an error page or an empty answer. Its text does not reach the client unchecked. */
    r.writeHead(x.status, down(x)); r.end(x.ok ? "" : "The MCP server answered with HTTP " + x.status + ".");
  }
  const limited = async (x: Response) => { let n = 0; const c: Uint8Array[] = []; if (x.body) for await (const b of x.body as unknown as AsyncIterable<Uint8Array>) { n += b.length; if (n > MAX) throw new Error("the server's answer is over 32 MB"); c.push(b); } return Buffer.concat(c).toString("utf8"); };

  /* ---------- the older HTTP+SSE transport ---------- */
  async function openLegacy(t: Target, who: string, headers: Record<string, string>, r: ServerResponse, ac: AbortController) {
    if (!t.v.ok) return end(r, 403, rpcError(null, "Blocked by Litmiq Guard. " + t.v.reason));
    const x = await go(t.u.url, { headers: { ...headers, accept: "text/event-stream" }, signal: ac.signal }); if (!x.ok || !x.body || !/event-stream/.test(x.headers.get("content-type") ?? "")) return relay(x, fresh(t, who), r, [], null);
    const live = { ...fresh(t, who), url: "" }, id = randomBytes(24).toString("hex"); legacy.set(id, live); r.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-store" }); r.flushHeaders(); r.on("close", () => legacy.delete(id));
    streams.set(id, r);
    await events(x.body, e => {
      if (/^event:\s*endpoint\s*$/m.test(e.head)) { const u = new URL(e.data, t.u.url); if (u.origin !== new URL(t.u.url).origin) { note("BLOCKED: the server tried to move messages to another host"); ac.abort(); return void r.end(); } live.url = u.toString(); r.write("event: endpoint\ndata: " + (o.single ? "" : "/" + t.u.name) + "/message?s=" + id + "\n\n"); return; }
      if (!e.data) { if (e.raw) r.write(e.raw + "\n\n"); return; } for (const f of live.s.fromServer(e.data)) if (f.forward) r.write(e.head + "data: " + f.forward + "\n\n");
    }); streams.delete(id); r.end();
  }
  const streams = new Map<string, ServerResponse>();
  async function postLegacy(q: IncomingMessage, r: ServerResponse, url: URL, who: string, headers: Record<string, string>) {
    const id = url.searchParams.get("s") ?? "", live = legacy.get(id), st = streams.get(id); if (q.method !== "POST" || !live || !live.url || live.owner !== who || !st) return end(r, 404, { error: "session" }); live.at = Date.now();
    const raw = await body(q), send = (x: unknown) => void st.write("event: message\ndata: " + JSON.stringify(x) + "\n\n"); try { if (asker.take(parse(raw))) { r.writeHead(202); return void r.end(); } } catch {}
    r.writeHead(202); r.end();             // answers arrive on the event stream, so an approval cannot hold this request open
    for (const x of await live.s.fromClient(raw, asker.ask(rt.policy, live.s, send))) { if (x.reply) send(x.reply); if (x.forward) { const id2 = (() => { try { return parse(x.forward!).id; } catch { return null; } })(); try { const z = await go(live.url, { method: "POST", headers: { ...headers, "content-type": "application/json" }, body: x.forward }); await z.body?.cancel(); if (!z.ok && id2 != null) send(rpcError(id2, "The server answered with HTTP " + z.status + ".")); } catch (e) { if (id2 != null) send(rpcError(id2, "The server could not be reached.")); } } }
  }

  const srv = createServer((q, r) => { handle(q, r).catch(e => { const m = String(e?.message ?? e); if (r.destroyed || e?.name === "AbortError") return; if (r.headersSent) return void r.end(); end(r, m === "too_large" ? 413 : 502, rpcError(null, m === "too_large" ? "The message is too large." : "Litmiq Guard could not reach the MCP server: " + m.slice(0, 160))); }); });
  srv.requestTimeout = 0; srv.on("close", () => clearInterval(sweep));
  await new Promise<void>((ok, no) => { srv.once("error", no); srv.listen(o.port, o.host.replace(/^\[|\]$/g, ""), ok); }); return srv;
}

interface Ev { head: string; data: string; raw: string }
async function events(b: ReadableStream<Uint8Array>, on: (e: Ev) => void) {
  const d = new TextDecoder(); let buf = "";
  const take = (block: string) => { let head = ""; const data: string[] = []; for (const l of block.split("\n")) { if (l.startsWith("data:")) data.push(l.slice(l[5] === " " ? 6 : 5)); else if (/^(?:event|id|retry):/.test(l)) head += l + "\n"; } on({ head, data: data.join("\n"), raw: data.length ? "" : head ? head.trimEnd() : block.startsWith(":") ? ": keep-alive" : "" }); };
  for await (const c of b as unknown as AsyncIterable<Uint8Array>) {
    buf += d.decode(c, { stream: true }); if (buf.includes("\r")) { const hold = buf.endsWith("\r") ? "\r" : ""; buf = (hold ? buf.slice(0, -1) : buf).replace(/\r\n?/g, "\n") + hold; }
    let i: number; while ((i = buf.indexOf("\n\n")) >= 0) { const k = buf.slice(0, i); buf = buf.slice(i + 2); if (k) take(k); } if (buf.length > MAX) throw new Error("the server sent an event over 32 MB");
  }
}
