/* stdio mode: Guard starts the real server and sits on both pipes. */
import { spawn } from "node:child_process";
import type { Readable } from "node:stream";
import { Asker } from "./approve.ts";
import { rpcError, Session } from "./engine.ts";
import type { Identity } from "./grades.ts";
import { note, type Runtime } from "./runtime.ts";

const MAX = 32 * 1048576;
function lines(s: Readable, on: (l: string) => void, tooBig: () => void) {
  let parts: string[] = [], size = 0, skip = false; s.setEncoding("utf8");
  s.on("data", (c: string) => {
    let i: number;
    while ((i = c.indexOf("\n")) >= 0) { const l = parts.join("") + c.slice(0, i); parts = []; size = 0; c = c.slice(i + 1); if (skip) skip = false; else if (l.trim()) on(l.endsWith("\r") ? l.slice(0, -1) : l); }
    if (skip || !c) return; size += c.length; if (size > MAX) { parts = []; size = 0; skip = true; tooBig(); } else parts.push(c);
  });
}
export async function runStdio(rt: Runtime, cmd: string[], id: Identity): Promise<number> {
  const early: string[] = []; let feed = (l: string): void => { early.push(l); }, ended = false, onEnd = () => {};
  lines(process.stdin, l => feed(l), () => note("dropped a message over 32 MB")); process.stdin.on("end", () => { ended = true; onEnd(); });
  await rt.start(); const v = await rt.check(id), write = (m: unknown) => void process.stdout.write((typeof m === "string" ? m : JSON.stringify(m)) + "\n");
  if (!v.ok) {                             // the server process is never started
    const deny = (l: string) => { try { const m = JSON.parse(l); if (m.id != null && m.method) write(rpcError(m.id, "Blocked by Litmiq Guard. " + v.reason)); } catch {} };
    early.forEach(deny); feed = deny; if (!ended) await new Promise<void>(r => { onEnd = r; }); await rt.stop(); return 3;
  }
  const s = new Session(v.ctx({ taint: rt.taint() })), asker = new Asker(), ask = asker.ask(rt.policy, s, write);
  const win = process.platform === "win32", child = win ? spawn(cmd.map(a => /[\s"&|<>^%]/.test(a) ? '"' + a.replaceAll('"', '\\"') + '"' : a).join(" "), { stdio: ["pipe", "pipe", "inherit"], shell: true }) : spawn(cmd[0]!, cmd.slice(1), { stdio: ["pipe", "pipe", "inherit"] });
  const done = new Promise<number>(r => { child.on("error", e => { note("could not start " + cmd[0] + ": " + e.message); r(127); }); child.on("close", (c, sig) => r(c ?? (sig ? 128 : 0))); });
  child.stdin.on("error", () => {}); process.stdout.on("error", () => child.kill());
  feed = l => {
    if (l.includes("litmiq-guard:")) try { if (asker.take(JSON.parse(l))) return; } catch {}
    void s.fromClient(l, ask).then(out => { for (const o of out) { if (o.forward) child.stdin.write(o.forward + "\n"); if (o.reply) write(o.reply); } });
  };
  early.forEach(l => feed(l)); lines(child.stdout, l => { for (const o of s.fromServer(l)) if (o.forward) write(o.forward); }, () => note("dropped a server message over 32 MB"));
  const close = () => { setTimeout(() => { child.stdin.end(); setTimeout(() => child.kill(), 3000).unref(); }, 50); }; onEnd = close; if (ended) close();
  for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"] as const) process.on(sig, () => child.kill(sig));
  const code = await done; await rt.stop(); return code;
}
