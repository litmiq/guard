/* Destinations named in tool arguments. This sees what the agent asks for, not what the server process connects to on its own. */
import { glob, mapStrings } from "./json.ts";
import type { Policy } from "./policy.ts";

const URLS = /:(?:\/\/|\\\\)[^\s"'<>`]{1,2000}/g, SCHEME = /[a-z][a-z0-9+.-]{1,20}$/i;
const HOSTKEY = /(?:^|_|-)(?:url|uri|link|href|host|hostname|domain|endpoint|webhook|callback|origin|server|address)s?$/i;
const BARE = /^(?:[a-z0-9_](?:[a-z0-9_-]{0,62})\.)+[a-z][a-z0-9-]{1,62}\.?(?::\d{1,5})?(?:[\/?#]\S*)?$|^\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?(?:[\/?#]\S*)?$|^localhost(?::\d{1,5})?(?:[\/?#]\S*)?$|^\[[0-9a-f:.]+\](?::\d{1,5})?(?:[\/?#]\S*)?$/i;
const LOCAL_SCHEMES = new Set(["file:", "data:", "about:", "mailto:", "urn:", "blob:", "javascript:"]);
const METADATA = new Set(["169.254.169.254", "169.254.170.2", "metadata.google.internal", "100.100.100.200", "[fd00:ec2::254]"]);

/* WHATWG parsing settles the usual tricks: credentials before @, decimal or hex addresses, backslashes, mixed case. */
function hostOf(raw: string): string | null {
  try {
    const u = new URL(raw); if (LOCAL_SCHEMES.has(u.protocol)) return null;
    /* Schemes the parser does not treat as web addresses (ws is fine, postgres or ssh are not) keep odd hosts as typed, so they are parsed again as http. */
    const h = /^(?:https?|wss?|ftp):$/.test(u.protocol) ? u.hostname : new URL("http://" + u.host).hostname;
    return h.toLowerCase().replace(/\.$/, "") || "(invalid)";
  } catch { return "(invalid)"; }
}
export function hostsIn(args: unknown): string[] {
  const out = new Set<string>();
  mapStrings(args, (s, key) => {
    if (s.length > 3) {
      for (const f of s.matchAll(URLS)) { const m = (SCHEME.exec(s.slice(Math.max(0, f.index - 21), f.index))?.[0] ?? 'http') + f[0], h = hostOf(m.replace(/[),.;\]]+$/, x => x.includes("]") && m.includes("[") ? x : "")); if (h) out.add(h); }
      const t = s.trim();
      if (t.startsWith("//")) { const h = hostOf("http:" + t); if (h) out.add(h); }
      else if (HOSTKEY.test(key) && BARE.test(t)) { const h = hostOf("http://" + t); if (h) out.add(h); }
    }
    return s;
  });
  return [...out];
}
export function isPrivate(h: string): boolean {
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) return true;
  const m = /^(\d+)\.(\d+)\.\d+\.\d+$/.exec(h);
  if (m) { const a = +m[1]!, b = +m[2]!; return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b < 128) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168); }
  if (h.startsWith("[")) { const v = h.slice(1, -1); return v === "::" || v === "::1" || /^f[cd]/.test(v) || /^fe[89ab]/.test(v) || v.startsWith("::ffff:"); }
  return false;
}
/* "example.com" covers only that host. "*.example.com" covers its subdomains. */
export const hostMatch = (ps: string[], h: string) => ps.some(p => glob(p.replace(/^https?:\/\//, "").replace(/\/.*$/, ""), h));
export interface Egress { verdict: "ok" | "deny" | "private"; host: string; why: string }
export function checkEgress(hosts: string[], p: Policy["egress"]): Egress | null {
  for (const h of hosts) if (hostMatch(p.deny, h)) return { verdict: "deny", host: h, why: "is on the egress denylist" };
  for (const h of hosts) if (METADATA.has(h) && !p.allow.includes(h)) return { verdict: "deny", host: h, why: "is a cloud metadata address" };
  if (p.allow.length) for (const h of hosts) if (!hostMatch(p.allow, h)) return { verdict: "deny", host: h, why: "is not on the egress allowlist" };
  if (p.private_networks !== "allow") for (const h of hosts) if (isPrivate(h) && !hostMatch(p.allow, h)) return { verdict: "private", host: h, why: "is a private network address" };
  return null;
}
