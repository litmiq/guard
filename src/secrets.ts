/* Secret detection: known formats, credentials inside assignments, and a separate entropy signal.
 * Best effort. A secret that is split, encoded or in an unknown format can pass. */
import { mapStrings } from "./json.ts";
import type { Policy } from "./policy.ts";

/* Every expression is bounded, so matching stays linear in the size of the text. The words after it are a fast check: without one of them, the expression is skipped. */
type Format = [string, RegExp, string[]?];
const FORMATS: Format[] = [
  ["aws_access_key", /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g, ["AKIA", "ASIA"]],
  ["github_token", /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b/g, ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"]],
  ["gitlab_token", /\bgl(?:pat|dt|rt|cbt|ptt|ft|soat)-[A-Za-z0-9_-]{20,100}/g, ["glpat-", "gldt-", "glrt-", "glcbt-", "glptt-", "glft-", "glsoat-"]],
  ["slack_token", /\bxox[abeoprs]-[A-Za-z0-9-]{10,250}/g, ["xox"]],
  ["slack_webhook", /hooks\.slack\.com\/(?:services|workflows)\/[A-Za-z0-9+\/]{20,120}/g, ["hooks.slack.com"]],
  ["anthropic_key", /\bsk-ant-[A-Za-z0-9_-]{24,200}/g, ["sk-ant-"]],
  ["openai_key", /\bsk-(?:proj-|svcacct-|admin-)[A-Za-z0-9_-]{24,250}|\bsk-[A-Za-z0-9]{32,64}\b/g, ["sk-"]],
  ["stripe_key", /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,250}\b|\bwhsec_[A-Za-z0-9+\/=]{24,100}/g, ["sk_", "rk_", "whsec_"]],
  ["google_api_key", /\bAIza[A-Za-z0-9_-]{35}/g, ["AIza"]],
  ["google_oauth", /\bGOCSPX-[A-Za-z0-9_-]{20,60}|\bya29\.[A-Za-z0-9_-]{20,500}/g, ["GOCSPX-", "ya29."]],
  ["npm_token", /\bnpm_[A-Za-z0-9]{36}\b/g, ["npm_"]],
  ["pypi_token", /\bpypi-[A-Za-z0-9_-]{50,250}/g, ["pypi-"]],
  ["huggingface_token", /\bhf_[A-Za-z0-9]{30,60}\b/g, ["hf_"]],
  ["sendgrid_key", /\bSG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{32,64}/g, ["SG."]],
  ["telegram_bot_token", /\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b/g, [":AA"]],
  ["digitalocean_token", /\bdo[oprt]_v1_[a-f0-9]{64}\b/g, ["_v1_"]],
  ["linear_key", /\blin_(?:api|oauth)_[A-Za-z0-9]{32,64}\b/g, ["lin_"]],
  ["notion_token", /\bntn_[A-Za-z0-9]{40,60}\b/g, ["ntn_"]],
  ["jwt", /\beyJ[A-Za-z0-9_-]{10,2000}\.eyJ[A-Za-z0-9_-]{10,4000}\.[A-Za-z0-9_-]{16,1000}/g, ["eyJ"]],
];
/* The credential part only: the part before and after it stays readable. */
const URL_PASSWORD = /:\/\/[^\s:\/@"'<>]{0,100}:([^\s\/@"'<>]{3,200})@/g;
const AUTH_HEADER = /\b(?:bearer|basic)\s{1,4}([A-Za-z0-9._~+\/=-]{20,2000})/gi;
const NAMES = "pass(?:word|wd|phrase)|secret(?:[_-]?(?:access)?[_-]?key)?|client[_-]?secret|api[_-]?key|private[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|bot[_-]?token";
const ASSIGNED = new RegExp("(?:" + NAMES + ")[\"']?\\s{0,4}(?:=|:|=>)\\s{0,4}[\"']?([^\\s\"'`,;<>{}()\\[\\]]{8,300})", "gi");
const FIELD = new RegExp("(?:^|[_-])(?:" + NAMES + ")$", "i");
const LONG = /(?<![A-Za-z0-9+\/_-])[A-Za-z0-9+\/_-]{32,200}={0,2}/g;
const DUMMY = /^(?:x{4,}|\*{4,}|\.{3,}|<.*>|\$\{?.*|%.*%|\{\{.*|process\.env.*|os\.environ.*|env[.:].*|your[_-].*|example.*|changeme.*|placeholder.*|redacted.*|\[redacted.*|null|none|undefined|true|false|string|required|optional)/i;
export const MARK = "[REDACTED-BY-GUARD:";

export function entropy(s: string): number {
  const n = new Map<string, number>(); for (const c of s) n.set(c, (n.get(c) ?? 0) + 1);
  let e = 0; for (const v of n.values()) { const p = v / s.length; e -= p * Math.log2(p); } return e;
}
const kinds = (s: string) => +/[a-z]/.test(s) + +/[A-Z]/.test(s) + +/\d/.test(s) + +/[^A-Za-z0-9]/.test(s);
const looksRandom = (s: string) => /[a-z]/.test(s) && /[A-Z]/.test(s) && /\d/.test(s) && !/^[a-f0-9-]+$/i.test(s) && (s.match(/\//g)?.length ?? 0) < 3 && entropy(s) >= 4.5;
/* A value next to a credential name: random-looking, or a mixed password. Plain words such as "password: required" are left alone. */
const credential = (s: string) => !DUMMY.test(s) && !s.startsWith(MARK) && ((s.length >= 16 && entropy(s) >= 3.3 && kinds(s) >= 2) || (s.length >= 8 && kinds(s) >= 3 && /\d/.test(s)));

/* A scan instead of an expression: a key block runs to its END line, or up to 20,000 characters when the end is missing. */
function privateKeys(s: string, hit: (m: string) => string): string {
  const begin = /-----BEGIN (?:[A-Z0-9]{2,12} ){0,3}PRIVATE KEY(?: BLOCK)?-----/g; let out = "", at = 0, m: RegExpExecArray | null;
  while ((m = begin.exec(s))) { const e = s.indexOf("-----END ", begin.lastIndex), close = e < 0 ? -1 : s.indexOf("-----", e + 9), end = close < 0 || close - m.index > 20000 ? Math.min(s.length, m.index + 20000) : close + 5; out += s.slice(at, m.index) + hit(s.slice(m.index, end)); at = end; begin.lastIndex = end; }
  return at ? out + s.slice(at) : s;
}

export interface Found { kinds: Set<string>; entropyOnly: number }
export class Secrets {
  private formats: Format[];
  private ok: RegExp[];
  private entropyMode: Policy["secrets"]["entropy"];
  constructor(p: Policy["secrets"]) {
    this.formats = [...p.custom.map((c): Format => [c.name, new RegExp(c.pattern, "g")]), ...FORMATS];
    this.ok = p.allow.map(a => { try { return new RegExp(a); } catch { throw new Error("secrets.allow has an invalid expression"); } });
    this.entropyMode = p.entropy;
  }
  private allowed(s: string) { return this.ok.some(r => r.test(s)); }

  text(s: string, key: string, f: Found): string {
    if (s.length < 8) return s;
    let out = s;
    const hit = (kind: string, m: string) => { if (this.allowed(m)) return m; f.kinds.add(kind); return MARK + kind + "]"; };
    const inner = (kind: string, test: (v: string) => boolean) => (m: string, v: string) => { if (!test(v)) return m; const r = hit(kind, v); if (r === v) return m; const i = m.lastIndexOf(v); return m.slice(0, i) + r + m.slice(i + v.length); };
    if (key && FIELD.test(key) && credential(s) && !/\s/.test(s)) return hit("credential_field", s);
    for (const [k, re, need] of this.formats) if (!need || need.some(n => s.includes(n))) out = out.replace(re, m => m ? hit(k, m) : m);
    if (out.includes("PRIVATE KEY")) out = privateKeys(out, m => hit("private_key", m));
    if (out.includes("://")) out = out.replace(URL_PASSWORD, inner("url_password", v => !DUMMY.test(v) && !v.startsWith(MARK)));
    const low = out.toLowerCase();
    if (low.includes("bearer") || low.includes("basic")) out = out.replace(AUTH_HEADER, inner("auth_header", v => /\d/.test(v) && !DUMMY.test(v)));
    if (["pass", "secret", "key", "token"].some(n => low.includes(n))) out = out.replace(ASSIGNED, inner("credential", credential));
    if (this.entropyMode !== "off") out = out.replace(LONG, (m, at: number, all: string) => {
      if (!looksRandom(m) || /sha\d{3}-$/.test(all.slice(Math.max(0, at - 7), at)) || /^sha\d{3}-/.test(m) || all.slice(Math.max(0, at - 19), at) === MARK || this.allowed(m)) return m;
      if (this.entropyMode === "enforce") return hit("high_entropy", m);
      f.entropyOnly++; return m;
    });
    return out;
  }
  /* Cleans the value in place and says what was found. */
  scrub(v: unknown): { value: unknown; found: Found } {
    const found: Found = { kinds: new Set(), entropyOnly: 0 };
    const value = mapStrings(v, (s, k) => this.text(s, k, found), k => { if (k.length >= 16) this.text(k, "", found); });
    return { value, found };
  }
}
