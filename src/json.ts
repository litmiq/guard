/* JSON helpers. Numbers that JavaScript cannot hold exactly are kept as raw JSON, so a proxied message never loses precision. */
type RawJSON = { rawJSON: string };
const J = JSON as unknown as { rawJSON(s: string): RawJSON; isRawJSON(v: unknown): boolean };
const BIG = /\d{16}/;

export function parse(line: string): any {
  if (!BIG.test(line)) return JSON.parse(line);
  return JSON.parse(line, function (this: unknown, _k: string, v: unknown, ctx?: { source?: string }) {
    if (typeof v === "number" && ctx?.source && ctx.source.length > 15 && String(v) !== ctx.source) return J.rawJSON(ctx.source);
    return v;
  } as (k: string, v: unknown) => unknown);
}
export const isObj = (v: unknown): v is Record<string, any> => typeof v === "object" && v !== null && !Array.isArray(v) && !J.isRawJSON(v);

/* Visits every string in a value, object keys included, and writes back what fn returns. Binary payloads (image and audio data, blobs) are skipped.
 * Iterative, so deep nesting cannot overflow the stack. Returns the replacement for a bare string root. */
export function mapStrings(root: unknown, fn: (s: string, key: string) => string, onKey?: (k: string) => void): unknown {
  if (typeof root === "string") return fn(root, "");
  const stack: unknown[] = [root];
  while (stack.length) {
    const v = stack.pop();
    if (Array.isArray(v)) {
      for (let i = 0; i < v.length; i++) { const x = v[i]; if (typeof x === "string") { const n = fn(x, ""); if (n !== x) v[i] = n; } else if (x && typeof x === "object") stack.push(x); }
    } else if (isObj(v)) {
      const binary = typeof v.mimeType === "string";
      for (const k of Object.keys(v)) {
        onKey?.(k);
        const x = v[k];
        if (typeof x === "string") { if (binary && (k === "data" || k === "blob")) continue; const n = fn(x, k); if (n !== x) v[k] = n; }
        else if (x && typeof x === "object") stack.push(x);
      }
    }
  }
  return root;
}

/* Glob with * only, matched without regular expressions, case-insensitive. */
export function glob(pattern: string, value: string): boolean {
  const p = pattern.toLowerCase(), s = value.toLowerCase();
  let i = 0, j = 0, star = -1, mark = 0;
  while (i < s.length) {
    if (j < p.length && p[j] === "*") { star = j++; mark = i; }
    else if (j < p.length && p[j] === s[i]) { i++; j++; }
    else if (star >= 0) { j = star + 1; i = ++mark; }
    else return false;
  }
  while (p[j] === "*") j++;
  return j === p.length;
}
export const anyGlob = (ps: string[], ...vs: string[]) => ps.some(p => vs.some(v => v !== "" && glob(p, v)));
