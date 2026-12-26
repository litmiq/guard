/* Reads a policy file. */
import { readFileSync } from "node:fs";
import { parse as yaml } from "yaml";
import { normalize, PolicyError, type Policy } from "./schema.ts";
export * from "./schema.ts";

export function readYaml(path: string): any {
  let text: string; try { text = readFileSync(path, "utf8"); } catch (e) { throw new PolicyError("cannot read " + path + ": " + (e as Error).message); }
  try { return yaml(text, { maxAliasCount: 20 }) ?? {}; } catch (e) { throw new PolicyError(path + " is not valid YAML: " + (e as Error).message.split("\n")[0]); }
}
export const loadPolicy = (path: string): Policy => normalize(readYaml(path));
