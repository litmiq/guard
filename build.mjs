// One self-contained file, so "npx github:litmiq/guard" needs no install step and no runtime dependencies.
import { build } from "esbuild";
import { readFileSync, chmodSync } from "node:fs";
const { version } = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8"));
await build({ entryPoints: ["src/cli.ts"], outfile: "dist/cli.js", bundle: true, platform: "node", format: "esm", target: "node22", loader: { ".yaml": "text" }, legalComments: "inline",
  define: { __VERSION__: JSON.stringify(version) }, banner: { js: "#!/usr/bin/env node\nimport { createRequire as __cr } from \"node:module\"; const require = __cr(import.meta.url);" } });
chmodSync("dist/cli.js", 0o755);
