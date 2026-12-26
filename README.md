# Litmiq Guard

**An open-source firewall for MCP.** Guard sits between an AI agent and its MCP servers, checks every tool call and every result against your policy, and blocks, redacts or asks before something goes wrong.

[![CI](https://github.com/litmiq/guard/actions/workflows/ci.yml/badge.svg)](https://github.com/litmiq/guard/actions/workflows/ci.yml) Apache-2.0. One file, no runtime dependencies. Node.js 22 or later.

```
 Claude, Cursor,            ┌──────────────── Litmiq Guard ────────────────┐            MCP servers
 Claude Code, your  ──────► │ server grade · tools · secrets · egress ·    │ ──────►   files, GitHub,
 own agent          ◄────── │ trifecta · rate limits · injection · approval│ ◄──────   web, email, ...
                            └──────────────────┬───────────────────────────┘
                                               ▼
                                  decisions.jsonl (no arguments, no results)
```

Guard reduces risk. It is not a guarantee, and it does not replace a sandbox. The [threat model](docs/threat-model.md) says what it can and cannot stop.

## 60-second quickstart

Put Guard in front of every local server your client already uses:

```bash
npx github:litmiq/guard wrap claude        # Claude Desktop
npx github:litmiq/guard wrap cursor        # Cursor
npx github:litmiq/guard wrap claude-code   # Claude Code, user settings
npx github:litmiq/guard wrap project       # .mcp.json in this folder
```

Restart the client. That is all: the defaults protect you from the first call. `wrap` makes a backup first, `--dry-run` shows the change, and `unwrap` undoes it. It copies Guard to `~/.litmiq-guard/bin`, so nothing is downloaded when a server starts.

By hand, for one server:

```json
{ "mcpServers": { "files": {
  "command": "npx",
  "args": ["-y", "github:litmiq/guard#v0.1.0", "--name", "files", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/Users/me/work"]
} } }
```

In Claude Code: `claude mcp add files -- npx -y github:litmiq/guard#v0.1.0 --name files -- npx -y @modelcontextprotocol/server-filesystem ~/work`

See what happened: `npx github:litmiq/guard logs --blocked`

## What the defaults do

| Check | Default |
| --- | --- |
| Lethal trifecta | Asks you when a tool that can send data runs after private data and untrusted content were read. Blocks if your client cannot ask |
| Secrets in arguments | Blocks the call |
| Secrets in results | Replaces them before the model sees them |
| Cloud metadata addresses | Blocks the call |
| Instructions hidden in results | Adds a warning for the model (heuristic) |
| Changed tool descriptions | Logs it |
| Servers with no Litmiq grade, private network addresses, random-looking text | Logs it |
| Errors inside Guard | Blocks the message (fail closed) |

Everything else is off until you set it. `npx github:litmiq/guard init` writes [a commented policy](examples/policy.yaml) to `~/.litmiq-guard/policy.yaml`.

## Policies

```yaml
version: 1
servers: { min_grade: C, unknown: block, allow: ["@acme/*"] }   # grades come from the public Litmiq index
tools:   { deny: ["delete_*", "github:merge_*"], approve: ["send_*"], pin: block }
secrets: { inputs: block, outputs: redact }
egress:  { allow: ["api.github.com", "*.acme.com"] }            # every URL in the arguments
trifecta:
  action: approve
  labels: { private: ["crm:*"], outbound: ["notes:share_page"], none: ["docs:search"] }
rate_limits: { calls_per_minute: 60, tools: { "send_*": 5 } }
injection: { action: flag }                                     # off, log, flag, strip or block
fail: closed
```

- **Try it first:** `mode: monitor` changes nothing and logs what would have been blocked.
- **Trifecta labels:** Guard guesses what each tool does from its name. Run `litmiq-guard inspect -- <server command>` to see the guesses, and correct them under `trifecta.labels`.
- **Approvals:** Guard asks through MCP elicitation, so the question shows up in clients that support it. For others, `approval: { method: command, command: [...] }` runs your own script. It gets JSON on stdin, and exit code 0 means yes. No answer means no.
- **Redaction and editing files:** if an agent reads a file with a secret and saves it again, the placeholder would replace the real value. Guard blocks arguments that contain its own placeholder for this reason.
- **Mistakes are loud:** an unknown setting stops Guard at start. `litmiq-guard check policy.yaml` validates a file, in CI too.

More: [strict](examples/strict.yaml), [monitor](examples/monitor.yaml), [gateway](examples/gateway.yaml).

## Remote servers

```bash
litmiq-guard http --upstream https://mcp.example.com/mcp --header-env Authorization=EXAMPLE_AUTH
```

Point the client to `http://127.0.0.1:8787/mcp`. Streamable HTTP and the older HTTP+SSE transport (`/sse`) both work. Guard passes on the client's own Authorization header, or adds one from an environment variable. Browser sign-in (OAuth) that depends on the server's own address may not work through a proxy, so use a token there. Any program on your machine can use a local proxy while it runs.

## Gateway for a team

`litmiq-guard gateway --config gateway.yaml` puts several remote servers behind one address. Each person has a token, the real server keys stay on the gateway, and trifecta state is tracked per person across all servers. It serves HTTP, so put it behind TLS. stdio servers are not supported in the gateway yet.

```bash
docker run --rm -p 127.0.0.1:8787:8787 -v ./gateway.yaml:/config.yaml:ro -v guard-data:/data -e GUARD_TOKEN_ALICE -e GITHUB_MCP_AUTH \
  ghcr.io/litmiq/guard gateway --config /config.yaml --host 0.0.0.0
```

## The log

One JSON object per line in `~/.litmiq-guard/decisions.jsonl`. Arguments and results are never written.

```json
{"ts":"2026-12-26T03:12:09.114Z","server":"mail","tool":"send_email","action":"block","rule":"trifecta","severity":"high","reason":"Lethal trifecta: this session has read private data (files:read_file) and untrusted content (web:fetch), and send_email can send data out.","ms":0.21}
```

## Speed

Measured with `npm run bench` on a shared 8-core Linux box, every check on:

| Message size | Median | 99th percentile |
| --- | --- | --- |
| 1 KB | under 0.1 ms | under 1.5 ms |
| 10 KB | under 0.5 ms | under 1.5 ms |
| 100 KB | about 3 ms | under 9 ms |

Cost grows with size: a 1 MB result takes about 33 ms. The grade lookup happens once, before the server starts, and is cached for a day.

## Free, and what the Litmiq workspace adds

Guard and every policy in it are free and open source, with no account. The optional [Litmiq workspace](https://litmiq.com/guard/) is a paid product for companies that want one policy for all their Guards, a shared feed of what was blocked, and alerts:

```bash
litmiq-guard enroll <token>      # from app.litmiq.com/guard
```

A linked Guard follows the workspace policy instead of the local file, and sends blocked and flagged decisions plus a count of allowed calls. It never sends arguments or results. Delete `~/.litmiq-guard/credentials.json` to unlink. If the workspace cannot be reached, the last policy keeps working. A workspace policy can never set the approval command or the log file, so it cannot run a program on your machine. The link is not tamper-proof: someone who controls the machine can remove Guard.

Companies that already use the [Litmiq policy API](https://app.litmiq.com/docs/policy) can set `servers: { policy_api: true }` and the variable `LITMIQ_API_KEY`. Guard then asks it before a server starts.

## Development

```bash
npm ci && npm test && npm run bench
```

The tests run the real program between the official MCP SDK's client and server, over stdio, Streamable HTTP and SSE. `dist/cli.js` is committed so `npx github:` works without a build. CI checks that it matches the source.

Questions and false positives are welcome in [issues](https://github.com/litmiq/guard/issues). For a vulnerability, see [SECURITY.md](SECURITY.md).

Not affiliated with Anthropic, Anysphere or GitHub. Their product names belong to them.
