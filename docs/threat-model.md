# Threat model

Guard is a policy layer on the MCP messages that pass through it. It lowers the chance and the damage of common failures. It is not a sandbox and not a guarantee.

## What Guard trusts

- The machine it runs on, the user account, and the policy file
- The MCP client, including that it shows approval questions to a person
- The upstream server configuration, and TLS

It does not trust tool output, tool descriptions, or the model's choice of tool and arguments.

## What it addresses

| Threat | What Guard does | What remains |
| --- | --- | --- |
| A risky or unknown MCP server is added | Checks the Litmiq grade and your lists before the server starts | A grade is a static review of public code, not proof of safety. An npm or PyPI package names its own repository, so a hostile package can point to a well-graded one. Pin the server with `--repo` and use an allowlist |
| Prompt injection leads to data theft (lethal trifecta) | Asks or blocks when a tool that can send data is called after private data and untrusted content were read | Depends on correct tool labels. Data can leave through a tool nobody labeled as outbound, or in the first call before all three legs are present |
| Secrets in results or arguments | Finds known formats and named credentials, then redacts or blocks | Encoded, split or unusual secrets pass. This is not a full DLP product |
| Data sent to an attacker's host | Checks every URL and host-type argument against your allowlist | Guard sees arguments, not network traffic. A server can connect anywhere on its own. Hosts are matched by name, and DNS is not resolved |
| Instructions hidden in tool output | Flags, strips or blocks known patterns | Heuristic. Rephrased or translated text gets through. Never rely on it alone |
| A tool description changes after approval | Compares it with the first version seen | The first version is trusted as is |
| Runaway loops | Rate limits | Counts are per process, or per person in the gateway |

## What it does not address

- **A malicious local server.** It runs as your user and can read files and use the network directly. Use a container or a sandbox for servers you do not trust.
- **Tools that do not use MCP.** An agent's built-in shell, browser or file tools bypass Guard. An agent with a shell can also edit the client config, or read a server's keys.
- **Servers not placed behind Guard.** It only sees what goes through it.
- **A person who approves everything.** Approvals work when they are rare. Tune the labels so they stay that way.

## Design choices

- **Fail closed.** By default an internal error blocks the message. A policy file with an unknown setting stops Guard at start.
- **The log has no content.** Arguments and results are never written. Tool names, server names, destination hosts, rule names and reasons are.
- **One parser.** Checked calls are written again from the parsed form, so duplicate JSON keys cannot mean one thing to Guard and another to the server.
- **Blocked servers never start.** In stdio mode the grade is checked before the process is created.
- **No redirects.** The HTTP proxy never follows one, and refuses requests from other websites and unexpected Host headers.
- **No telemetry.** Without a workspace, the only outside requests are a grade lookup (public repository name, to litmiq.com) and a package lookup (package name, to npm or PyPI). `cache_hours` controls how often. When linked to a workspace, blocked and flagged decisions and a count of allowed calls are sent, never arguments or results.

## Shared trifecta state

A client starts one process per server, so one Guard process sees only part of the picture. By default all Guard processes of one user share which legs were seen in the last 60 minutes, in `~/.litmiq-guard/sessions`. Two unrelated chats therefore share a state, which is the safer mistake. Set `LITMIQ_GUARD_SESSION` to separate them, or `scope: server` to turn sharing off. The gateway keeps the state per client token, in memory, so several gateway replicas do not share it.
