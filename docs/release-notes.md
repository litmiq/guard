First public release of Litmiq Guard, an open-source policy firewall for MCP.

- Modes: stdio wrapper, local HTTP proxy (Streamable HTTP and HTTP+SSE), and a team gateway with client tokens
- Policies: server grades, allow and deny lists, tool rules, secret redaction, egress allowlist, lethal trifecta protection, rate limits, injection markers, human approval
- Every decision is logged as one JSON line, without arguments or results

Install: `npx github:litmiq/guard --help`, or `docker run --rm ghcr.io/litmiq/guard`.

Guard reduces risk and is not a guarantee. Read the [threat model](https://github.com/litmiq/guard/blob/main/docs/threat-model.md) first.
