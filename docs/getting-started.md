# Getting Started with Litmiq Guard

Litmiq is a security grading and monitoring platform for Model Context Protocol (MCP) servers and AI agents. It scans repositories for static security review signals, publishes A+ to F scorecards and an open specification, enforces runtime tool-call policy with Guard, and monitors teams' MCP inventories continuously.

Litmiq Guard is an Apache-2.0 open-source MCP runtime firewall that enforces your security policy on every tool call between AI agents and MCP servers.

## Quick Start

```bash
# Wrap Claude Desktop MCP servers with policy enforcement
npx github:litmiq/guard wrap claude

# Wrap Cursor MCP servers
npx github:litmiq/guard wrap cursor
```

## Key Controls

- **Minimum MCP-Score grade gate:** Block or prompt on servers below your chosen MCP-Score threshold.
- **Secret redaction:** Strip credentials and tokens before they cross tool boundaries.
- **Egress controls:** Restrict outbound domains and destinations.
- **Lethal trifecta checks:** Flag combinations of private data, untrusted input, and external egress.
- **Human approvals:** Require explicit approval for sensitive tool calls.

See [threat-model.md](threat-model.md) and https://litmiq.com/guard/ for architecture details. Litmiq Guard is a runtime control layer that lowers risk, not a guarantee.
