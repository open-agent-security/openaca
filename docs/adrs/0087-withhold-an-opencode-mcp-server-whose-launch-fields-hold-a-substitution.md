---
id: 0087
title: Withhold an OpenCode MCP server whose launch fields hold a substitution
status: accepted
date: 2026-12-10
supersedes: null
superseded-by: null
---

## Context

OpenCode replaces `{env:NAME}` and `{file:path}` in the text of a configuration file before it parses the file.
The OpenCode kind reads the text as written ([OpenCode kind, MCP servers](../specs/opencode-agent-kind.md#mcp-servers)).
For an inventory, that gives an identity from the unexpanded text.

Policy evidence matches a command or URL target exactly.
A server with `"command": ["{env:MCP_BIN}", "serve"]` matches no command target.
With `mcps.default: allowed`, a blocked command then passes as allowed.
A scratch run of the collector, with `opencode` admitted, gives this result.

The design is in [the policy compiler spec](../specs/policy-compiler.md#substitutions).

## Decision

When a token is in the `type`, `command`, `url` or `enabled` of a server's merged entry, the server is no subject of OpenCode policy evidence.
It adds one entry to `inventory_gaps` that names the server and the file.
A token in `headers` or `environment` does not withhold the server.

## Alternatives considered

- **Keep the text as written**, as the inventory does: rejected.
  A block target cannot match, so a blocked server can be allowed.
- **Expand `{env:}` from the environment of the scan**: rejected.
  The scan does not run with the environment of OpenCode.
  The result would look exact and be wrong.
- **Read the `{file:}` target**: rejected.
  The target can hold a secret, and the value would enter the evidence.
- **Fail the whole file**: rejected.
  Headers often hold a token, and that token does not change the server that runs.

## Consequences

Strict collection fails on an endpoint that launches a server through a token.
A caller that requests partial inventory gets the other servers and the gap.
A call to the withheld server resolves to no subject, and the consumer applies its uncertainty behavior.

The inventory and the BOM do not change.
They still show the server with its unexpanded text.

## When to revisit

- OpenCode exposes its resolved configuration in a file or command that a scan can read.
- A consumer can supply the environment that OpenCode runs with.
