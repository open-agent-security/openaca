---
id: 0086
title: Bound Pi and OpenCode policy evidence to the servers that files configure
status: accepted
date: 2026-12-10
supersedes: null
superseded-by: null
---

## Context

`collect_policy_evidence` accepts Claude Code, Codex, Cursor and Devin.
The Pi and OpenCode kinds have an inventory, but the collector does not accept them.
A hook consumer resolves the MCP server of a tool call against the evidence.

Pi and OpenCode can each add a server with no file.
A Pi extension calls `pi.registerMcpServer`.
An OpenCode plugin changes the merged configuration in its `config` hook.
OpenCode also takes servers from `POST /mcp` and ACP sessions.
Most installations have at least one extension or plugin.

Strict collection raises on any warning for every kind except Codex.
Pi notes a project with no trust decision.
That note is ordinary on a first run.

A Pi project with no trust decision loads in an interactive run.
A run without a terminal skips it.
When a project entry replaces a user entry, the scan cannot know which one runs.

The design is in [the policy compiler spec](../specs/policy-compiler.md#pi-policy-evidence).

## Decision

1. `collect_policy_evidence` accepts `pi` and `opencode`, with the fixed roots of ADR-0081 and ADR-0083.
2. For these kinds, strict collection fails on a gap, not on a note, as for Codex.
3. A gap is a file that the collector finds and cannot read or resolve.
   A server that code, a run-time call, an invocation flag or the process environment adds is not collected.
   It adds no gap. A call to it resolves to no subject.
4. When a Pi project's trust is undecided, the evidence keeps the user entry and the project entry of a name that the project replaces.

## Alternatives considered

- **A gap for each Pi extension and OpenCode plugin**: rejected.
  Strict collection would fail on most endpoints.
  The gap would not name a server, so the consumer could not act on it.
  An unknown server already resolves to no subject.
- **Fail strict collection on every warning**, as for Claude Code, Cursor and Devin: rejected.
  A Pi note about an undecided project would fail collection on an ordinary first run.
- **Compose an undecided project as trusted**, as the inventory does: rejected.
  The evidence would give the project's command when an unattended run uses the user's command.
  The consumer would decide on a command that does not run.
- **Skip an undecided project**: rejected.
  An interactive run that the person trusts loads the project's command.

## Consequences

The evidence describes the configured server for each name.
It does not certify the server that a name reaches at run time.
An OpenCode plugin or ACP client can replace a configured server and the evidence does not show it.
A consumer that needs that certainty must observe the host at run time.

An undecided Pi project gives two subjects for a replaced name.
The consumer applies its uncertainty behavior to those calls.

Decision 3 draws the same line that ADR-0079 draws for a Devin store plugin.
A store plugin is a file that the collector finds and cannot compose, so it is a gap.

## When to revisit

- Pi or OpenCode records run-time servers in a file that a scan can read.
- Pi records a trust decision for each project before the first run.
- A consumer needs evidence of the servers that a running host connects.
