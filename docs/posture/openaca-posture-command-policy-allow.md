# openaca-posture-command-policy-allow

**Severity:** medium · **Confidence:** high

A shell command prefix is approved to run without a prompt.

## What triggers it

Codex records these allows in `<root>/rules/*.rules`:

```
prefix_rule(pattern=["git", "commit"], decision="allow")
```

The rule flags each `decision="allow"` entry. It does not flag `deny`.
A rule form the parser cannot read is skipped, not guessed.

Devin CLI records the same concern in `permissions.allow`.
The scanner reports effective `Exec(...)` prefixes and the bare tool
name `exec`. A deny in the same chain suppresses the allow.
A higher-precedence `ask` also suppresses it.
Bare `exec` reports as `*`.

The scanner reads Codex rules on an installed scan.
It reads Devin permissions on declared and installed scans.

## Why it matters

An allow prefix matches every command that starts with it.
A short prefix such as `git` therefore approves more than it appears to.
This rule is not `mcp-auto-approve`. That rule covers MCP servers.
This rule covers shell commands. The two ids stay separate.
A policy can allow one concern without allowing the other.

| Family | Code |
| --- | --- |
| OWASP Agentic Top 10 | asi03 |

## How to fix

Narrow the allow to the exact invocations you intend.
Or remove the rule so the command prompts.

```
prefix_rule(pattern=["git", "commit"], decision="allow")
```

Prefer that exact prefix over a bare `git` allow.

## When to suppress

- Reviewed command prefixes that must run unattended.
- Test fixtures that model an allow list on purpose.
