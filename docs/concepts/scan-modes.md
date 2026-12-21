# Scan Modes

OpenACA scans two distinct observation contexts. The same component and
advisory can appear in both, but the result answers a different question.

| Mode | Question | Composition source | Common use |
|---|---|---|---|
| `openaca scan repo` | What agents does this repository declare, and what do they load? | `declared` | CI gates, PR checks, source review |
| `openaca scan endpoint` | What agents are installed on this machine right now, and what do they load? | `installed` | Developer laptop scans, managed runner scans, local inventory |

A subcommand names *where to look*, and each produces the composition source
rather than restating it: `endpoint` yields `installed`, `repo` yields `declared`.
`--format json`/`exposure` emit one document per scan — the findings list stays
flat and each agent appears in its `agents[]` entry — while text emits one card
per agent (ADR-0047).

## Repository scans

`openaca scan repo` walks supported manifests under `--target`.

It covers the files that each registered agent kind reads.
The [coverage reference](../reference/coverage.md) lists those files
for Claude Code, Cursor, Codex, Devin CLI, Pi, and OpenCode.

Repository findings mean: this repository declares a component or dependency
that OpenACA can inventory, assess, or match. They do not prove the deployed
application loaded that component at runtime.

**A repo declaring no agent produces no document.** Evidence of a declared agent
is a file that a registered runtime owns. Each per-kind spec names those files.

An empty `.claude/` directory is not evidence. Git does not preserve an empty
directory, so it is not a portable declaration. A bare `mcp.json` is also not
evidence, because no runtime owns that name exclusively.

A repository of ordinary package manifests declares no agent, so `scan repo`
reports that and exits `0`. This is the deliberate asymmetry with `endpoint`.
There, an installed runtime with no configuration is a real agent with zero
components.

## Endpoint scans

`openaca scan endpoint` reads every installed agent kind whose default config directory exists.
Claude Code uses `$CLAUDE_CONFIG_DIR` when set, and `~/.claude` otherwise.
The [CLI reference](../reference/cli.md) lists the other default directories.

Endpoint scans are closer to installed ground truth because they can see
resolved local state such as installed plugins and configured MCP servers.

An installed runtime with **no configuration at all** is still a real agent: it
is reported with zero components rather than being invisible.

## Project context

An endpoint scan omits project config until you pass `--project`:

```bash
openaca scan endpoint --project /path/to/repo
```

Use `--project .` inside a repo.
The scan includes the project config that the installed agents load.

## Same component, different context

The same component identity can carry different meaning depending on scan mode:

- in repo mode, it is declared in source control;
- in endpoint mode, it is installed or active on the scanned machine.

OpenACA keeps the observation context in the scan output and Agent BOM so those
cases do not collapse into one ambiguous result.

## Unpinned components

Unpinned components such as `npx pkg@latest` are inventoried, but they cannot be
matched to version-specific OSV advisories unless OpenACA can resolve an exact
version from a lockfile or install state.

Lockfile-pinned transitive dependencies such as `package-lock.json`, `uv.lock`,
and `bun.lock` carry exact versions and can be matched.
