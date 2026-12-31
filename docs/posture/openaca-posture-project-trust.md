# openaca-posture-project-trust

**Severity:** medium · **Confidence:** high

A directory is marked trusted, so approval prompts inside it are relaxed.

## What triggers it

Codex records trust in `config.toml` and in each `<name>.config.toml` profile:

```
[projects."/Users/u/work/repo"]
trust_level = "trusted"
```

The rule flags each project whose `trust_level` is `"trusted"`.
Any other value, including an absent one, is not a finding.

Pi records trust in `<agent dir>/trust.json`.
The rule flags each directory whose stored decision is `true`.
A `false` or `null` decision is not a finding.

The scanner reads these stores on an installed scan.
Trust declares no components, so the scan reads the files directly.

## Why it matters

Trust is granted per directory.
It is broader than one command prefix and broader than one MCP server.
A trusted directory carries later changes inside it.
Those changes include a dependency update, a merged branch, or a clone.

This rule has its own id. A policy that allows MCP auto-run must not
silently allow every trusted directory.

| Family | Code |
| --- | --- |
| OWASP Agentic Top 10 | asi03 |

## How to fix

Remove the trust entry to restore prompting.
Or scope trust to a narrower path.

For Codex, delete the `[projects."..."]` table or set another `trust_level`.
For Pi, set the directory to `false` or remove it from `trust.json`.

## When to suppress

- Directories that you still intend to trust after review.
- Test fixtures that model a trusted directory on purpose.
