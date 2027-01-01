---
name: release-openaca
description: Use when cutting a new openaca PyPI release. Walks through version bump, LLM-judged release-notes drafting, pre-flight checks, and starting the publish workflow — enforces the publish-pypi.yml notes-file gate so the GitHub Releases page can't silently drift from PyPI.
---

# release-openaca

End-to-end release procedure for the `openaca` Python package. The
workflow at `.github/workflows/publish-pypi.yml` enforces a notes-file
gate (`docs/releases/v<version>.md`) before PyPI publish — this skill is
the human-side counterpart that drafts the file with LLM judgment,
runs the pre-flight checks, and starts the workflow.

**Announce at start:** "I'm using the release-openaca skill to cut a new
openaca release."

## When to invoke

User says any of: "cut a release", "ship 0.1.0bN", "release openaca",
"tag a new version", or starts editing `pyproject.toml`'s version field
in the openaca repo.

## Inputs

The skill needs to know:

1. **Target version** (e.g. `0.1.0b7`). Inferred from `pyproject.toml`
   if the user has already bumped it; otherwise ask.
2. **Theme** (e.g. "openaca.core consumption facade + OSV-native source
   queries"). The H1 line of the notes file. Ask the user — this is the
   one thing a commit log can't infer for you.

## Procedure

### Step 1. Pre-flight checks

Run from the openaca repo root. Stop and ask if any fails.

```bash
# At origin/main (the branch name does not matter), clean tree
git status --porcelain                              # must be empty
git fetch --tags origin
git rev-parse --verify "v<version>" 2>/dev/null    # MUST FAIL — tag not yet exists
test "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)"    # in sync with remote
```

Surface any failures verbatim to the user; do not try to "fix" a dirty
tree or out-of-sync main automatically — those are signals of in-flight
work that the user must decide on.

### Step 2. Find the previous tag, gather the commit log

```bash
prev_tag=$(git describe --tags --abbrev=0)         # e.g. v0.1.0b6
git log --oneline "${prev_tag}..HEAD" -- .
```

This is the raw material. Do **not** dump the list into the notes file
verbatim.

### Step 2b. Doc currency sweep

If the release renames a CLI surface, changes identity/output shapes,
or alters install behavior, the README is probably stale somewhere the
commit log won't tell you. Before drafting notes:

```bash
# stale CLI names / hardcoded version pins
grep -nE "openaca <old-subcommand>|0\.1\.0b[0-9]" README.md docs/*.md

# identity/output-shape examples — compare claimed identifiers against
# what the release actually emits (run the scanner, don't trust prose)
grep -nE "mcp-stdio/|mcp-server/|<other identity prefixes>" README.md
```

Fold any surgical doc fixes into the release PR (Step 5) — the release
that *documents* a change shouldn't ship alongside a README that
contradicts it. (b7 example: README still showed the pre-ADR-0029
`mcp-stdio/uvx-unpinned:<package>` identifier example.)

### Step 2c. Schema-version drift check (don't skip)

Two consumer-visible formats can drift, and only one carries an
OpenACA-owned version:

- **BOM output** carries `OPENACA_BOM_SCHEMA_VERSION` in `tools/bom.py`
  (emitted as the `openaca:schema_version` BOM property) +
  `schema/openaca-bom.schema.json`, **independent of the package
  version**. Downstream consumers that ingest uploaded BOMs read this to
  tell formats apart.
- **Overlay records** are validated by `schema/openaca.schema.json`.
  They have **no OpenACA-owned version field** — each record's
  `schema_version` is the upstream OSV schema version, copied per record
  by the seeder. The JSON Schema is the format definition; keep it in
  sync with shape changes.

A BOM format change that does **not** bump `OPENACA_BOM_SCHEMA_VERSION`
is silent and breaks downstream change-detection. This has already
bitten us: 0.2.0 shipped a graph-encoded Agent BOM (explicit
dependencies, `attributed_to` removed, `library` component type) but
left `openaca:schema_version` at `0.1`. Do not repeat it.

Diff the format-defining files since the previous release:

```bash
# BOM output: emitter + schema + the graph code that shapes it
git diff "${prev_tag}..HEAD" -- tools/bom.py tools/graph_build.py schema/openaca-bom.schema.json
# overlay record format
git diff "${prev_tag}..HEAD" -- schema/openaca.schema.json
# did the BOM version constant move with the format?
git diff "${prev_tag}..HEAD" -- tools/bom.py | grep -E "OPENACA_BOM_SCHEMA_VERSION ="
```

**Decision gate — stop and ask the user** if either holds:

- The emitted BOM structure changed (added/removed components, dependency
  edges, properties, or component types) but `OPENACA_BOM_SCHEMA_VERSION`
  / `schema/openaca-bom.schema.json` did **not** change → bump
  `OPENACA_BOM_SCHEMA_VERSION` and document it under `## Compatibility`.
- The overlay record shape changed but `schema/openaca.schema.json` did
  **not** → update the JSON Schema to match. Never rewrite the records'
  own `schema_version` field: it is the upstream OSV schema version,
  copied per record by the seeder (the corpus legitimately mixes values
  like `1.7.3` and `1.7.5`), not an OpenACA format counter. If consumers
  ever need an OpenACA overlay-format version signal, that is a design
  decision (new field under `database_specific.openaca`, own ADR) — not
  a release-time bump.

Bump on *consumer-visible format change*, not on every release. If the
format genuinely didn't change, say so in one line in the release PR so
the next release knows the check ran and wasn't an oversight.

### Step 3. Draft `docs/releases/v<version>.md` with LLM judgment

Read the commit list and synthesize themed bullets. Follow the shape
established by existing files in `docs/releases/`:

```markdown
# <version> — <theme>

## Highlights

- **<Theme A>.** 1-3 sentence explanation pitched at a maintainer or
  downstream consumer. Reference ADRs / plans by number when the change
  has a design doc behind it.
- **<Theme B>.** ...
- **<Theme C>.** ...
- **Bug fixes.** Combine small fixes into a single bullet listing them
  as a comma-separated tail rather than one bullet each.

## Install

`uv tool install openaca==<version>` or `pip install openaca==<version>`.

## Compatibility

Pre-V0 — no back-compat hedging. <Call out any behavior changes that
existing downstream code will notice.>
```

**Judgment guidelines (apply ruthlessly):**

- **Group by theme, not by file or commit.** Five commits that
  collectively add Windows path handling are one bullet, not five.
- **Lead with the user-visible impact**, not the implementation. "Stdio
  MCP labels strip CLI flags" — not "refactored `_strip_cli_flags`."
- **Cite ADRs/plans** for design-doc-backed changes. Future readers
  searching for "why did we add X" deserve the pointer.
- **Cut docs-only / format / chore / "wrap long line" commits.** They
  aren't release-visible.
- **Cut release-machinery commits** (`release: bump uv.lock`, `release:
  0.1.0bN`). They're tautological.
- **Group bug fixes** into a single trailing bullet. If a fix is
  load-bearing, promote it to its own themed bullet.
- **Acknowledge breaking changes explicitly** in `## Compatibility`. If
  a label format / file path / public type changed, that goes here.

Show the drafted file to the user and ask: "Drafted notes — does the
theme + bullets capture what shipped?" Iterate until they agree.

### Step 4. Bump `pyproject.toml` version

If the user hasn't already done so:

```bash
sed -i.bak 's/^version = ".*"/version = "<version>"/' pyproject.toml && rm pyproject.toml.bak
uv lock                                            # refresh uv.lock
```

### Step 5. Release-prep commit + PR

If the user's original request did not explicitly ask to cut, ship, or
publish a release, stop before the push commands and ask for confirmation.
Editing `pyproject.toml`'s version field is enough to invoke this skill, but
it is not by itself permission to publish a branch.

```bash
git checkout -b release/<version>
git add pyproject.toml uv.lock README.md docs schema overlays tools/bom.py
git diff --name-only        # MUST be empty; inspect/stage intended release-prep files or stop
git commit -m "release: <version> — <theme>"
git push -u origin release/<version>
```

Opening the PR needs its own explicit ask — "cut a release" or "publish
`<version>`" authorizes the branch push above but not opening a PR. Stop
here and confirm before running `gh pr create`, unless the user's original
request explicitly asked for a PR too.

```bash
gh pr create --title "release: <version>" --body "$(cat <<EOF
Release prep for <version>.

- Bumps \`pyproject.toml\` to <version>
- Adds release notes at \`docs/releases/v<version>.md\`
- After merge: start \`publish-pypi.yml\` with the merged commit. It tags, publishes to PyPI and makes the GitHub Release

🤖 Generated with the release-openaca skill
EOF
)"
```

In a Claude Code cloud session, open the PR with the built-in GitHub tools.
The session's GitHub proxy blocks `gh pr`, which uses GraphQL.

Surface the PR URL. **Stop here.** The user reviews and merges the PR.

### Step 6. After merge: start the publish workflow

Start this step only after the user confirms that the PR merged. Select the
commit, and show the user what it ships:

```bash
git fetch --tags origin
commit=$(git rev-parse origin/main)
git show "$commit:pyproject.toml" | grep '^version'      # must be <version>
git log --oneline "$(git describe --tags --abbrev=0 --match 'v*.*.*' "$commit")..$commit"
```

Another PR can merge while the release PR is open. If the log has a
user-visible commit that the notes do not name, fix the notes in a PR first.
Then do this step again.

Start the workflow with that commit. Do not push a tag. The workflow makes
`v<version>` after the gates pass, just before the upload to PyPI.

```bash
run_id=$(gh api -X POST repos/open-agent-security/openaca/actions/workflows/publish-pypi.yml/dispatches \
  -f ref=main -f "inputs[commit]=$commit" -F return_run_details=true --jq .workflow_run_id)
until [ "$(gh api "repos/open-agent-security/openaca/actions/runs/$run_id" --jq .status)" = completed ]; do sleep 15; done
gh api "repos/open-agent-security/openaca/actions/runs/$run_id" --jq '.conclusion + " " + .html_url'
```

If `build` fails, nothing shipped and no tag exists. Fix the cause on main and
do this step again with the new commit. If a later job fails, rerun only the
failed jobs, because a new run refuses a version that has a tag:

```bash
gh api -X POST "repos/open-agent-security/openaca/actions/runs/$run_id/rerun-failed-jobs"
```

### Step 7. Verify

```bash
# PyPI shows the new version
curl -s https://pypi.org/pypi/openaca/json | jq -r '.releases | keys | .[]' | sort -V | tail -3

# GitHub Release exists with the notes file as body
gh api repos/open-agent-security/openaca/releases/tags/v<version> --jq '.name, .body'
```

Both must succeed. If either is missing, surface the workflow run URL
so the user can inspect what failed.

### Step 8. Downstream follow-ups

The release isn't done when PyPI shows the version. Walk this checklist
and surface each item to the user (do them on request, not silently):

1. **openaca-demo**: its `README.md` and
   `BETA-TESTER-GUIDE.md` embed *expected scan output* — identity
   strings, posture lines, tree shapes. If the release changed any of
   those, re-run the demo fixtures with the **published** version
   (`uvx --prerelease allow --from openaca openaca scan repo --target
   <fixture>`) and diff against the docs' sample blocks. Refresh after
   publish, not before — the guide should match what a tester actually
   installs. Check for in-flight docs branches on the demo repo first;
   coordinate rather than parallel-edit.
2. **Downstream consumers pinning `openaca==<old-version>`**: re-pin
   them to the new version (separate PR in each consuming repo) so
   their matching semantics track what scanners now upload. Urgent
   when the release changed BOM identity shapes; routine otherwise.
3. **Served install scripts**: if the release changed CLI surface that
   the site's `collect.sh` invokes, confirm the site has
   rebuilt/redeployed so served scripts and the published package
   agree.

## Failure modes the skill prevents

1. **Tag exists on PyPI but not on GitHub Releases.** Caught by the
   workflow's notes-file gate at Step 5 of the publish-pypi.yml `build`
   job: no notes file at the commit → no PyPI publish.
2. **Notes file is a raw commit dump.** Step 3's judgment guidelines.
   Pre-merge code review catches the rest.
3. **Releasing a commit that is not on main.** Caught by
   `publish-pypi.yml`'s "Verify commit is on main" step.
4. **Releasing before the release PR merged.** The commit still has the
   previous version, so the "Verify the version is not released" step
   stops it.
5. **Forgetting to refresh `uv.lock`.** Caught downstream by `uv sync
   --frozen` failing in the build job, but the skill bumps the lock at
   Step 4 to prevent the round-trip.
6. **Docs contradicting the release they ship with.** Step 2b sweeps
   README/docs for stale CLI names, version pins, and identity-shape
   examples so the fixes ride in the release PR.
7. **Downstream drift after publish.** Step 8's checklist: demo-repo
   expected outputs, downstream `openaca==` pins, and served
   install scripts that must agree with the published CLI surface.

## What this skill does NOT do

- **Doesn't publish to PyPI directly.** That's the workflow's job
  (Trusted Publishing via OIDC, no API key here).
- **Doesn't create the GitHub Release directly.** Same reason — the
  workflow's `release-github` job does it from the notes file.
- **Doesn't write CHANGELOG.md.** OpenACA's convention is per-release
  notes files under `docs/releases/`, not a single CHANGELOG.
- **Doesn't yank.** PyPI versions are immutable; if a release ships
  broken, the skill should be invoked again to ship the next version.
