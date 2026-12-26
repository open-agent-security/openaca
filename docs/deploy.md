# Static export artifact

The Publish workflow builds the static overlay export on every push to
`main`. It uploads `dist/` as a workflow artifact.

The Cloudflare Pages deploy step runs only when these secrets exist:
`CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`, and
`CLOUDFLARE_PAGES_PROJECT`. A Publish run skips that step when any
secret is missing.

`https://openaca.dev/` serves the public site. That site is a separate
Cloudflare Pages project. `.github/workflows/notify-openaca-site.yml`
asks that project to rebuild when overlays, candidates, or
`scripts/install.sh` change. Do not bind `openaca.dev` to an export
Pages project. That hostname already serves the public site.

## Build the export locally

```bash
uv run openaca export
```

The command writes `dist/`. Inspect `dist/index.html`,
`dist/index.json`, `dist/modified_id.csv`, `dist/all.zip`, and
`dist/overlays/`.

## Optional Cloudflare Pages deploy

Use this path only when you intend to host the export artifact.
Do not point `openaca.dev` at that host.

1. Create a Pages project:
   - Open the Cloudflare dashboard.
   - Open Workers & Pages, then Create, then Pages.
   - Select "Create with Direct Upload".
   - Choose a project name that is not the public-site project.
   - Skip Git integration. Direct upload lets GitHub Actions push
     the build.
2. Create an API token:
   - Open My Profile, then API Tokens, then Create Token.
   - Use the "Edit Cloudflare Workers" template.
   - Restrict the token to the account that holds the Pages project.
3. Copy the account ID from the Cloudflare dashboard sidebar.
4. Set the GitHub secrets. Replace `<project>` with the Pages
   project name from step 1:

   ```bash
   gh secret set CLOUDFLARE_API_TOKEN -R open-agent-security/openaca --body "<token>"
   gh secret set CLOUDFLARE_ACCOUNT_ID -R open-agent-security/openaca --body "<account-id>"
   gh secret set CLOUDFLARE_PAGES_PROJECT -R open-agent-security/openaca --body "<project>"
   ```

5. Bind a custom domain only if that hostname is unused. Do not
   enter `openaca.dev`.

## Verify

After the next push to `main`, or after a manual
`workflow_dispatch`:

- Watch the Publish workflow with
  `gh run watch -R open-agent-security/openaca`.
- Confirm that the workflow uploads the `dist` artifact.
- Download that artifact and confirm that `index.json` and
  `overlays/` are present.

If the Cloudflare secrets are set, also confirm that
`Deploy to Cloudflare Pages` succeeds. Then open the Pages URL
for that project. Confirm that `/index.json` and one overlay JSON
file return 200.

If the deploy step is skipped, one of the three secrets is
missing. Set the missing secret, then run the workflow again.
