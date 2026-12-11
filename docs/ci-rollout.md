# Rolling gatelo out to many repositories

gatelo reaches a repository as a pinned, verified binary plus one shared template per CI
platform. A repository adds a few lines, never a build of gatelo itself.

```
GitHub release (tag vX.Y.Z, built by .github/workflows/release.yml, reproducible)
  ├── GitHub Actions: action.yml downloads it with gh, by the digest pinned in deploy/gatelo-release.lock
  └── Azure DevOps: copied into an Azure Artifacts feed as Universal Package "gatelo"
        └── org wrapper template (one per organisation) pins feed, version and digest
              └── each pipeline: one repository resource + one template line
```

## Trust chain

1. `release.yml` builds the binaries with `scripts/build-release.sh` on a `v*` tag and attaches
   them with `SHA256SUMS`. The build is reproducible: re-running the script on the tag with the Go
   version in `go.mod` gives the same `SHA256SUMS`. Check this before you pin a release.
2. The pin is one value: the SHA-256 of `SHA256SUMS`. Both installers check that digest first, then
   check the binary for the agent against its line in `SHA256SUMS`, and only then run it.
3. The pin lives in a version-controlled template at a tag. Upgrading is a reviewed change of that
   tag in each consumer (or in one place, for org-wide injection).

## Cutting a release

Releases are automatic:

1. Merge a pull request to `main`.
2. When `ci` and `dogfood` pass on that commit, `auto-release.yml` tags it with the next version
   from `scripts/next-version.sh` (a patch bump by default) and calls `release.yml`. That workflow
   runs the full test suite, builds twice and fails if the two `SHA256SUMS` differ, and publishes
   the binaries, `SHA256SUMS` and an SPDX SBOM.
3. A bot commit (`Pin gatelo vX.Y.Z in the release lock and docs`) then updates
   `deploy/gatelo-release.lock`, the pins in this file and the architecture page footer. It is
   pushed with a `gatelo-release-bot` GitHub App token, the only bypass actor on `main`'s ruleset.
   ci and dogfood run on it; auto-release skips it because it is a bot commit marked
   `Release-Bot: skip` that touches only the lock and docs.

To choose the version, add the label `release:minor`, `release:major` or `release:skip` to the
pull request, or put a `Release-As: X.Y.Z` line in the merge message. Changes to Markdown, `docs/`
or the lock alone are not released. Pushing a `v*` tag by hand still publishes a release, but then
update the lock and pins yourself with `scripts/bump-release-pins.sh vX.Y.Z <sha256 of SHA256SUMS>`.

Before pinning a release elsewhere, check it is reproducible:

```
gh release download vX.Y.Z -D dist-gh
scripts/build-release.sh vX.Y.Z dist-local && diff dist-gh/SHA256SUMS dist-local/SHA256SUMS
shasum -a 256 dist-gh/SHA256SUMS                                  # the digest to pin
```

See "Verifying a release" in the [README](../README.md) for the signature and provenance checks.
For Azure DevOps, configure the daily `deploy/azure-pipelines/gatelo-feed-sync.yml` pipeline
and grant the project build service Contributor access to the feed. The repository must contain
the publisher script and lock, mirrored with the templates. The pipeline uses its job token and
skips versions already published. Set `GATELO_FEED` if the feed is not named `gatelo`. To publish by hand, after signing in with `az login`:

```
scripts/publish-ado-feed.sh --organization https://dev.azure.com/<org> --project <project> --dry-run
scripts/publish-ado-feed.sh --organization https://dev.azure.com/<org> --project <project>
```

The script downloads the release pinned in `deploy/gatelo-release.lock`, refuses to publish unless
`SHA256SUMS` matches the lock and every file matches `SHA256SUMS`, then publishes it as universal
package `gatelo`. Then point the wrapper template in your templates repository at the new version
and `sha256sums`, and tag that repository so pipelines can pin the tag.

## GitHub Actions

```yaml
- uses: actions/checkout@<sha>
  with: { fetch-depth: 0 }
- uses: bigknoxy/gatelo@<tag or sha>
  with:
    engines: gitleaks ruff
    args: --base origin/${{ github.base_ref || 'main' }}
```

The action installs the release pinned in `deploy/gatelo-release.lock` at the ref you use. While
the gatelo repository is private, other repositories need a `token` input with read access to it.
Make it a required status check through a branch ruleset; to cover every repository at once, put
the job in a reusable workflow and require it with an organisation ruleset.

### Filing issues

`gatelo report` can file the scan's findings as issues. It is a dry run until `tracker.enabled: true`
is set in `gatelo.yml`, and it must run on the default branch or a schedule, never in a pull request
build. The action takes `report` (set to `true` to run it after the scan), `report-tracker`
(`github`), `report-dry-run` (default `true`) and `report-token` (no default; pass
`${{ github.token }}`). A dry run needs no token; filing needs `issues: write` on the job. See "Filing issues (`gatelo report`)" in the [README](../README.md) for
configuration and exit codes.

```yaml
on: { push: { branches: [main] } }
permissions: { contents: read, issues: write }
# ...
- uses: bigknoxy/gatelo@<tag or sha>
  with: { engines: gitleaks ruff, report: true, report-dry-run: false,
          report-token: "${{ github.token }}" }
```

Releases cut before `report` was merged do not contain it. If the release pinned in
`deploy/gatelo-release.lock` is one of them, the `report` inputs fail or do nothing with that
binary; use `build-from-source` or wait for the next release.

## Azure DevOps

One-time, per organisation:

1. Create an Azure Artifacts feed (`gatelo`) and publish the release to it (above). Pipelines read
   it with their build identity; for a project-scoped feed in another project, grant that project's
   build service Feed Reader.
2. Create a template repository with `templates/gatelo-scan.yml` copied from
   `deploy/azure-pipelines/gatelo-scan.yml` and a wrapper that fixes the pins:

```yaml
# gatelo.yml in the template repository
parameters:
  - { name: engines, type: object, default: [gitleaks] }
  - { name: root, type: string, default: $(Build.SourcesDirectory) }
  - { name: args, type: string, default: "" }
  - { name: gateOutsidePullRequests, type: boolean, default: false }
steps:
  - template: templates/gatelo-scan.yml
    parameters:
      feed: <project>/gatelo
      version: 0.1.10
      sha256sums: d8cfcb9a7d838aa44702536e415d024e5076018e3b4095e303e967411f25ef5f
      engines: ${{ parameters.engines }}
      root: ${{ parameters.root }}
      args: ${{ parameters.args }}
      gateOutsidePullRequests: ${{ parameters.gateOutsidePullRequests }}
```

3. Tag the template repository (for example with the gatelo version it pins).
4. Protect it. The digest pin lives in the template, so whoever can move a tag can change which
   binary is trusted. Azure Repos tags are mutable and repository resources cannot pin a commit, so
   limit Contribute and Create tag on the template repository to its maintainers, deny Force push
   to everyone (so a pushed tag cannot be moved), require a maintainer review on its main branch,
   and limit its pipeline permissions to the pipelines that consume it. Do not add an approval
   check on the repository resource: it would hold every pull request build for approval.
5. Grant each consuming project's build service Reader on the feed. Without it, the download step
   fails with "lacks permission ... You need to have 'Reader'".

Per pipeline:

```yaml
resources:
  repositories:
    - repository: gatelo
      type: git
      name: <project>/<template repository>
      ref: refs/tags/v0.1.10

jobs:
  - job: Gatelo
    pool: { vmImage: ubuntu-latest }
    steps:
      - checkout: self
        fetchDepth: 0
      - template: gatelo.yml@gatelo
        parameters: { engines: [gitleaks, ruff] }
```

Pull request builds come from a build validation branch policy; in them the template compares
against the PR's target branch, so existing findings do not fail the gate. To show results on the
run page, install the SARIF SAST Scans Tab extension (it reads the `CodeAnalysisLogs` artifact).
To reach every pipeline without editing each one, an organisation can use a required template
check or a pipeline decorator; both are out of scope for this guide.

### Decorating pull requests

The step template takes `decorate` (default `false`) and `decorateSecurityDetails` (`count`, the
default, or `show`). Forward them through your wrapper if repositories may use them. Give the
project's build service **Contribute to pull requests** on the repository. See "Pull request
decoration (`gatelo decorate`)" in the [README](../README.md).

### Filing issues

The step template takes `report` (default `false`), `reportDryRun` (default `true`),
`reportBranches` (branches it may run on, default `main`) and `botIdentity` (the build service
identity, passed as `GATELO_ADO_BOT_IDENTITY`). Run it from a main or scheduled pipeline, never from
build validation: `report` refuses `BUILD_REASON=PullRequest`. Give the project's build service Edit
work items in the one area path set as `tracker.ado.area_path`, and nothing broader. See "Filing
issues (`gatelo report`)" in the [README](../README.md).

Releases cut before `report` was merged do not contain it; check that the pinned release has
`gatelo report` before turning it on.
