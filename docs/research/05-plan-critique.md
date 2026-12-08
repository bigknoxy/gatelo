# Independent architecture critique of the draft plan

> Dated working notes (December 2026). Claims marked (U) or (I) are unverified; not a statement about any third-party product.

> Research report gathered 2026-12-02 by a research agent using web sources. Kept verbatim as supporting material for `docs/implementation-plan.md`. Claims marked unverified there must be re-checked before they are relied on.

Nothing below was tested, since there is no code; the platform claims come from my knowledge of GitHub and Azure DevOps (ADO), with confidence stated per item.

1. **Gate is forgeable (certain).** OIDC proves which workflow ran, not that results are honest. A PR author can edit the workflow, the `gatelo.yml` thresholds or the bundle, and any workflow can post a same-named check with `GITHUB_TOKEN`. ADO PR validation also runs the PR's YAML. Change:
   - Add a threat-model section.
   - Take gate and profile from the server or target branch, never the PR head.
   - Verify OIDC claims (repo ID, SHA, `job_workflow_ref`) against the bundle.
   - Document pinning the required check to the App, org-required workflows, and ADO required templates.
   - Label serverless mode advisory.

2. **Fork PRs (certain, GitHub).** They get no OIDC token and a read-only token; `workflow_run.pull_requests` is empty for forks; the artifact is attacker-controlled. Change: resolve the PR server-side from head SHA, ignore identifiers inside the bundle, and flag the analysis untrusted.

3. **Merge ref versus head (certain).** Both platforms build the PR merge commit by default, but checks and comments attach to the head SHA, so lines and the merge-base diff can disagree. Change: specify the analysed commit, record both SHAs, and define the line mapping.

4. **GitHub details (certain unless noted).**
   - A review is rejected whole (422) if any comment falls outside the diff hunks. Comment inline on diff lines only; use annotations elsewhere.
   - The manifest flow creates one App per server, not per installation.
   - Merge queue needs `merge_group` handling or the required check stalls.
   - `check_run.rerequested` cannot re-run CI without `actions: write` (fairly confident).
   - `statuses: write` is unnecessary.

5. **Monorepo required checks (certain).** Per-project check names plus static required checks mean untouched projects never report, so the PR blocks forever. Change: one aggregate check or status per repo, with per-project detail inside.

6. **Partial runs and engine drift (certain).** "Unmatched issues close" means an engine crash, timeout, path-scoped scan, engine bump or profile change mass-closes issues and loses triage. Change:
   - Bundle carries per-engine status, version, rule set and analysed-file set.
   - Close only within that scope.
   - Tag closures `rule-removed` or `engine-changed`.
   - Store lock and profile hashes per analysis.
   - Tie `engines.lock` to the scanner release.

7. **Cross-branch tracking (judgment).** Inheritance on first analysis only is underspecified. Change:
   - Use a stable issue key shared across branches, with resolution sync on merge.
   - Serialize ingest per branch, order by ancestry, make it idempotent, and handle force-push.
   - Define PR "new" as unmatched against the target baseline, with changed lines as fallback; lines alone miss issues induced on unchanged code.

8. **Cross-engine duplicates (judgment).** Ruff S and Bandit, PMD/SpotBugs/Checkstyle, Checkov/KICS, and Opengrep/FindSecBugs overlap. Change: catalog a canonical rule with several engine implementations and a precedence order; key issues on the canonical rule. Drop KICS. Generate entries from engine metadata and check the licence of copied descriptions.

9. **.NET and Java (certain on mechanism).** MSBuild imports only the nearest `Directory.Build.props`, so a generated one is shadowed or clobbers the repo's. Change:
   - Use `CustomBeforeMicrosoftCommonProps` / `CustomAfterMicrosoftCommonTargets`.
   - Handle incremental builds and per-project, per-target-framework ErrorLog paths.
   - Give SpotBugs the full classpath through a Maven/Gradle plugin or init script.
   - State the C# taint gap in the parity table; Security Code Scan looks unmaintained (moderate confidence).

10. **Runtimes (certain).** Engines need Python, Node, a JVM and .NET, which a static binary does not supply, and Windows self-hosted ADO agents cannot use the Linux image. Change: add a runtime-provisioning strategy and Windows engine matrix to Phase 0.

11. **ADO (moderate confidence).**
    - No CI-to-server auth story exists; ADO has no general-purpose OIDC. Specify a project-token secret or server-side validation of `System.AccessToken`.
    - Server 2022 agents may need a Node16 handler.
    - Policy creation needs "Edit policies", which the build identity lacks.
    - Model GitHub repos built by Azure Pipelines (SCM host differs from CI host).
    - Key repos by immutable IDs.
    - The GHES OIDC issuer is per instance.
    - I could not verify the 2027 PAT and Node20 dates.

12. **PostgreSQL (judgment).** The queue is fine. The risks are `file_measures` per analysis, faceted issue counts and bundle blobs. Change:
    - Keep live per-branch file measures with project-level history only.
    - Add retention and purge for PRs and stale branches.
    - Add facet indexes and portfolio rollups.
    - Put a blob-store interface in front of bundles (bytea default, S3/Azure Blob optional).
    - Partition in the first migration, not Phase 6.

13. **Source display (certain gap).** Code view, duplication and taint flows need source, but the bundle carries only issue-line snippets. Change: decide between fetching from the SCM on view and full-source upload.

14. **Phase order (judgment).** Phase 2 holds several phases of work, and .NET and ADO, the primary targets, land last. Change:
    - Add C# and ADO serverless status to Phase 1.
    - Split Phase 2 into server, tracking, GitHub App and minimal UI; then the ADO extension; then Java.
    - Cut from v1: SCIM, SAML, PDF, STIG/CASA, the widget and Sonar import.
    - Fix the Phase 1 exit: "drops coverage" needs a baseline.

15. **Missing sections (certain).**
    - Authorization model: who may mark false positive or accept is a gate bypass; add an inline-suppression policy.
    - Bundle and API versioning, with scanner-to-server compatibility.
    - Upgrade and migration policy.
    - Backup.
    - Air-gapped mirrors for engines and OSV data.

### Critical Files for Implementation
- `docs/implementation-plan.md` (only existing file; revise sections 4.3–4.7, 6 and 9)
