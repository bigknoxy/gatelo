# Plan: Gatelo — a free, fully open-source alternative to SonarQube Enterprise

> Dated working notes (December 2026). Claims marked (U) or (I) are unverified; not a statement about any third-party product.

The name `gatelo` was chosen after screening GitHub, npm, PyPI and crates.io. No trademark search has been done; a trademark check is still required before anything is published. Greenfield repository.

## 1. Context

SonarQube's free Community Build analyses the main branch only. Branch and pull request analysis, PR decoration, taint analysis, portfolios, compliance reports, SCIM, audit logs and monorepo support are paid, priced per instance by lines of code (Enterprise is roughly $16K–21K a year at 1M LOC; sources conflict). Since 2024-11-29 Sonar's analyzers are under the source-available SSALv1, not an OSI license.

The goal is a tool anyone can self-host for free that covers what Enterprise sells, with GitHub and Azure DevOps (cloud and on-prem) as first-class platforms.

**Decisions made with the user**

| Decision | Choice |
|---|---|
| Strategy | Build new. Use Qualor as a reference for ideas only. |
| License | Apache-2.0, everything, no paid tier, no `enterprise/` directory. |
| Stack | Go server and scanner (static binaries), PostgreSQL only, React + TypeScript UI embedded in the server binary. |
| First-class languages in v1 | C#/.NET, JavaScript/TypeScript, Java/Kotlin, Python, Go, SQL, IaC (Terraform, Bicep, pipeline YAML, Dockerfile). Everything else via SARIF import. |

**Assumption (not confirmed):** built by one person directing AI agents, so phases are ordered to give a usable product early, and durations below are rough.

## 2. Market findings that shape the design

| Finding | Consequence |
|---|---|
| Qualor (MIT core, created 2026-09-25, one effective maintainer, 18 stars) already orchestrates analyzers with a new-code gate and real GitHub/ADO PR decoration. Its rules are PolyForm Shield, and SSO, audit log, SBOM/VEX, SCIM, portfolios and compliance reports cost $4.9K–12K a year. | Our differentiator is "everything free and OSI-licensed", plus rule quality we can measure. Do not copy its rules or `enterprise/` code. |
| Qlty (BSL), Bearer (ELv2), Trunk (closed core), Sonar analyzers (SSAL) all have non-OSI parts. | A clean Apache-2.0 project is distinctive. |
| Semgrep-maintained rules cannot be redistributed. CodeQL is free only for open-source code. | Use the Opengrep engine (LGPL-2.1) with rules we write ourselves under Apache-2.0. No CodeQL. |
| GPL-3.0 engines: golangci-lint, cppcheck, ShellCheck, hadolint. Brakeman is not OSI. | Every engine runs as a separate process and is downloaded, never linked or vendored. Brakeman excluded. |
| Malicious Trivy 0.69.4 was published in March 2026. | Every engine is pinned by version and SHA-256 in a lock file; signatures verified where available. |
| GitHub check runs need a GitHub App. Uploading SARIF to the Security tab on private repos needs paid Code Security ($30 per committer per month). | Our own UI and PR decoration must be complete without the Security tab. SARIF upload is optional. |
| ADO merge blocking works through a PR status (`genre/name`) plus a Status-check branch policy. Azure DevOps OAuth is deprecated and global PATs stop on 2027-01-27. | Use iteration-scoped PR statuses. Entra service principal / workload identity for cloud, PAT only for ADO Server. |
| ADO tasks: Node24 is current, Node20 is removed 2027-02-01. Pipeline decorators are allowed only in private extensions. | Ship multi-handler tasks. Ship the org-wide auto-inject decorator as a separate private extension package. |
| Microsoft's free "SARIF SAST Scans Tab" shows SARIF published as the `CodeAnalysisLogs` artifact. | Publish that artifact by default so ADO users get a results tab at no cost. |

## 3. Parity target

| SonarQube Enterprise capability | Gatelo approach | Phase |
|---|---|---|
| Branch and PR analysis, new-code quality gate | Core | 1 |
| PR decoration and merge blocking, GitHub and ADO | GitHub App check run + review + summary comment; ADO status + threads | 1–2b |
| Quality profiles and gates, issue lifecycle, ratings, debt | Core | 1–2b |
| Coverage and test import, duplication, size and complexity | Core | 1–2b |
| SAST with taint analysis | Opengrep taint rules (own), Roslyn + Security Code Scan, SpotBugs + FindSecBugs, gosec, Bandit | 3 |
| Secrets detection with custom patterns | Gitleaks | 2 |
| SCA, SBOM, license compliance (Sonar sells this as an add-on) | OSV-Scanner or Trivy, Syft/cdxgen, CycloneDX, OpenVEX | 4 |
| IaC scanning | Checkov (hadolint for Dockerfile) | 3 |
| Portfolios and applications | Core | 5 |
| Security and compliance reports, PDF | OWASP Top 10, CWE Top 25, PCI DSS, OWASP ASVS, STIG, CASA | 5 |
| SSO (OIDC, SAML), SCIM, audit log, token lifetimes | Core | 4–5 |
| Monorepo, multiple DevOps platform instances | Core data model from day one | 1 |
| High availability (Data Center) | Stateless server replicas + PostgreSQL, Helm chart | 6 |
| AI CodeFix, AI Code Assurance, MCP server | Optional, bring your own model (Ollama, OpenAI-compatible, Anthropic); off by default | 6 |
| IDE integration | VS Code extension with connected mode | 7 |
| Languages gated to paid editions (COBOL, ABAP, PL/I, RPG, Apex, VB6) | Out of scope; SARIF import only | — |
| GitLab, Bitbucket | After v1 | 7 |

## 4. Architecture

```
CI job (GitHub Actions / Azure Pipelines / local)
  gatelo scan ──runs pinned engines──> SARIF ──normalize──> analysis bundle
      │                                                        │
      │ (serverless mode: gate + decoration from CI token)     │ upload (OIDC or project token)
      ▼                                                        ▼
  PR check / status                                   gatelo-server (Go)
                                                        API ─ ingest queue ─ workers
                                                        │        PostgreSQL only
                                                        ├─ issue tracking, measures, gate
                                                        ├─ decorators: GitHub App, ADO
                                                        └─ embedded React UI
```

**Analysis runs in CI, never on the server.** The server never executes user code.

### 4.1 Scanner (`gatelo` CLI, single Go binary)

- Detects languages and build systems, selects engines from the active quality profile.
- Engine manager: downloads engines listed in `engines.lock` (version, URL, SHA-256, signature), caches them, runs each as a subprocess with no network unless the engine needs it. A `gatelo/scanner` container image has all engines pre-installed for air-gapped use.
- Adapters normalize each engine's output to SARIF 2.1.0, then to one internal finding model. Engines without native SARIF (ESLint, cppcheck, ShellCheck, clang-tidy, PHPStan) get a small adapter.
- Computes per file: line hashes, new-code line set (git diff against merge-base for PRs, or the project's new-code definition), ncloc, comment lines, duplication blocks, complexity.
- Imports coverage (LCOV, Cobertura, JaCoCo, OpenCover/Coverlet, Go cover, Sonar generic) and test results (JUnit, TRX, NUnit, xUnit).
- Build-coupled languages: `gatelo exec -- dotnet build` injects Roslyn analyzers and the `ErrorLog` SARIF output (mechanism in the next bullet); Java uses compiled class directories found from Maven/Gradle.
- Build-coupled details: MSBuild injection uses `CustomBeforeMicrosoftCommonProps` / `CustomAfterMicrosoftCommonTargets` (a generated `Directory.Build.props` would shadow or be shadowed by the repo's own), with one ErrorLog path per project and target framework (set in the targets file, because `TargetFramework` is not yet known when the props file is read), and a forced compile so analyzers actually run: an incremental build skips the compiler and leaves the SARIF stale or missing. The spike (`spikes/msbuild/README.md`) forces it with an injected target that deletes the intermediate assembly before `CoreCompile`, which needs no command-line flag. SpotBugs gets the full classpath through a Maven/Gradle plugin or Gradle init script.
- **Engine runtimes:** engines need Python, Node, a JVM and .NET, which a static binary does not supply. The engine manager provisions pinned runtimes where practical (standalone Python builds, a JRE, Node) and otherwise uses the runtime already on the agent, failing with a clear message. A Windows engine matrix is defined in Phase 0 because self-hosted ADO agents are often Windows and cannot use the Linux scanner image.
- Output: one versioned `analysis bundle` (zstd tar: findings, measures, per-file line hashes and new-code line sets, duplication blocks, coverage, SBOM, SCM metadata, and per engine: status, version, rule set hash, and the set of files it analysed). Source for the code view is fetched from the SCM on demand by the server and cached; full-source upload is an option for servers that cannot reach the SCM.
- **Serverless mode:** `gatelo scan --local` evaluates the gate locally against `gatelo.yml`, exits non-zero on failure, and can decorate the PR with the CI's own token. Gives value with no server. It is **advisory**: a PR author can change the config, so it is not a tamper-resistant gate (see 4.8).
- Config: `gatelo.yml`; also reads `sonar-project.properties` and common `sonar.*` properties to ease migration.

### 4.2 Server (`gatelo-server`, single Go binary)

- REST API with an OpenAPI spec as the source of truth (generated Go handlers and TypeScript client).
- PostgreSQL only: data, job queue (`SELECT … FOR UPDATE SKIP LOCKED`), search (`tsvector`, `pg_trgm`). No Elasticsearch, no Redis.
- Ingest worker: validate bundle → issue tracking → measures → gate evaluation → decoration → webhooks.
- Embedded React UI (`go:embed`); one container, one database.

### 4.3 Core data model (main tables)

Rules for the model: repositories are keyed by the platform's immutable ID, not name. The SCM host and the CI host are separate fields (GitHub repos built by Azure Pipelines are common). File-level measures are kept live per branch only; history is kept at project level. PR and stale-branch data has retention and purge. Large tables (`issues`, `issue_changes`, `measures`, `audit_events`) are partitioned in the first migration. Bundles go through a blob-store interface (PostgreSQL `bytea` by default; S3 or Azure Blob optional).

`organizations`, `devops_instances` (many GitHub/ADO instances), `repositories`, `projects` (many per repo for monorepos, each with a path scope), `branches`, `pull_requests`, `analyses`, `rules`, `quality_profiles`, `profile_rules`, `quality_gates`, `gate_conditions`, `issues`, `issue_changes`, `measures` (per analysis, per metric, with new-code variants), `file_measures`, `components_sbom`, `vulnerabilities`, `portfolios`, `portfolio_members`, `users`, `groups`, `permissions`, `tokens`, `audit_events`, `webhooks`, `jobs`.

### 4.4 The hard parts

1. **Issue tracking across commits.** Multi-pass matcher between the previous and new analysis of a branch: (a) rule + file + line hash + message, (b) rule + file + line hash, (c) rule + surrounding block hash for moved code, (d) same passes across files that git reports as renamed. Unmatched new issues open. SARIF `partialFingerprints` are used when an engine supplies them.
   - **Closing is scoped.** An old issue closes only if its engine ran successfully, its rule is still active, and its file was in that engine's analysed set. An engine crash, timeout, partial scan, engine upgrade or profile change must never mass-close issues or lose triage. Closures caused by a rule or engine change are tagged as such. Each analysis stores the hashes of `engines.lock` and the profile; `engines.lock` is tied to the scanner release.
   - **Across branches.** Each issue has a stable key shared across branches, so a "false positive" or "accepted" decision follows the code when a branch merges. Ingest is serialized per branch, ordered by commit ancestry, idempotent, and tolerant of force-push.
2. **New code.** Definitions: previous version, last N days, reference branch, specific analysis; PRs always use merge-base. A PR issue is "new" when it has no match in the target branch's baseline; the changed-line set is the fallback when no baseline exists. Lines alone would miss issues that a change causes in unchanged code. Coverage on new code uses the changed-line set.
   - **Which commit is analysed.** Both platforms build the PR merge commit by default while checks and comments attach to the head commit. The scanner records both SHAs, analyses the checked-out tree, and maps lines back to head for comments; findings that do not map to a diff line go in the summary.
3. **Rule catalog.** One YAML file per **canonical rule** in `rules/`: stable ID, type (bug, vulnerability, code smell, security hotspot), severity, CWE, OWASP and other standard mappings, remediation minutes, description, compliant and non-compliant examples, and a list of engine implementations with a precedence order. Issues are keyed on the canonical rule, so overlapping engines (Ruff's security rules and Bandit; PMD, SpotBugs and Checkstyle; Opengrep and FindSecBugs) produce one issue, not several. Entries for third-party rules are generated from engine metadata; descriptions are written by us or copied only where the engine's license allows. Compliance reports are generated from the mappings.
4. **Ratings.** Maintainability A–E from the debt ratio (remediation minutes over estimated development cost), reliability and security from worst open severity, security review from hotspots reviewed. Formulas documented and unit-tested.
5. **Taint analysis.** Own Opengrep taint rules per language (sources, sinks, sanitizers per framework: ASP.NET Core, Express, Spring, Django, Flask, FastAPI, net/http), plus language-native engines. Quality is measured, not asserted: recall and precision tracked per release against OWASP Benchmark (Java), Juliet, and a hand-built corpus per language. Joern (Apache-2.0) is a later option for deeper inter-procedural analysis.
6. **Duplication and metrics without heavy runtimes.** Token-based duplicate detection (rolling hash over normalized tokens) implemented in Go. Tokenization and complexity need per-language parsing; candidate is tree-sitter grammars. **Spike in Phase 0** to choose between cgo tree-sitter bindings and WASM grammars, since cgo complicates static cross-compiled binaries.

### 4.5 GitHub integration

- **GitHub App**, one per server, created through the App manifest flow (works on GitHub.com and GHES). Permissions: checks write, pull requests write, contents read, optional security events write.
- Per PR: one check run per repository (gate result, summary Markdown under 65,535 characters, annotations in batches of 50), one review containing inline comments with `suggestion` blocks where a fix exists, one summary comment updated in place (hidden marker). Batching keeps us under the roughly 80 writes a minute content limit.
- Inline review comments are placed only on lines inside the PR's diff hunks, because GitHub rejects the whole review if one comment is outside them. Other findings become check annotations or summary entries.
- **Monorepos:** one aggregate check per repository with per-project detail inside. Per-project required checks would block forever on PRs that do not touch a project.
- Merge blocking: required check in rulesets or branch protection, pinned to our App as the expected source so another workflow cannot post a same-named passing check. `merge_group` events are handled so merge queues do not stall.
- Re-run from the check UI re-evaluates the gate on the server; re-running the CI job itself is left to the user.
- **Action** `gatelo/scan-action` (composite; downloads the binary and verifies its checksum).
- CI authentication: GitHub OIDC token exchanged for a short-lived upload token; no stored secret.
- Fork PRs get no OIDC token and a read-only token. An unprivileged `pull_request` job uploads the bundle as an artifact; a `workflow_run` job submits it. The server resolves the PR from the head SHA itself, ignores identifiers inside the bundle, and marks the analysis untrusted. Never `pull_request_target` with PR code.
- On GHES the OIDC issuer is per instance and is configured on the `devops_instance`.
- Webhooks: `pull_request`, `push`, `check_run` (re-run), `installation`, repository rename/delete.
- Optional SARIF upload to code scanning within its limits (10 MB gzip, 25,000 results).

### 4.6 Azure DevOps integration

- **Marketplace extension** (`vss-extension.json`, under 50 MB): tasks `GateloScan@1` (one task for most cases) and `GateloPrepare@1` / `GateloPublish@1` (wrap a .NET or Java build). Node24 handler with Node20 and, if Phase 0 testing shows Server 2022 agents need it, Node16 fallbacks.
- PR decoration: one iteration-scoped status per repository (`gatelo/gate`, per-project detail inside), one summary thread updated in place, capped inline threads with file and line context; threads are resolved automatically when the issue is fixed. Merge blocking through a Status-check branch policy. `gatelo ado setup-policy` creates it when run by an admin (it needs "Edit policies", which the build identity does not have).
- **CI-to-server auth:** Azure Pipelines has no general OIDC token like GitHub's, so the task sends a project-scoped upload token stored as a secret variable or variable group. The server cross-checks the claimed build (build ID, repository ID, commit) against the ADO REST API before accepting the bundle.
- Decoration auth: in-pipeline `System.AccessToken` for serverless mode (docs explain granting "Contribute to pull requests" to the build identity); server-side Entra service principal or managed identity for cloud; PAT for ADO Server. Honors `Retry-After` and the 200 TSTU budget.
- Service hooks subscribed by REST: PR created, PR updated, push, build completed.
- UI contributions: build results tab, dashboard widget (gate status, ratings), repository hub link. Publishes `CodeAnalysisLogs` so the free SARIF Scans Tab works; optional `AdvancedSecurity-Publish` path for orgs that pay for it.
- Separate private extension package containing a pipeline decorator that injects the scan into every pipeline in an org.
- Coverage: reads the same Cobertura and JaCoCo files that `PublishCodeCoverageResults@2` consumes.

### 4.7 Security and supply chain of the tool itself

- Releases signed with cosign, SLSA provenance, SBOM published per release.
- `engines.lock` reviewed on every engine bump; engines verified before execution.
- Bundle upload is treated as untrusted input: size limits, schema validation, path traversal checks, per-project token scope.
- Secrets found by scanners are stored redacted.
- Tokens hashed at rest, configurable maximum lifetime, audit event for every permission, token and gate change.

### 4.8 Trust model for the gate

Results are computed in CI, and a PR author controls the PR's CI. OIDC proves which workflow ran, not that its results are honest. The design therefore separates advisory and enforced use:

- The server takes the quality gate and profile from server configuration (or the target branch), never from the PR head.
- The server verifies upload claims (repository ID, commit SHA, workflow reference) against the platform before accepting a bundle and records whether the pipeline definition was changed by the PR.
- Enforced setups are documented per platform: GitHub required workflows / rulesets with the check pinned to our App; ADO required templates or pipelines whose YAML lives in a protected repo.
- Authorization: marking an issue "false positive" or "accepted" changes the gate, so it needs a specific permission and is audited. Inline suppression comments are allowed, counted, and can be disallowed per rule or shown as a gate condition.
- A threat-model document (`docs/threat-model.md`) is written in Phase 0 and states plainly what the gate does and does not guarantee.

### 4.9 Operations

- Bundle format and API are versioned; the server accepts scanners from the previous two minor scanner versions (see `docs/bundle-format-v1.md`) and rejects others with an upgrade message.
- Database migrations run forward automatically on start; upgrade notes list any release that needs a manual step.
- Backup is a PostgreSQL dump plus the blob store; restore is tested in CI.
- Air-gapped installs: mirror settings for engine downloads and vulnerability data, plus an offline bundle of both.

## 5. Repository layout

```
cmd/gatelo/               scanner CLI
cmd/gatelo-server/        server
internal/scanner/       detect, engines (one adapter package per engine), sarif, fingerprint, newcode, coverage, duplication, metrics, bundle
internal/server/        api, ingest, tracking, measures, gate, ratings, portfolio, reports, auth, audit, webhooks
internal/decorate/      github, azuredevops
internal/store/         migrations (SQL), queries (sqlc)
api/openapi.yaml        API contract
rules/                  rule catalog YAML, Opengrep rules, standard mappings, test fixtures per rule
web/                    React + TypeScript + Vite UI
integrations/github-action/   integrations/azure-devops-extension/   integrations/ado-decorator/   integrations/vscode/
deploy/                 Dockerfiles, docker-compose.yml, helm/
testdata/corpus/        sample projects per language with expected findings
docs/                   architecture.html (Mermaid diagrams), user and admin guides
engines.lock   README.md   LICENSE   NOTICE   CONTRIBUTING.md   SECURITY.md   GOVERNANCE.md
```

## 6. Phases

Each phase ends with a tagged release that is usable on its own. Durations assume one person with AI agents and are estimates.

**Phase 0 — Foundations (2–3 weeks)**
- `git init`, Apache-2.0 LICENSE, NOTICE, README, `docs/architecture.html` with topology and data-flow diagrams, CONTRIBUTING with DCO sign-off (no CLA).
- Go module, UI scaffold, OpenAPI skeleton, migrations, CI (lint, test, release with signing).
- `engines.lock` format and engine manager with checksum verification.
- Spikes: tree-sitter in a static Go binary; issue-tracking matcher prototype on a real repo history; MSBuild analyzer injection on a multi-target solution; engine runtime provisioning and the Windows engine matrix; ADO threads API schema and ADO Server version behavior (including which Node handlers its agents support); GitHub App manifest flow on GHES.
- `docs/threat-model.md`; bundle format v1 specification.
- Name and trademark check before anything is published.
- Exit: `gatelo version` and an empty server run from one `docker compose up`.

**Phase 1 — Serverless scanner with PR feedback on both platforms (5–7 weeks)**
- Engine adapters: Ruff, Bandit (Python); ESLint + typescript-eslint (JS/TS); staticcheck, gosec (Go; built, with a pinned Go runtime and offline module checks, issue 28 done); Roslyn analyzers through `gatelo exec` (C#); Gitleaks (secrets). SARIF normalization, canonical-rule deduplication, generic SARIF import.
- Changed-line set, coverage import (LCOV, Cobertura, OpenCover/Coverlet, Go cover), local gate, `gatelo.yml`.
- GitHub Action with check run, in-diff review comments and summary comment using `GITHUB_TOKEN`; fork PR pattern.
- Azure Pipelines task (first version of the extension) posting PR status and threads with `System.AccessToken`; `CodeAnalysisLogs` artifact.
- Exit: public demo repos on GitHub and Azure DevOps where a PR that adds a bug, or adds changed lines with coverage below the threshold, fails the check.

**Phase 2a — Server, tracking, GitHub App, minimal UI (6–8 weeks)**
- Bundle upload with claim verification, ingest queue, scoped issue tracking, measures, ratings, quality profiles and gates, issue lifecycle (open, confirmed, accepted, false positive, fixed) with comments and assignment.
- UI: project overview, issues list and detail with code view, PR and branch views, rules browser, gate and profile editors.
- GitHub App (server-side decoration, aggregate check, merge queue), OIDC upload auth, webhooks, monorepo projects.
- Local accounts, OIDC SSO, roles, project tokens, audit events table (UI later).
- Exit: GitHub PRs are blocked through the server; main-branch history is tracked across 50+ analyses of a real repo with correct issue continuity, including an engine upgrade and a forced engine failure that close no issues wrongly.

**Phase 2b — Azure DevOps through the server (3–4 weeks)**
- Full extension: tasks, upload token flow with build verification, server-side status and threads, `gatelo ado setup-policy`, service hooks. Tested on Azure DevOps Services and Server 2022, Linux and Windows agents.
- Exit: an ADO PR is blocked through the server on both cloud and Server.

**Phase 2c — Java/Kotlin and measures history (3–4 weeks)**
- PMD, SpotBugs, Checkstyle, detekt, JaCoCo, with Maven and Gradle integration. Measures history and trend charts in the UI.

**Phase 3 — Security depth (6–8 weeks)**
- Own Opengrep rule packs with taint rules for C#, JS/TS, Java, Python, Go; FindSecBugs; security hotspots workflow. C# taint is the weakest area: Security Code Scan appears unmaintained (to verify), so C# depends mostly on our own Opengrep rules; the README states this gap until benchmarks show otherwise.
- IaC: Checkov for Terraform, Bicep, GitHub Actions and Azure Pipelines YAML; hadolint for Dockerfile. SQL: sqlfluff.
- Benchmark harness and published scores per release; false-positive feedback loop from "false positive" resolutions.
- Custom rules: users add Opengrep rules and custom secret patterns through the UI or repo.
- Exit: published benchmark numbers; every v1 language has at least a defined minimum rule set covering the OWASP Top 10 categories that apply to it.

**Phase 4 — Dependencies and enterprise access (4–6 weeks)**
- SBOM generation (CycloneDX, SPDX export), vulnerability matching with OSV data, server-side re-evaluation of stored SBOMs when new advisories arrive, license policy, OpenVEX export, exploited-vulnerability data (CISA KEV, EPSS).
- SAML, group sync, SCIM 2.0, audit log with export and streaming, token lifetime and session policies.
- Exit: a new advisory raises an alert on an already-analysed project without a rescan; SCIM tested against Entra ID and Okta.

**Phase 5 — Portfolios and compliance (4–6 weeks)**
- Applications (multi-project, multi-branch) and hierarchical portfolios with aggregated ratings and trends.
- Reports: OWASP Top 10, CWE Top 25, PCI DSS, OWASP ASVS, STIG, CASA; per project and portfolio; PDF, CSV, JSON; scheduled email.
- Sonar migration: `gatelo import sonarqube` (profiles, gates, issue statuses through the Sonar web API), Sonar generic issue and coverage formats, compatible gate-status and badge endpoints for existing scripts.
- ADO dashboard widget and build results tab; GitHub SARIF upload option.
- Exit: v1.0. Feature table in README maps every Enterprise row in section 3 to a shipped feature or an explicit "not planned".

**Phase 6 — Scale and AI (ongoing)**
- Helm chart, multiple server replicas, table partitioning, load test at 10M+ LOC and 1,000 projects.
- Optional AI fix suggestions and PR review with a user-supplied model; MCP server; ADO decorator extension.

**Phase 7 — Reach (ongoing)**
- VS Code extension, GitLab and Bitbucket decoration, C/C++ (clang-tidy, cppcheck), PHP, Ruby, Swift, Rust profiles, Joern-based deep analysis.

## 7. Open-source project setup

- Apache-2.0 with DCO; no CLA, so the license cannot be changed later by a single owner. State this in GOVERNANCE.md as the "stays free" guarantee.
- Public roadmap, rule-contribution guide (each rule needs positive and negative fixtures), security policy with private reporting.
- Telemetry off by default.
- Documentation site, docker-compose quick start under five minutes, public demo instance.

## 8. Verification

- **Unit and golden tests:** each engine adapter against recorded engine output; tracking matcher against scripted histories (edit, move, rename, revert); rating and gate formulas.
- **Corpus tests:** `testdata/corpus/<language>` projects with expected findings; CI fails on unexpected drift when an engine version changes.
- **Rule tests:** every own rule has compliant and non-compliant fixtures; benchmark harness runs OWASP Benchmark and Juliet and records recall and precision.
- **End-to-end:** `docker compose up`, scan corpus, assert API state; scripted PRs against a GitHub test org and an Azure DevOps test org assert check run, status, comments and merge blocking; nightly matrix against GHES and Azure DevOps Server 2022.
- **Dogfooding:** the project scans itself on every PR from Phase 1.
- **Performance:** ingest and UI budgets measured on a 1M LOC project each release.
- **Docs:** README and `docs/architecture.html` updated in the same commit as any feature, endpoint or config change.

## 9. Risks and open items

| Risk or open item | Handling |
|---|---|
| Rule breadth and quality is the real moat of SonarQube; writing rules is the largest ongoing cost. | Lean on mature engines for quality rules; spend own effort on taint rules; publish benchmark numbers honestly. |
| Name and trademark risk. | The name `gatelo` was chosen after screening GitHub, npm, PyPI and crates.io; no trademark search has been done; a trademark check is still required before anything is published. Do not use Sonar marks in the product. |
| Go static binary with tree-sitter. | Spike done (`spikes/treesitter/README.md`): pure-Go `gotreesitter` behind an interface; cgo bindings as fallback. Open: deeper tests for JS/TS/Java/Kotlin, grammar license audit. |
| A gate computed in CI can be subverted by whoever controls the pipeline. | Trust model in 4.8; enforced setups documented; serverless mode labelled advisory. |
| Phase 2a is the largest and riskiest phase (tracking correctness). | Matcher prototyped in Phase 0 (`internal/server/tracking`, replay in `spikes/tracking/`); scripted-history tests written before the ingest worker. The replay used a toy analyser, so real engines must be replayed in Phase 1, and the `issues` table needs a column for the pre-close status. |
| Unverified dates and facts from research: global PAT end date (2027-01-27), Node20 task runner removal (2027-02-01), Security Code Scan maintenance status. | Re-check against Microsoft Learn and the repo in Phase 0. |
| Unverified in research: ADO threads REST schema, build-tab target IDs, service hook limits, GHES and ADO Server version matrix, SonarQube ADO extension behavior, licenses of community Opengrep rule sets, exact Sonar Enterprise prices. | Verify in Phase 0 spikes; none blocks the architecture. |
| Engine supply chain compromise. | Lock file, checksums, signatures, no-network execution, fast revocation release. |
| One-maintainer sustainability. | Usable releases every phase; contributor docs from day one. |
| Sonar import relies on Sonar's web API from the user's own instance. | Import only the user's own configuration and issue statuses; no Sonar rule text is copied. |

## 10. Design changes required by the threat model

`docs/threat-model.md` (Phase 0) found the following contradictions and gaps in this plan. Each
must be resolved in the phase shown before that phase's exit; until then the related guarantee
must not be claimed in the README or the UI.

| # | Finding | Resolution to design | Phase |
|---|---|---|---|
| 1 | §4.8 says the profile never comes from the PR head, but §4.1 has the scanner in CI choose engines from the profile. | In server mode the scanner fetches the profile from the server; the server rejects a bundle whose profile hash or analysed-engine set does not match. | 2a |
| 2 | Fork PR protections exist only on the server path, and "untrusted" has no defined effect. | Serverless fork results are labelled advisory in the check itself. Define what an untrusted analysis may and may not set (it must not produce a passing required check on its own). | 1, 2a |
| 3 | On Azure DevOps, "Contribute to pull requests" lets any pipeline post a passing `gatelo/gate` status. No equivalent of GitHub App pinning is known. | Research whether a status policy can be bound to a posting identity. If it cannot, document ADO serverless as advisory only and require server-posted status for enforcement. | 1, 2b |
| 4 | Pinning a required check to our GitHub App is stated as settled but was not researched. | Verify rulesets and branch protection behaviour on GitHub.com and GHES. | 0 |
| 5 | Fork OIDC token behaviour is asserted but unverified. | Verify with a test fork. | 1 |
| 6 | Secrets are redacted only in server storage, not in the bundle, the `CodeAnalysisLogs` artifact, PR comments or SARIF upload. | Redact at the scanner, before any output leaves the process. | 1 |
| 7 | Gate result is undefined when an engine crashes or times out. | A required engine that did not complete makes the gate fail (or "error"), never pass. | 1 |
| 8 | Build-coupled analysis (`gatelo exec`, Java builds, tests) runs PR code in the job that holds the upload credential, so results and coverage are not tamper-resistant even in enforced mode. | State this limit in the docs and UI. Evaluate a split job layout (build in one job, credentialed upload in another) and say what it does and does not fix. | 2a |
| 9 | "No-network execution" has no mechanism; agent-runtime fallback conflicts with "every engine pinned"; signature checks, suppression policy, enforced-setup docs, SLSA provenance and SBOM have no phase. | Name the sandbox mechanism per OS or drop the claim; record the runtime used in the bundle; assign each item a phase. | 0–1 |
| 10 | Not specified: webhook and service-hook authentication, storage of the server's GitHub and ADO credentials, verification of GitHub repositories built by Azure Pipelines, ADO fork PRs, binding an ADO bundle to exactly one build. | Specify each in the Phase 2a/2b design before coding. | 2a, 2b |
