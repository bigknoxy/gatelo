# Qualor verification and engine license table

> Dated working notes (December 2026). Claims marked (U) or (I) are unverified; not a statement about any third-party product.

> Research report gathered 2026-12-02 by a research agent using web sources. Kept verbatim as supporting material for `docs/implementation-plan.md`. Claims marked unverified there must be re-checked before they are relied on.

# Qualor and engine license verification (as of 2026-12-02)

Qualor exists, and its repo is real and active. It is not fully OSI-licensed, though: two parts of it are source-available. Facts below come from the GitHub API and the repo's own files (README, LICENSE, `enterprise/LICENSE`, `docs/guide/*`, CHANGELOG). I did not read qualor.dev or the Docker Hub pages. Everything below is verified from those primary sources unless marked otherwise.

## Part 1: Qualor

| Item | Finding |
|---|---|
| Repo | [qualor-dev/qualor](https://github.com/qualor-dev/qualor) exists. It is public and not archived, and the owner is a GitHub Organization named "Qualor". Homepage is qualor.dev. |
| Size | 18 stars, 3 forks, 0 open issues. |
| Dates | The org and repo were created 2026-09-25. The first release was v0.1.0 on 2026-09-29, and the latest is v0.18.1 on 2026-12-02. |
| Cadence | 28 releases in about 9 weeks, roughly one every 2 to 3 days. |
| Who | The API shows 2 contributors. "gurfing" has 2,448 commits and "balazsvargaosi" has 1 (a merged PHPStan fix). No company or named individual is shown. The repo has an AGENTS.md and ready-made AI rollout prompts. That pace is likely AI-assisted (my inference). It is effectively a solo project. |
| Stack | TypeScript with Fastify and PostgreSQL 18, plus a UI package. The scanner image also bundles Go, Java, Python and C# tooling. I found no search index or message queue in the compose file or server dependencies (absence only partly checked). |
| Deployment | A single server container with its own PostgreSQL via Docker Compose ([deploy/docker-compose.yml](https://github.com/qualor-dev/qualor/tree/main/deploy)), plus a Helm chart in `deploy/helm`. |
| Scanner | It runs in CI and uploads results. CI runs the `qualor/scanner` image, using a GitLab component, a GitHub Action, an Azure Pipelines YAML or `qualor scan`. The server holds a copy of the Trivy vulnerability database and re-checks stored dependency lists against it. |

**Licensing (verified)**

| Part | License | OSI? |
|---|---|---|
| Root `LICENSE` | MIT, "Copyright (c) 2026 Qualor contributors" | Yes |
| `enterprise/` | Qualor Enterprise Licence. It is source-available. Production use needs a paid key, and bypassing the key check is forbidden. Outside contributions to this directory are not accepted. | No |
| Qualor's own security and code-quality rules | PolyForm Shield 1.0.0, source-available, per `docs/guide/languages-and-analyzers.md`. Shield restricts competing products. I did not locate the rules' own LICENSE file. | No |

**Free versus paid (exact, per README and `docs/guide/enterprise.md`)**
- **Community (free):** no limits on lines of code, users or projects. It includes the quality gate on new code, coverage and duplication, merge request comments, AI review on your own model, a VS Code extension, vulnerability tracking and fix merge requests, Jira and Azure Boards, a SonarQube import, and roles.
- **Business ($4,900 a year per instance):** SSO, audit log, support bundle, exploited-vulnerability data (CISA KEV, FIRST EPSS), vulnerability alerts, SBOM and VEX export, and a licence policy.
- **Enterprise ($12,000 a year):** everything in Business, plus SCIM, audit log streaming, multiple identity providers, **compliance reports**, portfolio reports and automatic fix suggestions.
- Telemetry is on by default and can be turned off with `QUALOR_TELEMETRY=false`.

**Feature checks**

| Feature | Finding |
|---|---|
| Issue tracking across commits | Documented as tracked across commits. I found no description of the fingerprint algorithm. Closed issues that reappear within 30 days get their earlier status back. |
| New-code gate | Verified. The baseline is the merge-base for PRs and branches, and configurable on main. The default gate has `new_coverage` < 80% and duplication > 3%. Coverage and duplication conditions are skipped below 20 new lines. |
| Branch and PR analysis | Verified. Both are in Community. |
| ADO PR decoration | **Real, not just a pipeline task.** Qualor posts a `qualor/<project>` status on the PR iteration, an edited summary thread, and up to 50 inline threads. You can enforce the merge block with a Status-check branch policy. It supports Azure DevOps Services and Server, tested on 2022.2 and 20.0. |
| SonarQube import | `qualor import sonarqube` copies gates, profiles and issue statuses. It does not copy hotspot reviews, history, non-main branches or rule parameters. |
| Coverage | lcov, cobertura, jacoco and gocover. |
| Taint analysis | Qualor's own taint rules for JS, TS, Python, Java, Go and C#. A Roslyn taint engine handles C#. |
| Compliance reports | Enterprise only. It maps findings to five standards and exports JSON, CSV or PDF. |

**Weaknesses (verified or inferred)**
- It is very young: 10 weeks old, 18 stars, one effective maintainer, and no independent reviews.
- Several core features are not OSI-licensed, namely the rules and the enterprise features. A fully-OSI competitor can use this as a differentiator.
- The SonarQube import covers only main-branch issues and some profile rules.
- All 9 recently closed issues were fixed within days, so the issue tracker shows no backlog yet.
- Analyzers need the project prepared first (installed `node_modules`, compiled classes), and C# analysis must run inside your own build.

## Part 2: Engine licenses and SARIF

I checked licenses via GitHub's license detection, plus the LICENSE file for ambiguous cases. I checked SARIF by searching each repo's code for SARIF output code or docs. Where that search returned nothing, I recorded "no native output found". That is weaker than a positive finding.

| Tool | License | SARIF native? | Verified? |
|---|---|---|---|
| Joern | Apache-2.0 | yes (SARIF code in repo) | license yes, SARIF partial |
| Gitleaks | MIT | yes | yes |
| detect-secrets | Apache-2.0 | no | yes (no hits) |
| Trivy | Apache-2.0 | yes | yes |
| Grype | Apache-2.0 | yes | yes |
| Syft | Apache-2.0 | no (SBOM tool) | yes (no hits) |
| OSV-Scanner | Apache-2.0 | yes | yes |
| cdxgen | Apache-2.0 | no (SBOM tool) | yes (no hits) |
| Checkov | Apache-2.0 | yes | yes |
| KICS | Apache-2.0 | yes | yes |
| Ruff | MIT | yes | yes |
| Bandit | Apache-2.0 | yes | yes |
| ESLint | MIT | no (via converter) | license yes, no hits |
| Biome | Apache-2.0 (the repo may also carry MIT, which I did not check) | yes | yes |
| oxlint (oxc) | MIT | yes | yes |
| golangci-lint | **GPL-3.0** | yes | yes |
| gosec | Apache-2.0 | yes | yes |
| staticcheck | MIT | yes (`lintcmd/sarif.go`) | yes |
| PMD (incl. CPD) | BSD-style (GitHub shows NOASSERTION) | yes | yes for PMD. I did not test CPD. |
| SpotBugs | LGPL-2.1 | yes | yes |
| FindSecBugs | LGPL-3.0 | no (runs as a SpotBugs plugin, so SpotBugs emits SARIF) | license yes |
| Checkstyle | LGPL-2.1 | yes | yes |
| dotnet/roslyn-analyzers | The repo is **archived** and shows no license. Its code moved to dotnet/roslyn (MIT) and dotnet/sdk (MIT). | Roslyn compiler emits SARIF (`/errorlog`) | repo status yes, SARIF from knowledge |
| Security Code Scan | LGPL-3.0 | yes (SARIF logger in its tool) | yes |
| clippy | Apache-2.0 (repo may be dual-licensed, which I did not check) | no (via converter) | license yes, no hits |
| clang-tidy | Apache-2.0 with LLVM exception (LLVM LICENSE.TXT) | no for clang-tidy (via converter). The clang compiler has SARIF support. | license yes, SARIF partial |
| cppcheck | **GPL-3.0** | no native output found (via converter) | license yes |
| PHPStan | MIT | no (via converter) | license yes |
| Psalm | MIT | yes | yes |
| RuboCop | MIT | yes (`sarif_formatter.rb`) | yes |
| Brakeman | **Brakeman Public Use License (not OSI).** Commercial use needs a paid licence. Code from before 2018-06-15 is MIT. | yes | yes |
| detekt | Apache-2.0 | yes | yes |
| SwiftLint | MIT | yes (`SARIFReporter.swift`) | yes |
| ShellCheck | **GPL-3.0** | no (via converter) | license yes, no hits |
| hadolint | **GPL-3.0** | yes | yes |
| sqlfluff | MIT | unclear: 3 hits in the CLI code that I did not read | license yes, SARIF **not verified** |
| jscpd | MIT (at kucherenko/jscpd, not kucherdev) | yes (the repo description lists a SARIF reporter) | yes |
| lizard | MIT | no (via converter) | yes (no hits) |
| scc | MIT | no | license yes, no hits |
| ast-grep | MIT | unclear: only CHANGELOG-type hits | license yes, SARIF **not verified** |
| tree-sitter | MIT | n/a (a parser library) | license yes |
| ScanCode toolkit | Apache-2.0 for code and CC-BY-4.0 for its data (per NOTICE) | no (via converter) | yes |
| Dependency-Track | Apache-2.0 | yes (SARIF findings export template) | yes |

**License implications for "fully OSI-licensed" with embedded engines**
- **GPL-3.0:** golangci-lint, cppcheck, ShellCheck and hadolint. Run them as separate processes. Do not link or embed them.
- **Not OSI:** Brakeman. Exclude it, or make it an opt-in user-installed tool.
- **LGPL:** SpotBugs, FindSecBugs, Checkstyle and Security Code Scan. Invoking them as external tools is fine.
- **Qualor-bundled rules:** PolyForm Shield. Do not reuse them.

## Part 3: Other SonarQube-like servers launched 2024 to 2026

I searched GitHub repos created from 2024 on. Search found no relevant Show HN posts. The only Show HN hit was Bearer in 2023, which is a SAST scanner and not a server.

| Repo | License | Stars | Created |
|---|---|---|---|
| [lvaoliveira/sonda](https://github.com/lvaoliveira/sonda), a single-binary analyzer with quality gates | Apache-2.0 | 13 | 2026-10 |
| [sraisl/polyscan](https://github.com/sraisl/polyscan), a SAST orchestrator | none stated | 0 | 2026-07 |
| [FlorianWenzel/codepulse](https://github.com/FlorianWenzel/codepulse), a self-hostable quality and security platform | Apache-2.0 | 0 | 2026-05 |
| [fatmuh/lens](https://github.com/fatmuh/lens), a single-binary scanner | MIT | 0 | 2026-06 |
| [madhavbuilds/Vett](https://github.com/madhavbuilds/Vett), an AI codebase health scanner | MIT | 0 | 2026-04 |

- Repowise is AGPL-3.0 according to a comparison page. I did not check its repo, so its stars and details are unverified.
- Opengrep is LGPL-2.1 per a guide. It is an engine, not a server.
- Qualor is by far the most developed of these.

Sources:
- [qualor-dev/qualor](https://github.com/qualor-dev/qualor)
- [AlternativeTo: Qualor](https://alternativeto.net/software/qualor/about/)
- [AlternativeTo: open-source SonarQube alternatives](https://alternativeto.net/software/sonarqube/?license=opensource)
- [Repowise: SonarQube alternatives](https://repowise.dev/blog/comparisons/sonarqube-alternatives)
