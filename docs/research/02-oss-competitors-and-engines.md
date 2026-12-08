# Open-source competitors and analysis engines

> Dated working notes (December 2026). Claims marked (U) or (I) are unverified; not a statement about any third-party product.

> Research report gathered 2026-12-02 by a research agent using web sources. Kept verbatim as supporting material for `docs/implementation-plan.md`. Claims marked unverified there must be re-checked before they are relied on.

# Market map: open-source alternatives to SonarQube Enterprise (as of 2026-12-02)

**Method and caveats.** I ran about 16 web searches and fetches. Items marked **(V)** were verified against a page fetched or returned in this session. Items marked **(U)** come from my background knowledge or weak sources and were not verified. Several GitHub fetches returned no release dates or last-commit dates, so project health is only partly checked.

## Most important finding

A direct competitor already exists: **Qualor**. It is a self-hosted platform that runs existing analyzers, tracks issues across commits, applies a quality gate to new code, and does branch analysis and merge request comments. It also imports SonarQube quality profiles, gates and issue statuses. Sources: [AlternativeTo](https://alternativeto.net/software/qualor/about/) and [GitHub](https://github.com/qualor-dev/qualor).
- **License (V):** the code is MIT. Its security rules are source-available. The `enterprise/` folder is under a source-available license that needs a key.
- **Pricing (V):** a perpetual paid edition costs $4.9k to $12k, per AlternativeTo.
- **Paid tiers (V):** portfolio and compliance reports and SCIM are paid. SSO, audit log and SBOM/VEX export are also paid.
- **Analyzers (V):** ESLint, Ruff, PMD, SpotBugs, Roslyn, detekt, SwiftLint, OpenGrep, Gitleaks and Trivy. It also imports SARIF from other tools.
- **Maturity (V):** the repo has only 18 stars, 2,449 commits, and docs referencing version 0.18.
- **Integrations (V):** the GitHub repo lists a GitHub Action, a GitLab CI/CD component, Azure Pipelines, a VS Code extension and an MCP server.

Your "free alternative" pitch should be positioned against Qualor, not against an empty field.

## A. Platforms

| Tool | License / hosting | Pricing | Notes |
|---|---|---|---|
| SonarQube Community Build | Open source, self-hosted | Free | **(V)** Main branch only. No PR analysis or PR decoration. No portfolios or compliance reports. Azure DevOps is listed as "Included". [Feature table](https://docs.sonarsource.com/sonarqube-community-build/feature-comparison-table/) |
| SonarQube Enterprise | Commercial | Per instance, by lines of code. About $2.5k/yr for 100k lines is a third-party estimate **(U)** | Portfolios, compliance reports and PDF reports are Enterprise and Data Center only. SCA is a separate subscription. |
| [Semgrep CE](https://semgrep.dev/docs/licensing) / AppSec Platform | CE is LGPL-2.1 engine. Platform is SaaS | Free up to 10 contributors. Paid is $30 to $40 per contributor per month, and sources conflict **(V)** [pricing](https://semgrep.dev/pricing) | The platform provides the dashboard. CE has no server. |
| Opengrep | LGPL-2.1, CLI **(V)** | Free | Fork of Semgrep v1.100.0. Launched in early 2025 after the Dec 2024 rules relicense. Backers are Aikido, Endor Labs, Orca, Amplify and Kodem. 3.4k stars. [GitHub](https://github.com/opengrep/opengrep), [InfoQ](https://www.infoq.com/news/2025/02/semgrep-forked-opengrep) |
| CodeQL / GitHub Advanced Security | Proprietary CLI terms | Paid | **(V)** Free only for OSI-licensed open-source code. Private repos need a paid license. The terms text I found is the 2020 version, so check the current one. [license](https://securitylab.github.com/tools/codeql/license) |
| Codacy | SaaS, with self-hosting disputed | About $18 per developer per month **(V)** | Sources conflict on whether self-hosting exists. [pricing](https://www.codacy.com/pricing) |
| DeepSource | SaaS, with self-hosted on the Enterprise tier | $24 to $30 per contributor per month **(V)** | [billing docs](https://docs.deepsource.com/docs/platform/reference/billing) |
| Qodana (JetBrains) | Community linters are free. Server is paid | Per contributor. Self-hosted via AWS is custom priced, with a 10-contributor minimum **(V)** | [pricing](https://www.jetbrains.com/help/qodana/2026.2/pricing.html) |
| Snyk Code, Checkmarx, Veracode | Commercial SaaS | | **(U)** I did not research these. |
| Qlty | **(V)** Business Source License 1.1 ("Fair Source"), not OSI open source. It converts to GPL later, and I did not find the date. 3.2k stars. | CLI is free | The CLI runs 70+ tools. Whether the cloud server is open is unclear. [blog](https://qlty.sh/blog/qlty-cli-is-fair-source), [GitHub](https://github.com/qltysh/qlty) |
| Trunk Check | **(V)** Closed-source core. Plugins are MIT. Free in public repos | | Not open source. [licensing](https://docs.trunk.io/code-quality/licensing) |
| Bearer CLI | **(V)** Elastic License 2.0 (source-available). 2.8k stars | | Cycode acquired Bearer in 2024. ELv2 bars offering it as a hosted service. |
| Horusec | **(V)** Apache-2.0. 1.3k stars | | I could not confirm whether it is active. |
| MegaLinter, reviewdog | **(U)** Open source (MIT, I believe) | | Not researched. |
| DefectDojo, Dependency-Track | **(U)** Open source. DefectDojo is BSD-3 and Dependency-Track is Apache-2.0. | | Not researched. Both are vulnerability-management servers, not code quality. |
| Betterscan | | | I could not verify it. The GitHub URL I tried returned 404. |
| SonarQube community branch plugin | **(U)** Third-party plugin | | Not researched. Licensing terms not reviewed. |

AI reviewers **(V, vendor blogs)**:
- PR-Agent is Apache-2.0 and community-owned. Kodus has an AGPL core.
- CodeRabbit self-hosting needs an enterprise plan with a minimum of 500 seats. [sources](https://dev.to/rahulxsingh/15-open-source-ai-code-review-tools-2026-605)

## B. Embeddable engines

| Engine | License | SARIF | Embedding notes |
|---|---|---|---|
| Opengrep | LGPL-2.1 **(V)** | Yes **(V)** | Run it as a subprocess to avoid linking issues. It has cross-function and cross-file taint tracking and a Windows build. |
| Semgrep CE engine | LGPL-2.1 **(V)** | Yes **(U)** | Semgrep-maintained rules are under the Semgrep Rules License v1.0. It limits use to internal business purposes and bars redistribution or offering them as a service. **(V)** [FAQ](https://docs.semgrep.dev/faq/overview). **Do not bundle those rules.** |
| CodeQL | Proprietary terms **(V)** | Yes | Unusable in a free product for private code. |
| Joern | Apache-2.0 **(U)**. I could not confirm it. | | Heavy because it runs on the JVM. It could cover taint and data flow. |
| TruffleHog | **AGPL-3.0**, SARIF supported, 29.9k stars **(V)** | Yes | Fine as a subprocess. An AGPL dependency conflicts with a permissive license if linked. |
| Kingfisher (MongoDB) | Apache-2.0 **(V, secondary sources)** | | Rust. It validates whether found secrets are live. |
| Gitleaks, detect-secrets | **(U)** MIT and Apache-2.0 | | Not verified. |
| Trivy | **(U)** Apache-2.0 | | **(V)** In March 2026 malicious Trivy 0.69.4 and its GitHub Actions were published. The last clean release was 0.69.3. Pin versions and checksums for every engine you embed. [Aqua](https://www.aquasec.com/blog/trivy-supply-chain-attack/) |
| Per-language linters | | | **(U)** I did not verify these licenses. The list is from memory. |
| ↳ Permissive | | | Ruff and ESLint are MIT. Bandit, gosec and golangci-lint are Apache-2.0 or GPL-3.0 **(U)**. PMD is BSD. |
| ↳ LGPL | | | SpotBugs, FindSecBugs and Checkstyle are LGPL. |
| ↳ GPL | | | cppcheck is GPL-3.0. Run it as a subprocess. |
| SCA, IaC, duplication, metrics | | | **(U)** Not verified. Terrascan may be archived. |
| Coverage formats | | | **(U)** LCOV, Cobertura, JaCoCo and OpenCover are all open formats. |

The safe pattern for any GPL or AGPL tool is a separate process that outputs SARIF. Do not link it as a library.

## C. Standards

All entries are **(U)** from background knowledge except where noted.
- **SARIF 2.1.0** is an OASIS standard. It is the main integration format. Qualor already ingests it **(V)**.
- **CycloneDX and SPDX** cover SBOMs. **OpenVEX** covers vulnerability exploitability. Qualor's paid tier exports SBOM and VEX **(V)**.
- **CWE and OWASP** mappings are carried in rule metadata. They are the basis of compliance reports.
- **Code Climate / GitLab code quality JSON** is a lightweight format for MR widgets.

## D. The gap (my inference, not verified fact)

**Pieces that exist for free:** the engines, SARIF, and basic server plus quality-gate platforms like Qualor.

**Where SonarQube Enterprise still leads:**
1. Maturity and breadth of rules. Sonar maintains a single curated ruleset. A new project would be orchestrating other people's rules.
2. Portfolios, compliance and regulatory reports. SonarQube gates these to Enterprise. Qualor gates them to its paid Enterprise tier **(V)**. Making these free is a credible differentiator.
3. Fully free PR decoration across GitHub, GitLab, Azure DevOps and Bitbucket. SonarQube Community lacks PR decoration **(V)**. The Azure DevOps claim on the downloads page conflicts with the feature table. I would test Azure DevOps first.
4. A clean license. Qualor, Qlty, Bearer and Trunk each have source-available or closed parts **(V)**. A genuinely OSI-licensed server with no paid tier would be distinctive.
5. Quality-gate semantics that match Sonar's "new code" definitions and its metrics. This is a hard engineering problem.

**Risks:**
- Rule licensing: Semgrep's rules are off limits, so you need Opengrep with your own or community rules.
- Supply chain: you will be embedding many third-party binaries, as the Trivy incident showed.
- Qualor is a funded-looking competitor with a head start. It shows 18 stars, so adoption is low **(V)**.

**Recommended next steps:** read Qualor's feature set in depth, then decide whether to contribute or differentiate. Verify the Joern, Gitleaks and per-linter licenses against each repo's LICENSE file before committing to them.
