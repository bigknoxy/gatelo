# SonarQube editions, features and pricing

> Dated working notes (December 2026). Claims marked (U) or (I) are unverified; not a statement about any third-party product.

> Research report gathered 2026-12-02 by a research agent using web sources. Kept verbatim as supporting material for `docs/implementation-plan.md`. Claims marked unverified there must be re-checked before they are relied on.

# SonarQube baseline for parity planning (as of 2026-12-02)

The edition matrix and licensing come from official Sonar pages. Prices are mostly unverified. I could not confirm the architecture, SARIF and generic-issue formats, quality-gate or issue-lifecycle details, or user complaints beyond a few snippets.

## 1. Lineup and licensing

| Product | Notes | Source |
|---|---|---|
| SonarQube Server | Developer, Enterprise and Data Center editions, each licensed per instance per year by LOC. Data Center is Enterprise plus HA and Kubernetes autoscaling. | [editions](https://docs.sonarsource.com/sonarqube-server/discovering/sonarqube-server-editions) |
| Community Build | Free, self-hosted. | [feature table](https://docs.sonarsource.com/sonarqube-community-build/feature-comparison-table/) |
| SonarQube Cloud | Free (private projects up to 50k LOC), Team (from $34/mo), Enterprise (custom). Free for OSS maintainers. | [pricing](https://www.sonarsource.com/plans-and-pricing/) |
| SonarQube for IDE | Not researched. | |

- **Licensing:** Since 2024-11-29, the analyzers bundled with Community Build and IDE are under Sonar's source-available SSALv1. SSAL is not OSI open source. Binaries and the source without analyzers remain LGPLv3 ([license](https://www.sonarsource.com/license/), [source-available](https://www.sonarsource.com/open-source/source-available/)).
- **Contested:** The community questions whether Sonar can relicense contributed analyzers ([forum](https://community.sonarsource.com/t/a-new-sonar-license-for-sonarqube-analyzers/130731)).
- **Not verified:** Which code is fully closed. This includes the commercial-edition engine, the advanced taint engine and the Data Center code.

## 2. Feature matrix

Sources: [editions](https://docs.sonarsource.com/sonarqube-server/discovering/sonarqube-server-editions) and the [Community Build feature table](https://docs.sonarsource.com/sonarqube-community-build/feature-comparison-table/).

| Feature | Community Build | Developer | Enterprise |
|---|---|---|---|
| Branch analysis | Main branch only | Yes | Yes |
| PR analysis, decoration, quality gate and merge blocking | No | Yes | Yes |
| Custom quality profiles and gates | Yes (per the Community Build table) | Yes | Yes, plus prioritized rules in gates |
| Injection / taint detection | No | Yes | Yes, plus custom security-engine configuration |
| Secrets detection | Not verified | Not verified | Custom secret patterns |
| Paid languages | None | ABAP, C, C++, Objective-C, Swift, T-SQL, PL/SQL, Dart, Groovy, R, Shell, PowerShell, YAML, JSON, Ansible, Azure Pipelines, GitHub Actions | Adds Apex, COBOL, Gosu, JCL, MuleSoft DataWeave, PL/I, RPG, VB6 |
| Applications | No | Yes | Yes |
| Portfolios, dashboards, compliance, regulatory and PDF reports | No | No | Yes |
| SAML SSO | Yes | Yes | Yes |
| SCIM provisioning | No | No | Yes |
| Audit logs | No | No | Yes |
| Token lifetime limits, active session timeout | No | No | Yes |
| Monorepo support, multiple DevOps platform instances | No | No | Yes |
| JFrog Evidence Collection | No | No | Yes |
| AI Code Assurance | No | Yes | Yes |
| AI CodeFix | No | No | Yes |
| MCP server | Not verified | Yes (server-hosted) | Yes |
| Architecture analysis | No | Yes | Enterprise architecture in open beta |

Other points:
- **Advanced Security (SCA, Advanced SAST):** This is a separate subscription, not bundled in any edition. Docs conflict on whether Developer is eligible. The Community Build table and the editions page say Enterprise or Data Center only. A search summary of the 2026.2 docs suggested Developer might qualify, and I could not resolve that. Licence compliance and SBOM were not confirmed individually.
- **Other add-ons:** Remediation Agent, Sonar Vortex and Hunter Agent are separate subscriptions.
- **Unverified:** OWASP, CWE Top 25, PCI DSS, STIG and CASA report coverage per edition. Cloud Enterprise lists OWASP and MISRA reporting ([pricing](https://www.sonarsource.com/plans-and-pricing/)). Also unverified are project transfer, parallel report processing, and the exact edition boundaries for new-code definitions, issue lifecycle, technical debt ratings, duplication and coverage import. Coverage import is not edition-gated in anything I read.
- **Supported coverage formats:** `sonar.coverageReportPaths` takes a generic format. Native formats include JaCoCo, LCOV, Cobertura, Clover, OpenCover/Coverlet, gcov and llvm-cov ([docs](https://docs.sonarsource.com/sonarqube-server/analyzing-source-code/test-coverage/test-coverage-parameters)).

## 3. Pricing and complaints

| Claim | Confidence | Source |
|---|---|---|
| Developer and Enterprise are priced by LOC, per instance per year. LOC counts the most recent analysis of each project, excluding blank lines, comments and test code. | Verified | [pricing](https://sonarsource.com/plans-and-pricing/sonarqube/) |
| A Sonar trial page gives Developer from $160/yr (100K LOC) to about $68.6K/yr (20M LOC), and Enterprise from about $21K/yr at 1M LOC. | Medium (reached via a newsletter redirect) | [link](https://javascriptweekly.com/link/115066/rss) |
| A Dev.to guide gives Enterprise at about $16K (1M LOC), $45K (5M) and $100K (20M). | Low (unofficial, conflicts with the above) | [dev.to](https://dev.to/rahulxsingh/sonarqube-pricing-in-2026-community-developer-enterprise-and-cloud-costs-explained-bdg) |
| Vendr lists a $35.7K Advanced Security add-on at 5M LOC. | Low | [Vendr](https://www.vendr.com/marketplace/sonarsource) |
| Standard commercial support is included at 30M LOC and above for Enterprise and Data Center. | Medium (search summary, not confirmed on the source page) | [pricing](https://sonarsource.com/plans-and-pricing/enterprise/) |
| Cloud Team is from $34/mo for 100K LOC. Cloud Enterprise is custom. | Verified | [pricing](https://www.sonarsource.com/plans-and-pricing/) |

- **Complaints found:** Paid tiers are called expensive ([TrustRadius](https://www.trustradius.com/products/sonarqube/pricing)). A PeerSpot user reported a jump to about $15K per million LOC ([PeerSpot](https://origin.peerspot.com/questions/what-is-your-experience-regarding-pricing-and-costs-for-sonarcloud)). A Reddit user was unsure what counts toward LOC ([costbench](https://www.costbench.com/software/developer-tools/sonarqube/)). There is also a thread on a Cloud legacy-plan upgrade being a 6x price increase ([forum](https://community.sonarsource.com/t/legacy-paid-plan-upgrade-to-new-plan-is-a-6x-price-increase/133071.md)).
- **Not found:** Hacker News threads, and solid evidence on performance or false-positive complaints. Branch analysis being paywalled is established by the feature matrix, not by user sources.

## 4. Architecture and compatibility surfaces

I could not fetch the architecture page. The points below are my general knowledge, not verified in this session.
- Scanners (CLI, Maven, Gradle, .NET, npm) send analysis reports to the server. A compute engine processes them. A web server serves the UI and API. Elasticsearch (or a successor) indexes issues. A relational database stores the rest.
- The reference architectures use PostgreSQL ([doc](https://docs.sonarsource.com/sonarqube-server/server-installation/reference-architectures.md)).

Verified compatibility surfaces:
- Analyzers that don't integrate natively can import issues in the generic Sonar format or in SARIF ([doc](https://docs.sonarsource.com/sonarqube-server/analyzing-source-code/importing-external-issues/external-analyzer-reports)).
- `sonar.coverageReportPaths` takes the generic coverage format.
- Webhooks are available in Community Build.

Unverified: the exact SARIF property and version, the generic-issue JSON schema, plugin API and rule format details, and web API specifics. Next step: read the SARIF reports page (`importing-issues-from-sarif-reports.md`) and the generic issue import page, or use `sonar-project.properties` and `sonar.sarifReportPaths` as working assumptions.

## 5. mc1arke community branch plugin

All points are from the [repo](https://github.com/mc1arke/sonarqube-community-branch-plugin) README.
- **Licence:** LGPL-3.0.
- **Support:** It is not maintained or supported by SonarSource. Help comes only through GitHub issues and community channels.
- **Versioning:** Plugin major.minor matches the SonarQube version, for example 25.4.x. Older plugin versions are not guaranteed to work with newer servers.
- **Limitations:** PR decoration fails if `sonar.branch.*` properties are set. GitLab decoration uses the Draft Notes API and may need a dedicated account. Decoration needs `sonar.core.serverBaseURL`. Migrating to an official edition may lose data.
- **Activity:** The repo shows 2.9k stars and 1 open issue.
- **Unverified:** The latest release and the supported Community Build versions. The Community Build 26.x line reportedly needs Java 21, but that comes from an unofficial forum post.
- **Third-party risk:** The plugin hooks internal APIs, so each SonarQube release can break it. That is inference.

## Parity-target inference

Enterprise parity is essentially:
- Branch and PR analysis with decoration.
- Taint analysis.
- Portfolios and compliance reports.
- SCIM, audit logs and monorepo support.
- AI CodeFix.

The analyzer rule base across about 40 languages is the hardest part. Compatibility inputs worth accepting are `sonar-project.properties`, SARIF, the generic issue and coverage formats, and webhooks.
