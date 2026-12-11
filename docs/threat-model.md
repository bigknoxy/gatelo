# Gatelo threat model

> **Status: mostly design.** This is the Phase 0 threat model required by `docs/implementation-plan.md` §4.8. Parts of the scanner are now built, including an engine runner with a Gitleaks adapter ([§4.1](#41-built-today-the-engine-runner)); serverless pull request decoration (`gatelo decorate`) is built and tested against fake APIs; the server-side analysis, decoration and enforcement controls are not. Every mitigation is either **Planned** (it is in the plan, and the table gives the phase that delivers it) or a **Gap** (it is not in the plan; this document proposes it, and the plan has to change before it counts). A row that says **Built (partial)** names what exists in code today; everything else in that row does not.
>
> Written 2026-12-02 from `docs/implementation-plan.md` (§4.1, §4.5–§4.8, with §2, §4.3, §4.4, §4.9, §6, §9 where needed) and `docs/research/05-plan-critique.md`. Platform facts were checked against `docs/research/03-github-and-azure-devops-integration.md`. Where those sources mark a platform fact as unverified, this document says **unverified**. Re-check those facts before relying on them.

## Contents

1. [Scope and summary](#1-scope-and-summary)
2. [Assets](#2-assets)
3. [Actors](#3-actors)
4. [Trust boundaries](#4-trust-boundaries)
5. [Threats (STRIDE)](#5-threats-stride)
6. [What the quality gate does and does not guarantee](#6-what-the-quality-gate-does-and-does-not-guarantee)
7. [Residual risks](#7-residual-risks)
8. [Open questions](#8-open-questions)
9. [Sources and confidence](#9-sources-and-confidence)

---

## 1. Scope and summary

**In scope:** the `gatelo` scanner CLI, its engine manager and engines, the analysis bundle, `gatelo-server` (upload API, ingest, tracking, gate, decorators, UI, database), the GitHub App and `gatelo/scan-action`, the Azure DevOps (ADO) extension tasks and the separate decorator extension, and the release artifacts of the project.

**Out of scope:** the security of GitHub, GHES, ADO Services and ADO Server themselves; host, Kubernetes and PostgreSQL hardening; the VS Code extension and GitLab/Bitbucket (Phase 7).

**Three points every reader should take away:**

1. **Whoever controls the CI job controls the results.** Analysis runs in CI, never on the server (plan §4). The server can control *which thresholds are applied* and *who posts the verdict*, and it can check *which workflow and commit* a bundle claims to come from. It cannot check that the findings in a bundle are honest. The plan says this in §4.8: "OIDC proves which workflow ran, not that its results are honest."
2. **Serverless mode is advisory on both platforms.** The PR author can change the config, the pipeline, or the step that posts the verdict (§4.1).
3. **Server mode is enforced only under three conditions:** the PR cannot edit the pipeline that produces the bundle, only the server's identity can satisfy the merge rule, and the gate does not depend on output from PR code that runs in the job. Coverage and test conditions always depend on PR code that ran. So does build-coupled analysis (C# through `gatelo exec`, Java/Kotlin).

---

## 2. Assets

| ID | Asset | Where it lives | Why it matters |
|---|---|---|---|
| A1 | **Gate verdict**: the check run (GitHub) or the `gatelo/gate` PR status (ADO) | Platform, posted by the CI job (serverless mode) or the server (server mode) | This is the merge control. Forging it bypasses everything else. |
| A2 | **Gate configuration**: quality gates, conditions, quality profiles, rule catalog, new-code definitions | Server database. In serverless mode, `gatelo.yml` in the repo. | Changing it changes what passes. |
| A3 | **Triage state and history**: false-positive and accepted decisions, comments, issue continuity across commits and branches | Server database | Marking an issue false positive or accepted changes the gate (§4.8). If it is lost, users lose trust and the noise comes back. |
| A4 | **Source code** | CI checkout. Server cache of code fetched from the SCM. The optional full-source upload. Snippets in bundles and PR comments. | Confidentiality of customer code. |
| A5 | **Secrets found by scanners** | Gitleaks output, the bundle, the `CodeAnalysisLogs` artifact, PR decoration, the server | Live credentials belonging to the scanned project. |
| A6 | **Credentials** | Server: GitHub App private key and webhook secret, ADO service principal or managed identity, ADO Server PAT. CI: GitHub OIDC token and the upload token issued for it, `GITHUB_TOKEN`, `System.AccessToken`, ADO project upload token. Users: sessions and API tokens. | They let someone post verdicts, upload bundles, or read source. |
| A7 | **Analysis bundles and measures**: findings, coverage, test results, SBOM, per-engine status | Blob store and database | The input to the gate. |
| A8 | **Distribution artifacts**: `gatelo` binary, `gatelo/scanner` image, the Action, the ADO extension, the private ADO decorator extension, `engines.lock`, engine binaries and runtimes | Release hosts, mirrors, CI agents | These run inside every customer's CI. The decorator extension runs in every pipeline of an org (§4.6). |
| A9 | **Audit log** | Server database, with export and streaming in Phase 4 | The record of who weakened a gate or triaged an issue. |
| A10 | **Integrity of the CI job** | Customer runners and agents | The scan often shares a job with the customer's build. A compromised engine there can tamper with build output. |
| A11 | **Availability of the merge path** | Platform plus server | In an enforced setup, a verdict that never arrives blocks merges. |

---

## 3. Actors

| Actor | What they can do (assumed) | What they want | Boundaries |
|---|---|---|---|
| **PR author** (branch in the same repository) | Push any change to their branch: code, tests, build scripts, `gatelo.yml`, inline suppressions. They can also change pipeline or workflow YAML unless it is protected. They run code in CI: GitHub `pull_request` jobs, and ADO PR validation, which "runs the PR's YAML" (critique §1). | Merge code that would fail the gate. Hide findings. Get a waiver. | TB1, TB4 |
| **Fork contributor** (GitHub) | Same as the PR author, but on GitHub a fork's `pull_request` job gets a read-only token and no secrets (research 03, verified). The plan and the critique also say it gets no OIDC token (§4.5, critique §2), but research 03 marks fork OIDC behavior **unverified**. They control the contents of the artifact that the privileged `workflow_run` job consumes. | The same as a PR author, plus getting privileged base-repository workflows or the server to act on attacker data. | TB1, TB3 |
| **Pipeline editor** | Changes the workflow, pipeline or template that runs the scan. That may be on the PR branch, on the default branch, in a template repository, or in an org-level required workflow. They can remove the scan, change its arguments, or change what is uploaded. | Bypass the gate for one repository or for many. | TB1, TB3 |
| **Compromised engine binary** | A malicious upstream release (plan §2 cites Trivy 0.69.4), a compromised download host or mirror, or a compromised runtime. It runs as a subprocess in the CI job with the scanner's privileges, reads the checkout, and possibly the job's credentials. | Steal source or credentials, falsify results, tamper with the customer's build output. | TB2 |
| **Malicious bundle uploader** | Reaches the upload API, with or without a valid credential. This includes a forged fork artifact forwarded by a `workflow_run` job. | Forge a passing analysis. Poison another project's triage or history. Exploit the bundle parser. Inject content into the UI or PR comments. | TB3 |
| **Server admin** | Full control of server configuration, gates, profiles, tokens, permissions and platform credentials, and possibly direct database access. The admin may be malicious, or the account may be compromised. | Wave a PR through, read all source, cover tracks. | TB6, TB8 |
| **Compromised CI token** | A leaked GitHub OIDC token or the short-lived upload token issued for it. A leaked `GITHUB_TOKEN`, ADO project upload token (a stored secret) or `System.AccessToken`. | Upload forged bundles. Post checks, statuses or comments. | TB3, TB4 |
| **Unauthenticated network caller** (added for completeness) | Sends requests to the server's webhook, API and badge endpoints. | Forge events, enumerate projects, cause denial of service. | TB5, TB6 |

---

## 4. Trust boundaries

```mermaid
flowchart LR
    subgraph Z1["Contributors - untrusted"]
        prAuthor["PR author /<br/>fork contributor"]
    end

    subgraph Z2["Hosting platform - GitHub, GHES, ADO Services, ADO Server"]
        platRepo["Repos, PRs,<br/>pipeline YAML"]
        platGate["Required check /<br/>status-check policy"]
        platApi["REST API, OIDC issuer,<br/>webhooks, service hooks"]
    end

    subgraph Z3["CI job - trusted only as far as its pipeline is protected"]
        ciCode["PR checkout: code, gatelo.yml,<br/>build scripts, tests"]
        ciScanner["gatelo scanner"]
        ciEngines["Engine subprocesses"]
        ciCreds["Job credentials: OIDC token,<br/>GITHUB_TOKEN, System.AccessToken,<br/>ADO upload token"]
    end

    subgraph Z4["Engine supply chain"]
        supUpstream["Upstream releases,<br/>mirrors, scanner image"]
    end

    subgraph Z5["gatelo-server - trusted"]
        srvApi["Upload API +<br/>claim verification"]
        srvIngest["Ingest, tracking, gate"]
        srvDeco["Decorators"]
        srvUi["Web UI / REST API"]
        srvSecrets["Platform credentials:<br/>App key, SP / MI, PAT"]
        srvDb[("PostgreSQL +<br/>blob store")]
    end

    admins["Server admins,<br/>UI users"]
    outbound["Outbound: user webhooks,<br/>AI provider - opt-in"]

    prAuthor -->|"push code, edit config"| platRepo
    platRepo -->|"TB1 checkout"| ciCode
    supUpstream -->|"TB2 download, SHA-256 check"| ciEngines
    ciCode --> ciScanner
    ciScanner --> ciEngines
    ciCreds -.-> ciScanner
    ciScanner -->|"TB3 bundle upload"| srvApi
    ciScanner -.->|"TB4 serverless decoration"| platGate
    platApi -->|"TB5 webhooks, OIDC keys, build checks"| srvApi
    srvDeco -->|"TB5 checks, statuses, threads, source fetch"| platGate
    srvApi --> srvIngest
    srvIngest --> srvDeco
    srvIngest -->|"TB8"| srvDb
    srvSecrets -.-> srvDeco
    admins -->|"TB6 SSO, tokens"| srvUi
    srvUi -->|"TB8"| srvDb
    srvIngest -->|"TB7"| outbound
```

| ID | Boundary | What crosses it | Planned controls (see §4.1 for what is built) |
|---|---|---|---|
| TB1 | PR content → CI job | Code, `gatelo.yml`, pipeline YAML (when the PR can edit it), build scripts, tests, suppression comments | Serverless mode labelled advisory (§4.1). In server mode, gate and profile come from the server (§4.8). Enforced setups use protected pipelines (§4.8). |
| TB2 | Engine supply chain → CI job | Engine binaries, runtimes, the scanner image | `engines.lock` with version, URL, SHA-256 and signature, verified before execution and reviewed on every bump (§4.1, §4.7). Built (partial): size and SHA-256 are verified before execution, with a race between that check and execution; signatures are not verified (§4.1 below). The `gatelo` binary itself: `action.yml` and the Azure Pipelines template run it only after its release `SHA256SUMS` matches a digest pinned in version control and the binary matches `SHA256SUMS`; the release build is reproducible, so a pin can be checked by rebuilding (`docs/ci-rollout.md`). Not signed |
| TB3 | CI job → `gatelo-server` | The analysis bundle and the upload credential | GitHub OIDC exchange or ADO project token. Claim verification. Size, schema and path checks. Forks flagged untrusted (§4.5–§4.8). |
| TB4 | CI job → platform (serverless mode only) | Checks, statuses and comments posted with the CI's own token | None that make this a control. It is advisory by design (§4.1). |
| TB5 | Platform ↔ `gatelo-server` | In: webhooks and service hooks, OIDC signing keys, build verification answers. Out: checks, statuses, threads, source fetches. | GitHub App and Entra SP/MI or PAT. Immutable repository IDs. Batching and rate-limit handling (§4.3, §4.5, §4.6). Webhook authentication is a **Gap** (S6). |
| TB6 | Users and admins → `gatelo-server` | Logins, API tokens, triage and gate changes | Local accounts and OIDC SSO, roles, hashed tokens with a maximum lifetime, audit events (§4.7, §6 Phase 2a) |
| TB7 | `gatelo-server` → outbound | User-configured webhooks, the optional AI provider, mirrors | AI off by default (§3, Phase 6). Telemetry off by default (§7). Egress control is a **Gap** (I6). |
| TB8 | `gatelo-server` → storage | Stored platform credentials, source cache, bundles, audit rows | Tokens hashed at rest (§4.7). How credentials are stored is a **Gap** (I5). |

**There is no boundary inside the CI job.** The plan does not create one between PR code (builds, tests), the engines and the scanner. They run as the same user in the same job, and that is the root cause of T3 and I3. A protected pipeline prevents edits to the pipeline. It does not stop PR code that the pipeline executes.

### 4.1 Built today: the engine runner

`gatelo scan --local --engine gitleaks` runs one pinned engine over the checkout (`internal/scanner/runner`, `internal/scanner/runner/gitleaks`, `internal/scanner/scancmd`). It has been tested with fake engines only. **The real Gitleaks binary has not been run through the adapter yet**, so what this section says about Gitleaks' own behaviour (flags, configuration loading, redaction, SARIF paths) comes from its source, not from a run.

**What it does**
- Verifies the engine's size and SHA-256 against the embedded `engines.lock` before it is used.
- The engine manager can also provision a pinned runtime and a file-set engine ([spec](engines-lock.md#provisioning-managerprovision)): every file is checked by size and SHA-256, a failure leaves no completed install, npm members must stay under `package/`, and a file-set install is re-hashed in full before reuse. `scan` uses it, but no runtime or script engine is pinned, and it has been tested with loopback servers and fake engines only.
- Launches a script engine as `[interpreter, flags, entry, arguments]` ([spec](engines-lock.md#launching-a-script-engine)). The flags are fixed per runtime (Python `-I -S -B`, Node `--no-addons --no-global-search-paths` plus an embedded bootstrap that limits `require` to `node_modules` at or below the install, checked byte for byte before each launch) so that the interpreter does not load code from the analysed tree, the user site or global module directories; no `PYTHON*` or `NODE_*` variable is passed. The entry must lie inside the engine install and the interpreter inside the runtime install, links resolved, and neither install may lie inside the analysed root. A native engine that requires a runtime runs its own executable.
- Gives the engine an allow-listed environment: `PATH`, `HOME`, `TMPDIR`, `TEMP`, `TMP`, `LANG`, `LC_ALL`, and `SystemRoot` on Windows. CI tokens and engine configuration variables are not passed.
- Writes the engine's output to a private temporary directory that must lie outside the analysed root.
- Stops the engine after 10 minutes. On Unix it runs the engine in its own process group and kills that group on timeout, on interrupt, `SIGTERM` or `SIGHUP`, and after every exit, successful or not. On Linux the engine process also gets `SIGKILL` if `gatelo` itself is killed. This is cleanup hygiene, not containment: a process can leave the group.
- Fails closed: if an engine cannot be provisioned, fails, times out, or writes missing, unreadable or partly importable SARIF, the command exits `2` and the gate is not evaluated.
- Pins Gitleaks' configuration: it passes `--config` with a file in the private directory that only extends the built-in default rules, and `--ignore-gitleaks-allow`. A `.gitleaks.toml` in the analysed root is ignored, with a warning. A `.gitleaksignore` in the analysed root cannot be switched off by a flag, so the run fails before the engine starts.
- Asks Gitleaks for full redaction (`--redact=100`) and omits SARIF snippets from imported findings.
- Reads Gitleaks artifact paths as file paths, preserving percent escapes, scheme-like prefixes, and Unix backslashes. Windows backslashes become path separators. Path checks enforce root containment and require each reported path to name an existing regular file with no symlink components.

**New code under `--base`.** The property is that content or configuration of the analysed repository cannot make an engine finding on added or changed content count as existing code. Where Gatelo cannot trust the mapping it fails closed: the finding counts as new, or the scan exits `2`.
- Gatelo computes the lines changed between the merge base of `--base` and `HEAD`. A finding is new when any line in its reported range is new or changed.
- A finding that names no line is new when its file was touched at all: added, renamed, copied, changed in type or content since the merge base, changed in the checkout, or untracked. Gitleaks reports file rules such as `pkcs12-file` with every region field `0`. A missing region and a region without a start line are treated the same way. A finding without a line on a tracked file that is unchanged since the merge base is existing code.
- A reported path with no exact byte match in Git's checkout path list counts as new.
- Untracked files, files missing or unreadable when Gatelo compares the checkout, and checkout files whose raw bytes differ from the HEAD blob count as new in full. Gatelo compares raw bytes itself, without checkout filters. The open handle must be a regular file and the same file Gatelo checked before opening it, so a path swapped for a symlink or another file in between counts as new in full.
- When `dedup` merges findings, the representative is new if any member was.

**Git environment under `--base`.**
- Git runs from the top level of the working tree, and paths are mapped back to the scan root, so the scan root and `diff.relative` cannot drop paths from the diff. If the top level and prefix Git reports do not lead back to the scan root (for example through `core.worktree` or a `.git` file pointing elsewhere), the scan exits `2`.
- Every Git command gets fixed options that override configuration that changes diff output: header prefixes (`diff.noprefix`, `diff.mnemonicPrefix`, `diff.srcPrefix`, `diff.dstPrefix`), `diff.relative`, rename detection, algorithm, `diff.orderFile`, colour, inter-hunk context, `diff.external` and textconv drivers, `core.quotePath`, `diff.ignoreSubmodules`. `diff.suppressBlankEmpty` only changes context lines, and Gatelo asks for none.
- Replace refs (`GIT_NO_REPLACE_OBJECTS=1`, `--no-replace-objects`, `core.useReplaceRefs=false`), `info/grafts` (`GIT_GRAFT_FILE` set to the null device) and the commit-graph file (`core.commitGraph=false`) are ignored, so the repository cannot give a commit different parents or contents than its objects hold.
- Every inherited `GIT_*` variable is dropped, including `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`, `GIT_REPLACE_REF_BASE`, `GIT_EXTERNAL_DIFF` and the `GIT_CONFIG_PARAMETERS`/`GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_*`/`GIT_CONFIG_VALUE_*` variables. `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_SYSTEM` and `GIT_CONFIG_NOSYSTEM` are kept: they only choose the runner's own configuration files, which the repository cannot write, and every key that affects the diff is overridden on the command line anyway.
- A Git failure, or a history too shallow for any merge base, exits `2`.

**What it does not do**
- **No sandbox.** The engine runs as the user running the scan and can read and write whatever that user can, including the checkout.
- **Network access is not blocked.**
- **Verify-then-execute race on the cache.** Verification ends before the engine is started. A process running as the same user (T3), or any user who can write to a shared cache, can swap the file in between.
- **No owner or ACL check on the cache directory on Windows.**
- **No Windows job object**, so processes started by an engine survive a timeout, a cancellation or a normal exit.
- **The Windows environment is incomplete:** `USERPROFILE`, `LOCALAPPDATA`, `APPDATA`, `WINDIR`, `PATHEXT` and `ComSpec` are not passed. Windows code is compiled but its behaviour is not tested.
- **No cleanup guarantee.** A process that leaves the group (`setsid`) survives. If `gatelo` is killed with `SIGKILL`, processes started by the engine survive on Linux, and the engine itself survives too on macOS.
- **No checkout snapshot.** The engine and new-code validation read the live tree at different times. Gitleaks can read a `.gitleaksignore` created by another process after the check.
- **Gitleaks can skip unreadable files and directories** and still report success. An `ok` engine status can therefore represent a partial scan.
- **The built-in Gitleaks rules skip some paths by name** through their own allow-list. Checkout conversions such as `working-tree-encoding` can change what the engine detects.
- **Deduplication configuration from the pull request can merge findings.** `dedup.canonical_rules` and `dedup.precedence` in `gatelo.yml` control grouping and which source represents a group. The representative retains the highest severity and the new-code status of the group.
- **`--base` excludes existing leaks by design.** A finding whose reported range lies entirely on unchanged lines, or a finding without a line on an unchanged file, is existing code.
- **`--base` still fails open in these cases:**
  - Without `--base`, `new_code.base` comes from `gatelo.yml` in the checkout, which the pull request controls. A pull request can name its own head, or any commit, as the base. CI must always pass `--base` as a commit SHA.
  - In a shallow clone Git can pick an older merge base. A line deleted on the base branch after that commit and re-added by the pull request then counts as existing. CI must fetch full history (`fetch-depth: 0`).
  - The checkout is not snapshotted. A process that rewrites files after the engine ran, or a build step that moves the base ref, plants a nested `.git`, or edits objects, refs or configuration before the scan, decides what Git reports. The scan must run before untrusted build steps.
- **`--base` fails closed, noisily, in these cases:**
  - Every file converted on checkout (`core.autocrlf`, Git LFS pointers, `ident`, other clean or smudge filters) differs from its HEAD blob and counts as new in full.
  - Git older than 2.41 lacks `--attr-source`, so the scan exits `2`. The version comes from the Git release notes; older Git versions were not run.
  - The patch is cross-checked against a separate `git diff --numstat`: per file, the added and removed line counts must match, and a hunk with no added or removed line is rejected. A mismatch exits `2`. The check compares counts only, so a patch with the right counts and wrong line numbers would pass; no way for a repository to cause that with an unmodified Git was found, and none was ruled out.
  - Attributes from `.gitattributes`, the global attributes file and the system attributes file are ignored. `.git/info/attributes` cannot be overridden: if it marks a changed file as binary, the scan exits `2`.
- **Not tested:** commit-graph forgery (it is switched off, not exercised), the Git path on Windows (including the null device as graft and order file), and real Gitleaks line numbers.
- **The PR author still controls the gate** in serverless mode: `gatelo.yml`, the workflow and the scan step (§6.2).
- **Script engine isolation is only the interpreter's flags.** The entry script and the installed packages are trusted code. Node `require` is confined to the install by the bootstrap, but ES module loading and `import()` are not, and `package.json` lookups are not; the bootstrap refuses entries other than `.js`/`.cjs`. No pinned runtime has been run through this launch.
- **No signature verification** of engines.
- **Reused archive installs, runtimes included,** have only their executable re-hashed; other files are checked by type, size and mode.
- **Scanner residuals (accepted for now):**
  - Git metadata is taken from the checkout. An external gitdir or common directory (linked worktrees) and object alternates can point Git at files outside the root. The `.git` directory comes from the CI checkout, not from pull request content, so this is trusted; a hostile CI workspace is out of scope.
  - Engine output paths are checked against directory handles cached during one scan. The guarantee depends on the checkout not changing during the scan and does not extend to later opens. Mounts and hard links inside the root are trusted.
  - Paths in `--sarif` files get lexical normalisation only; no filesystem containment check. A later consumer that opens those paths must check them itself.
  - On Linux, opening a checked subdirectory needs a usable `/proc` file descriptor path. Without procfs the engine run fails (exit `2`).
  - The stderr checker receives at most the first part of an overlong line; the rest is dropped without notice to the checker.
  - Notification text in error messages is sanitised (control, format and separator characters removed) and capped at 200 bytes, but can name paths outside the checkout.
  - Warning, note and none SARIF notifications never fail a scan (a product decision); a result whose kind is not `fail` and whose level is `none` is never a failure.
  - Engine stdout (when an adapter uses it as the result channel) is capped at the SARIF size limit; overflow, a write error or a stream still held open after exit fails the run. On Windows this path is compiled but not run in tests, and child processes of the engine are not killed there.
  - An adapter's `PATH` is checked once, before the engine starts, with links resolved. Directories inside the engine and runtime install trees are trusted not to change during the run. The deny list covers loader, interpreter, shell, TLS-trust and proxy variables; other engine-specific variables are allowed.
  - Coverage reports from adapters are checked against the tree and the findings, but skipped files do not affect the gate: it still passes, with a warning and an `analysis partial` line. Coverage is reported in the summary and in the `--out` SARIF run properties as counts, including skipped files per reason; the file lists are not written to any output file. The path check keeps at most 4096 directory handles open (slightly more only for a path that deep) and re-verifies a directory it reopens. It fails runs that read more than 1,000,000 directory entries or 64 MiB of entry names (re-reads count again), list a directory with more than 100,000 entries or name a path with more than 256 components, so very large trees cannot use it, and finding paths in an order that keeps reopening directories reach the budget sooner.
  - An adapter whose stdout is SARIF can still have its engine write the output file itself; that path is bounded only by the SARIF read cap.

---

## 5. Threats (STRIDE)

**Status** is either **Planned** (in the plan) or **Gap** (proposed here, not in the plan). Some rows are both: part of the threat is covered by the plan, and the rest is a gap. **Phase** is the plan phase that delivers the planned part. "n/a" means the plan gives the mitigation no phase. Section numbers refer to `docs/implementation-plan.md` unless marked otherwise.

### Spoofing

| ID | Threat | Actor | Mitigation | Status | Phase |
|---|---|---|---|---|---|
| S1 | A workflow posts a passing check with our check's name, and a required check that matches by name accepts it (critique §1). | PR author, pipeline editor, compromised `GITHUB_TOKEN` | In server mode the GitHub App posts the check, and the required check is pinned to our App as the expected source (§4.5). The pinning mechanism is **unverified**: research 03 lists "rulesets gating with `app_id`" as not researched. Serverless mode has no mitigation and is labelled advisory (§4.1). | Planned | 2a (advisory label: 1) |
| S2 | ADO: any identity with "Contribute to pull requests" posts `gatelo/gate` = `succeeded`, which satisfies a Status-check policy that references `genre/name` (research 03, verified). That includes a pipeline edited by the PR whose build identity was given the permission for serverless use (§4.6). | PR author, pipeline editor, compromised `System.AccessToken` | Planned: the server posts an iteration-scoped status with its own Entra SP/MI or PAT (§4.6). Gap: nothing in the plan limits which identity can satisfy the policy, and research does not cover whether ADO supports that (**unverified**). Proposed: check this in Phase 0. If ADO supports it, `gatelo ado setup-policy` sets it. If not, document that in enforced setups no build identity may hold "Contribute to pull requests", and have the server flag `gatelo/*` statuses it did not post. | Planned + Gap | 2b |
| S3 | A GitHub upload claims a different repository, commit or workflow than the job that produced it. | Malicious uploader, compromised CI token | The GitHub OIDC token is exchanged for a short-lived upload token, so no secret is stored (§4.5). The server verifies repository ID, commit SHA and workflow reference against the platform (§4.8; critique §1 names `job_workflow_ref`). The GHES issuer is configured per `devops_instance` (§4.5). Research 03 verifies the `sub`, `repository`, `ref` and `job_workflow_ref` claims. Whether a repository-ID claim exists, and the audience, are **unverified**. | Planned | 2a |
| S4 | An ADO upload uses a project upload token to claim a build that did not produce the bundle. The token is a stored secret and lives longer than an OIDC token. | Malicious uploader, compromised CI token, a PR author whose pipeline can read the secret | Planned: a project-scoped token held as a secret variable, which the server cross-checks against the ADO REST API for build ID, repository ID and commit (§4.6). Tokens are hashed and have a maximum lifetime (§4.7). Gap, proposed: accept at most one bundle per build, require the build to still be running, check that the build ran the expected protected pipeline definition, and always call the configured `devops_instance`, never a URL taken from the bundle. | Planned + Gap | 2b |
| S5 | A fork artifact carries identifiers (PR number, repository, project) that point the privileged `workflow_run` job or the server at a different PR or project. `workflow_run.pull_requests` is empty for forks (critique §2). | Fork contributor | Planned on the server: resolve the PR from the head SHA, ignore identifiers inside the bundle, and mark the analysis untrusted (§4.5). Gap: the Phase 1 serverless fork pattern has no server, and the plan does not say how its `workflow_run` job finds the PR or validates the artifact. Gap: a head SHA can belong to more than one open PR, and the plan defines no tie-break. | Planned + Gap | 1 / 2a |
| S6 | A forged webhook or service hook arrives, such as a fake repository delete, a fake re-run request or a fake PR update. | Unauthenticated network caller | Gap: the plan lists the events it subscribes to (§4.5, §4.6) but not how they are authenticated. Proposed: verify GitHub webhook signatures and authenticate ADO service hooks. Treat every event only as a trigger, and re-read state from the platform API before acting, especially before deleting data. | Gap | 2a / 2b |
| S7 | A renamed, deleted or re-created repository inherits another repository's project, gate or triage. | Repository admin, server user | Repositories are keyed by the platform's immutable ID, not by name (§4.3). Rename and delete events are handled (§4.5). | Planned | 2a |
| S8 | Someone impersonates a UI or API user (stolen session, leaked token). | Network caller, UI user | Planned: local accounts and OIDC SSO (2a); SAML, SCIM and session policies (4); hashed tokens with a configurable maximum lifetime (§4.7). Gap: CSRF and session-cookie controls are not stated. | Planned + Gap | 2a / 4 |

### Tampering

| ID | Threat | Actor | Mitigation | Status | Phase |
|---|---|---|---|---|---|
| T1 | The PR changes thresholds or exclusions in `gatelo.yml`, or changes, skips or neutralises the scan step. | PR author, pipeline editor | Serverless mode has no mitigation and is labelled advisory (§4.1). In server mode, gate and profile come from server configuration or the target branch, never the PR head (§4.8), and the server records whether the PR changed the pipeline definition (§4.8). | Planned | 1 (label) / 2a |
| T2 | The scanner selects engines and rules from config in the PR's checkout (§4.1: "selects engines from the active quality profile"). A weaker profile runs, and the server then applies the correct thresholds to fewer findings. | PR author | Planned: the profile hash is stored with each analysis (§4.4). Gap: the plan does not say that the scanner fetches the profile from the server in server mode, or that the server rejects or flags a hash mismatch. | Planned + Gap | 2a |
| T3 | PR code runs inside the scan job: `gatelo exec -- dotnet build`, Maven/Gradle builds, and test runs that produce coverage. It can change the scanner's inputs, outputs or engine cache, and can read the job's credentials. This holds even when the pipeline itself is protected. | PR author, fork contributor | Gap: the plan has no mitigation. Proposed: run the engines that need no build before any PR code executes. Keep upload credentials out of the environment of build and test subprocesses. Mark findings and measures that depend on executed PR code (build-coupled engines, coverage, test results) in the bundle and in the UI. Document that gate conditions on them are not tamper-resistant. | Gap | 1 / 2a |
| T4 | Bundle content is forged: findings removed, coverage inflated, engine versions or statuses misreported. | Malicious uploader, PR author, compromised CI token | Claim verification (S3, S4), schema validation (§4.7), and `engines.lock` and profile hashes for each analysis (§4.4). Residual: no server-side check can prove a bundle's findings are complete (§4.8). | Planned (partial) | 2a / 2b |
| T5 | An engine is made to fail, time out or analyse only part of the tree, for example with a crafted file or a path-scoped scan, so findings go missing. | PR author, fork contributor, compromised engine | Planned: each bundle carries per-engine status, version, rule-set hash and the set of files analysed, and old issues close only within that scope (§4.4, critique §6). Gap: the plan does not define the gate result when a required engine failed, or when a changed file is missing from every engine's analysed set. Proposed: the gate result is `error` or failed, never passed. Built (partial) in `gatelo scan --local`: a required engine that fails, times out or writes output that cannot be fully imported ends the run with exit `2` and no gate (§4.1). The set of files an engine analysed is not recorded or checked. | Planned + Gap | 2a |
| T6 | The PR adds inline suppressions or changes engine configuration (for example, analyzer settings read by the build). | PR author | Planned: inline suppressions are allowed, counted, can be disallowed per rule, and can be used as a gate condition (§4.8). Gap: engine and analyzer configuration files in the repository are not addressed in general. Built for engine runs: every suppression in engine output (inline, external or any other kind) is ignored after validation, noted in the finding message, and counted in one warning per engine; suppressions in `--sarif` imports are kept. Built (partial) for Gitleaks: `.gitleaks.toml` is ignored, `gitleaks:allow` comments are ignored, and a `.gitleaksignore` in the analysed root fails the run (§4.1). Such suppressions are therefore not counted or allowed per rule. | Planned + Gap | n/a |
| T7 | A malicious engine is released upstream (plan §2: Trivy 0.69.4), or the download host or mirror is compromised. | Compromised engine binary | `engines.lock` pins version, URL, SHA-256 and signature. Engines are verified before execution, reviewed on every bump, and run without network access unless they need it. An air-gapped scanner image is provided, and revocation releases ship fast (§4.1, §4.7, §9). | Planned | 0 (lock and checksum); signatures and no-network: n/a |
| T8 | Unpinned code sits on the engine path. Runtimes come from the agent when provisioning them is "not practical" (§4.1). Analyzers or plugins may also resolve from the project's own dependencies: the plan does not say whether ESLint plugins or Roslyn analyzer packages are pinned in `engines.lock`. | Compromised engine binary, PR author | Planned: pinned runtimes "where practical", plus a Phase 0 spike (§4.1, §6). Gap: record the runtime's identity and version in the bundle, and state which engine components sit outside `engines.lock`. | Planned + Gap | 0 |
| T9 | The `gatelo` binary, scanner image, `gatelo/scan-action` or ADO extension is tampered with. | Supply-chain attacker | Planned: releases signed with cosign, with SLSA provenance and an SBOM per release (§4.7). The Action verifies the binary's checksum (§4.5). Gap: a checksum fetched from the same place as the binary only detects corruption. Proposed: the Action and tasks verify the cosign signature, and the docs tell users to pin the Action to a commit. | Planned + Gap | 0 / 1 |
| T10 | A compromised org-wide ADO decorator extension injects code into every pipeline in the org. Research 03 (verified): only private extensions can contribute decorators. | Supply-chain attacker, server admin | Planned: shipped as a separate private extension package (§4.6). Gap: no release-integrity or review process is stated for it. | Planned + Gap | 6 |
| T11 | A stale verdict: a result for an earlier commit or iteration still satisfies the merge rule after new pushes. | PR author | Planned: GitHub checks attach to the head SHA (§4.4), and ADO statuses are iteration-scoped (§4.6). Research 03 (verified) says Microsoft recommends iteration-scoped status combined with "reset on new changes". Gap: the plan does not say that `setup-policy` turns that setting on. Built (partial) in `gatelo decorate`: the GitHub check goes on the pull request head commit and the ADO status on the iteration of the built commit, none is posted when no iteration matches, and an older build leaves the summary thread alone (`TestReadEnv`, `TestDecorateStaleBuildKeepsTheNewerSummary`, `TestDecorateWithoutIterationPostsNothing`). Branch policy settings are not managed. | Planned + Gap | 1 / 2b  |
| T12 | The analysed commit differs from the commit that carries the verdict: the PR merge commit versus the head, or the target branch moves after analysis. | Race, no attacker needed | Planned: record both SHAs, analyse the checked-out tree, and map lines back to head (§4.4). Handle `merge_group` (§4.5). Built in the CI wrappers for `gatelo decorate`: nothing is posted unless the scanned checkout is the head commit or the merge commit the platform names (`GITHUB_SHA`, `BUILD_SOURCEVERSION`); another merge of the head is refused (`TestWrappersDecorateOnlyTheScannedHead`); `scan --result` records the scanned commit and `gatelo decorate` refuses a result that does not name the head or merge commit (`TestResultRecordsScannedHead`, `TestOnlyTheScannedCommitIsDecorated`), and the wrappers refuse `--root`, `--config` and `--result` in the scan arguments when decorating (`TestWrappersRefuseOverridesWhenDecorating`), and `decorate` runs in the scanned root (`TestWrappersDecorateInTheScannedRoot`); a step that changes files after checkout is not detected. Residual: the verdict reflects the target branch as it was at analysis time. | Planned | 1 / 2a |
| T13 | Full-source upload (§4.1) shows reviewers code that is not the analysed commit. | Malicious uploader | Gap: show where displayed source came from (SCM fetch or upload) in the UI, and prefer SCM fetch. | Gap | 2a |
| T14 | Triage is lost or history corrupted by an engine upgrade, a profile change, a partial scan, or uploads that arrive out of order or twice. | Malicious uploader, ordinary failure | Planned: closures are scoped and tagged when a rule or engine change caused them. Ingest is serialized per branch, ordered by commit ancestry, idempotent and tolerant of force-push (§4.4). | Planned | 2a |
| T15 | A malformed bundle exploits ingest: path traversal, oversized or deeply nested content, a zstd decompression bomb. | Malicious uploader | Planned: size limits, schema validation, path traversal checks and per-project token scope (§4.7), and the bundle format v1 specification (Phase 0). Gap: limit the decompressed size, not only the upload size. | Planned + Gap | 0 / 2a |
| T16 | Mirrored engines or vulnerability data are tampered with in an air-gapped install. | Supply-chain attacker | Planned: engines from mirrors are still verified against `engines.lock` (§4.1, §4.9). Gap: the integrity of mirrored vulnerability data is not specified. | Planned + Gap | 4 |
| T17 | Azure Pipelines logging commands in scan output: a rule message or path containing `##vso[...]` sets a variable, adds a PATH entry or completes the step, and so steers the later step that holds `System.AccessToken`. `commands: restricted` alone still allows `setvariable` and `prependpath`. | PR author | Built in the step template: the scan step replaces `##vso[` and `##[` in gatelo's stdout and stderr, and its `target` sets `commands: restricted` with `settableVariables` limited to `GateloScanStatus` and `GateloRoot`, which the step sets after the scan; the agent then ignores any other variable and any PATH entry (`TestTemplateScanCannotReachTheTokenStep`). Residual: code that runs natively on the agent can bypass the filter; the caller's own steps in the same job are outside the template; not tried on a live agent. | Built (partial) | 0 / 1 |

### Repudiation

| ID | Threat | Actor | Mitigation | Status | Phase |
|---|---|---|---|---|---|
| R1 | Someone marks issues false positive or accepted, or changes a gate, token or permission, and later denies it. | UI user, admin | A specific permission is required, and every such change writes an audit event (§4.7, §4.8). The audit table ships in 2a; UI, export and streaming in 4. | Planned | 2a / 4 |
| R2 | There is no record of who uploaded an analysis. | Malicious uploader, compromised CI token | Planned: `engines.lock` and profile hashes, plus a pipeline-changed flag, for each analysis (§4.4, §4.8). Gap: store the authenticated uploader with each analysis (OIDC subject and workflow ref, token ID, ADO build ID) and show it next to the verdict. | Planned + Gap | 2a |
| R3 | An admin or database operator edits or deletes audit rows. | Server admin | Audit export and streaming to an external store (Phase 4). Until then this is a residual risk. | Planned | 4 |

### Information disclosure

| ID | Threat | Actor | Mitigation | Status | Phase |
|---|---|---|---|---|---|
| I1 | Secrets found by Gitleaks leak through the bundle, the `CodeAnalysisLogs` artifact (published by default, §2 and §4.6), check annotations, PR comments or the SARIF upload. | Anyone who can read the PR or the build artifacts | Planned: secrets are stored redacted on the server (§4.7). Gap: redact in the scanner, before it writes SARIF, the bundle, the artifact or any decoration. Built (partial): Gitleaks is run with `--redact=100` and SARIF snippets are not imported; not yet checked against the real binary. The engine's stderr tail is printed as is, apart from control characters. Built (partial) in `gatelo decorate`: findings classified as secrets are withheld from the check, annotations, status and thread in every mode (`TestSplitByMode`, `TestSummaryWithholds`). A secret reported by a rule that is not classified as one is not caught. | Planned + Gap | 1  |
| I2 | The server can read all source in the repositories it is connected to (App `contents: read`, an SP with Basic access) and caches it. A server user may then see code they cannot see on the platform. | UI user, server admin | Planned: per-project permissions (§4.3). Gap: the plan does not say server permissions follow platform permissions. Proposed: deny by default, with optional sync from the platform. | Planned + Gap | 2a |
| I3 | PR code or engines can read credentials in the scan job: the OIDC token (issued per job, research 03), the upload token, `System.AccessToken`, `GITHUB_TOKEN`. | PR author, compromised engine | Planned: on GitHub, a short-lived upload token and no stored secret (§4.5). Engines run without network unless they need it (§4.1). Gap: the plan does not keep credentials out of the environment of engine, build and test subprocesses. The ADO upload token is a stored secret that every step mapping it can read. Built (partial): engines get an allow-listed environment (§4.1). That does not stop an engine from reading credentials from files or other processes, and the network is not blocked. Built in the CI wrappers: the decoration token is mapped into the decorate step only, and that step runs only when the platform reports the pull request is not from a fork (ADO requires `System.PullRequest.IsFork` to be `False`); the GitHub Action fails on `pull_request_target` when `decorate` is on (`TestActionDecorateIsOptIn`, `TestActionRefusesDecorateOnPullRequestTarget`, `TestTemplateDecorateIsOptIn`). | Planned + Gap | 1 / 2a / 2b |
| I4 | PR decoration discloses security findings. On public repositories that makes them public. | Anyone who can read the PR | Gap: an option to keep vulnerability details out of comments and annotations (a count only, plus a link to the server). Built (partial) in `gatelo decorate`: security findings are reduced to counts unless the pipeline passes `--security-details show`; `decoration.security_details`, read from the pull request's checkout, can only lower that to `count` (`TestSecurityClassifier`, `TestSecurityDetailsPrecedence`, `TestDecorateCountModeHasNoSecurityAnnotations`). Residual: an author who can edit the workflow or pipeline file in their pull request can pass `show`; releases cut before this rule still let the config set `show` when no flag is passed, so the CI wrappers always pass the flag; security rules with no tag or `security-severity` are not classified; there is no server link. | Gap | 2a  |
| I5 | Platform credentials at rest on the server (GitHub App private key, webhook secret, ADO SP secret, ADO Server PAT), and in backups. | Server admin, an attacker with database or backup access | Planned: the server's own issued tokens are hashed (§4.7). Gap: outbound credentials cannot be hashed, and the plan does not say how they are stored (encryption, external secret store). Backups (§4.9) contain them. | Gap | 2a |
| I6 | Traffic the server sends out: user webhooks (SSRF, data sent to arbitrary URLs), source sent to an AI provider, telemetry. | UI user who can configure webhooks, admin | Planned: AI is optional, off by default and bring-your-own-model (§3, Phase 6). Telemetry is off by default (§7). Gap: an egress allow-list for webhooks, and limits on who can configure them. | Planned + Gap | 2a / 6 |
| I7 | Badge and Sonar-compatible gate-status endpoints (Phase 5) reveal private project names and status. | Network caller | Gap: require authentication, or make the endpoints opt-in per project. | Gap | 5 |

### Denial of service

| ID | Threat | Actor | Mitigation | Status | Phase |
|---|---|---|---|---|---|
| D1 | A flood of uploads, or very large bundles, fills the PostgreSQL queue. Because ingest is serialized per branch, one branch's backlog delays its verdicts. | Malicious uploader, compromised CI token | Planned: size limits (§4.7). Gap: rate limits and quotas per token and per project. | Planned + Gap | 2a |
| D2 | Many PRs exhaust platform rate limits: on GitHub, content creation is about 80 per minute and 500 per hour; on ADO, 200 TSTUs per identity per 5 minutes (research 03, verified). Verdicts are delayed, and in enforced setups a missing verdict blocks merges (fail closed). | Someone opening many PRs | Planned: batched writes, with one check, one review and one summary comment per PR (§4.5). Honour `Retry-After` and the TSTU budget (§4.6). Inline threads are capped (§4.6). | Planned | 2a / 2b |
| D3 | A required check never reports: per-project checks on PRs that do not touch the project, or a merge queue without `merge_group` handling. | Design flaw, no attacker needed | Planned: one aggregate check or status per repository (§4.5, §4.6), and `merge_group` handling (§4.5). | Planned | 2a / 2b |
| D4 | Pathological input makes engines run very long or crash, blocking CI. | PR author | Planned: per-engine status records timeouts (§4.4). Gap: the plan sets no time or memory limits per engine. Built (partial): a 10 minute time limit per engine run and a size limit on its SARIF output; no memory limit. | Planned + Gap | 1 |

### Elevation of privilege

| ID | Threat | Actor | Mitigation | Status | Phase |
|---|---|---|---|---|---|
| E1 | Triage used to bypass the gate: marking a new issue false positive or accepted turns a failed gate into a pass. | UI user, a PR author with server access | Planned: a specific permission is required and the change is audited (§4.8). Phase 3 feeds false-positive resolutions back into the rules. | Planned | 2a |
| E2 | Fork code runs with base-repository privileges because a workflow uses `pull_request_target` with PR code. | Fork contributor | Planned: never `pull_request_target` with PR code. An unprivileged `pull_request` job hands the bundle to a `workflow_run` job that submits it (§4.5; research 03 verifies the pattern). | Planned | 1 |
| E3 | The ADO build identity gets broader rights. Serverless docs ask admins to grant it "Contribute to pull requests" (§4.6). Research 03 (verified) says the collection-scoped build identity is the default unless configured otherwise, so granting it lets every pipeline in the collection comment on, and post statuses to, every PR it can reach. | Pipeline editor, PR author | Gap: document that the permission goes only to the project-scoped identity, and only for advisory use. | Gap | 1 |
| E4 | A compromised server exposes the GitHub App key and the ADO credentials. With them an attacker can post passing verdicts on every connected repository and read their source. | External attacker, server admin | Planned: the server never executes user code (§4). App permissions are minimal: checks write, pull requests write, contents read, optional security events write (§4.5). `setup-policy` is run by an admin and is not a server permission (§4.6). Gap: credential storage (I5), and keeping decorator credentials apart from the UI process, are not specified. | Planned + Gap | 2a |
| E5 | Strings in a bundle cause stored XSS in the UI, or Markdown injection in PR comments and check summaries. Those strings include rule messages, file paths, and SARIF from the generic import. | Malicious uploader, fork contributor | Planned: bundle uploads are treated as untrusted input (§4.7). Gap: the plan does not state output encoding in the UI or escaping of bundle text in decoration. Built (partial) in `gatelo decorate`: one escape package for check summaries, annotations, statuses and comments, with size limits (`TestTextNeverEmitsStructure`, `TestSummaryHostileCorpus`, `TestSummaryStaysWithinLimit`, `TestPlatformPackagesBuildNoTextByHand`). Rendering is not checked on a live platform; there is no UI that shows findings yet. | Planned + Gap | 1 / 2a  |
| E6 | A server admin changes gates, profiles or permissions to wave a PR through. | Server admin | Planned: an audit event for every gate, permission and token change (§4.7). Residual: admins are trusted. | Planned | 2a |

### Outbound tracker boundary (`gatelo report`)

`gatelo report` is the only command that files issues on GitHub or ADO (`docs/plans/report-and-fix.md`, Feature A). It reads SARIF, plans create/update/reopen/summary actions and sends them to the tracker API. `scan` files no issues and posts no decoration (`gatelo decorate` is the other posting command; rows E5, I1, I4 and T11). Status here is **Built** unless stated. Rows are keyed `TR1`..`TR12`; **Test** names the function that covers the control, or says "no test" (a gap).

| ID | Threat | Actor | Control | Test | Status |
|---|---|---|---|---|---|
| TR1 | Marker forgery: someone plants an issue or work item with a `gatelo-key` marker so `report` updates or suppresses a real finding. | Any user who can open issues or edit work items | Only items with `CreatedByBot` are trusted; others are ignored entirely (`plan.go`). GitHub sets it from the issue author login (`BotLogin`); ADO from `CreatedBy` matched to the configured bot identity. | `TestPlanGolden` (case `untrusted_ignored`); `TestListFiltersAndMaps` (GitHub and ADO) | Built |
| TR2 | A body holds several markers, or a malformed or differently-cased one, to confuse key matching. | Same | `ParseMarker` accepts only exactly one distinct, lowercase 64-hex key. Two different keys yield no match. | `TestParseMarker` | Built |
| TR3 | ADO: marker and tag disagree, so a tag-only or description-only edit redirects an update. | Work item editor | `toItem` requires the description marker and the `gatelo-key:` tag to carry the same key, else the item is dropped. | `TestListFiltersAndMaps` (ado; the `bad` and `nomark` items) | Built |
| TR4 | Issue spam: a bad config or a huge SARIF files hundreds of issues. | Config editor, SARIF producer | `max_new_per_run` and `max_open` cap creates. The overflow becomes one summary item (reserved `SummaryKey`). The HTTP client has a hard total call cap that counts retries. Dry run is the default unless `tracker.enabled`. | `TestPlanGolden` (cases `overflow`, `max_open`); `TestCallCap`, `TestCallCapCountsRetries`; `TestDryRunGolden` | Built |
| TR5 | Secret leak through issues: a gitleaks finding puts secret text in a public or widely read issue. | Anyone reading the tracker | Secret groups carry rule, file and count only, never matched text or snippets. `report` never sends source content. | `TestGroupCanarySecretAbsent`, `TestGroupFindingModeKeepsSecretRules`, `TestSecretGroup` | Built |
| TR6 | Injection in rendered text: finding messages or paths carry markdown, HTML, `@mentions`, control characters or oversized text, to phish, ping people or break the body. | SARIF producer, repository contributor | `render.go` escapes markdown and HTML and neutralises `@mentions`, strips control characters, and caps the body per platform while keeping the marker. | `TestEscapingMarkdown`, `TestEscapingHTML`, `TestStripsControlKeepsNothingDangerous`, `TestTruncationKeepsMarker`, `FuzzRender` | Built |
| TR7 | Token scope and leakage: the token is printed, logged, put in an error, or sent to another host. | Log reader, malicious redirect target, tracker server | Token comes from the environment only, never a flag or config, and is never printed. Errors are built without it. Host allowlist is checked before any send, HTTPS is required, and `Authorization` is dropped on a cross-host redirect. A pagination `next` link to another host is rejected. GitHub needs only `issues: write`; ADO `System.AccessToken` needs work item edit on one area path (CI configuration, not enforced by gatelo). | `TestMissingEnv`; `TestTokenAbsentFromErrors`, `TestUnauthorizedNoToken`, `TestAuthErrorsHideToken`; `TestDisallowedHostFailsBeforeSend`, `TestHTTPSchemeRejectedByDefault`, `TestCrossHostRedirectStripsAuth`, `TestRedirectToDisallowedHostFails`, `TestListOffHostNextLinkRejected` | Built (scope is a CI setting) |
| TR8 | Environment spoofing and PR builds: a PR changes `gatelo.yml` or the workflow so `report` runs with a write token and attacker-chosen config. | PR author | The environment refusal (`GITHUB_EVENT_NAME`, `BUILD_REASON`) is defence in depth only: the PR controls the process and its environment. The real control is the CI condition that keeps the step off PR builds, plus a token that cannot write to anything else. Branch filter (`tracker.branches`) also applies. | `TestPRRefusal`, `TestBranchNotAllowed` (defence in depth only; CI condition and token scope have no test, they live in the pipeline) | Built (partial: real control is outside the binary) |
| TR9 | Tampering through a concurrent edit: a human edits a work item between `List` and `Update`, and `report` overwrites it. | Work item editor | ADO updates send a JSON Patch `test` on `/rev`; a mismatch returns `ConflictError` and the next run converges. GitHub has no equivalent guard (last write wins; see residual risks). | `TestUpdateAndReopen` (rev `test` op), `TestConflict` (412 and 409). GitHub: no test | Built (ADO only) |
| TR10 | DoS or runaway: a slow, huge or hostile tracker response, or an endless retry loop, hangs or floods the CI job. | Tracker, network, rate limiter | Per-request timeout, response body cap, bounded retries, a cap on `Retry-After` waits, and the total call cap (TR4). | `TestTimeout`, `TestBodySizeCap`, `TestRetryAttemptsBounded`, `TestRetryAfterSeconds`, `TestRetryAfterHTTPDateAndClamp`, `TestCallCap` | Built |
| TR11 | Repudiation: nobody can tell what `report` changed or what failed, so a partial run is silent. | Pipeline editor, operator | `report` prints JSON of `applied` and `failed` actions (with key and error) and exits 2 on any failure. Items are created by the bot identity, so the tracker's own history attributes the change. | `TestEndToEnd`, `TestPartialFailure` | Built |
| TR12 | Foreign SARIF with no file location (for example a dependency scanner) produces a key or issue with no stable identity or a misleading one. | Third-party SARIF producer | The SARIF parser reads the first `logicalLocations` entry (package@version) into `model.Location.Logical`. `Key` adds it as a tagged field only when set, and CVE groups use it in place of an empty path. A finding with no path, logical location, fingerprint or hash still shares one key per rule. | `TestKeyLogicalLocation`, `TestGroupCVELogicalLocation`, `TestParseLogicalLocation`, `TestRoundTripLogicalLocation` | Built |
| TR13 | Wrongful close: `close_missing` closes a real tracker item because the engine did not run, ran partially, lost findings to dedup, or the item is not the bot's. | Third-party or truncated SARIF, tracker editor | A close needs: `close_missing: true`; item open, bot-created and oldest for its key; key absent from this run; item carries a valid `gatelo-engine` marker (ADO: tag must agree); engine recorded `complete` in every input SARIF, with no skipped or external results. Scan marks an engine incomplete when partial, deduplicated, not applicable, failed or sharing an ID with imported findings; foreign SARIF has no property so is incomplete. Closes are capped by `max_close_per_run` and use a rev test on ADO. | `close_complete`, `incomplete_never_closes`, `close_then_reopen`, `close_cap`, `summary_close`, `untrusted_never_closed`, `no_engine_marker_never_closed` (plan goldens), `TestEndToEndClose`, `TestCloseNeedsCompleteEngine`, `TestMultiInputCompleteness`, `TestSarifEnginesCompleteness`, `TestClose` (GitHub, ADO) | Built |

### Autofix execution boundary (`gatelo fix`)

`gatelo fix` runs fixers and a user test command on a checkout. Rows are keyed `FX1`..`FX18`; **Test** names the covering function. Status is **Built**.

| ID | Threat | Actors | Control | Test | Status |
|---|---|---|---|---|---|
| FX1 | Command execution: a fixer or the test command runs attacker-influenced code (a PR changing `gatelo.yml` or the repo). | PR author | Fixers are the pinned ruff and npm, run by argv with no shell and a timeout. `fix.test_command` is an argv list from config. `fix` refuses pull request builds, so it runs only on trusted main or scheduled builds. | `TestRefusals`, `TestTestCommand`, `TestNpmFixArgvIgnoresScripts` | Built |
| FX2 | Fixer output reaches CI files, config or the lock file (workflow change, engine swap). | Hostile dependency or fixer | Path guard on the worktree diff: ruff may modify only target `.py` files, npm only `package.json` and `package-lock.json` in target dirs. CI files, `gatelo.*` and `engines.lock` are always protected. Symlinks, mode changes, binaries, deletes and new files are rejected. A violation rejects the class. | `TestPathGuardRejects`, `TestProtectedPath` | Built |
| FX3 | Secret exfiltration: the fixer or test command reads the CI token. | Hostile dependency, test code | Allow-list environment; `GITHUB_TOKEN`, `SYSTEM_ACCESSTOKEN`, `*_TOKEN`, `*_KEY`, `*_SECRET` and similar are stripped. | `TestEnvScrubbed`, `TestScrubEnvUnit` | Built |
| FX4 | npm lifecycle scripts run at fix time. | Malicious package | `npm audit fix --ignore-scripts --package-lock-only`, `npm_config_ignore_scripts=true`, never `--force`. | `TestNpmFixArgvIgnoresScripts` | Built |
| FX5 | A fix damages the source repo or leaves state behind. | Bug, hostile fixer | Work is in a detached `git worktree` with hooks disabled, removed on every path including errors. The source tree and branches are not touched and nothing is committed. Every child runs in its own process group, killed when it exits or times out, so a background process left by the test command cannot keep writing (unix only; a child that calls setsid escapes). | `TestFakeFixerAccepted`, `TestWorktreeRemovedOnError`, `TestOSExecKillsBackgroundChildren` | Built |
| FX6 | An oversized or wrong fix is accepted. | Fixer bug | Limits `fix.max_files` and `fix.max_lines`. Re-scan must show every target key gone and no new key. The test command must exit 0. Stale targets reject. | `TestLimits`, `TestVerifyTargetRemains`, `TestVerifyNewFindingRejects`, `TestStaleSARIFRejects` | Built |
| FX7 | A dry run still executes code. | Operator | `--dry-run` plans from the SARIF and runs no command. | `TestDryRun` | Built |
| FX8 | A committed symlinked directory points a fixer outside the worktree, where the diff-based path guard cannot see its writes. | PR author, hostile repo content | Every component of a ruff target path and an npm target dir is `Lstat`ed and must not be a symlink. `..` and absolute paths are rejected. `package.json` and `package-lock.json` must be regular files before npm runs (fix and re-scan). | `TestFixersRejectSymlinkedDirs`, `TestRuffSkipsSymlinks` | Built |
| FX9 | The bot merges, approves or auto-merges its own PR, or opens one with secret material. | Bug, hostile tracker response | Only list, create (draft) and body-update calls exist. A path guard in the PR client refuses merge, review, approve, vote, reviewers, GraphQL and auto-complete endpoints. PRs are always draft; ADO sends no completion options or reviewers. Secret-engine class names are refused. | `TestOpenPRCreatesDraftGitHub`, `TestOpenPRAdoDraftNoAutoComplete`, `TestForbiddenEndpoint`, `TestSecretClassNames`, `TestOpenPRRefusals` | Built |
| FX10 | The token leaks through git push (argv, URL, remote config, logs) or goes to another host. | Log reader, hostile remote config | Credential only in the git child environment (`GIT_CONFIG_*` extraheader scoped to the push host, `http.followRedirects=false`), never argv or URL; errors and reasons are redacted. Credential-bearing git calls run in a fresh temporary bare repository with system and global config ignored, so repository config written by the test command (`url.*.insteadOf`, credential helpers, proxies) is never read with the credential present; a rewritten remote URL fails the host check closed. Remote must be https on the platform host, no password; API client is host-allowlisted and strips auth on redirect. No force push. `http.sslVerify=true` and an empty `credential.helper` are pinned on the command line. The push repository config is recorded after init and re-checked before each credentialed call. The final push sends the verified commit SHA, not a ref the bare repository holds. Residual: the test command runs as the same user as the credentialed calls; a process that escapes the process group (setsid, double fork into a new session) can read or tamper with what that user can. Run `--open-pr` with a `fix.test_command` only on trusted branches, or isolate the test command (container or separate user). | `TestOpenPRCreatesDraftGitHub` (argv, stderr, JSON, env), `TestOpenPRRemoteHostAllowlist`, `TestOpenPRAPIRedirectOffHostRefused`, `TestOpenPRLocalRemoteHermetic`, `TestOpenPRInsteadOfInjectionFailsClosed`, `TestOpenPRBareConfigTamperRefused` | Built |
| FX11 | Branch hijack: an existing branch or someone else's PR is overwritten or edited. | Repo writer | An existing remote branch is never touched (skip, `branch exists`). An open PR on our branch name is updated only when it carries gatelo's marker, its head is a branch of this repository (GitHub `head.repo` id and full name match the base repo; ADO no `forkSource`), and its author is the identity of the token in use (GitHub `GET /user` id, falling back to `github-actions[bot]` of type Bot when an Actions job token is refused there; ADO `connectionData` `authenticatedUser.id` against `createdBy.id`). A PR that fails any check is never updated, nothing is pushed, and the class fails (exit 2) with a reason naming the PR number: copying the marker no longer gets a PR rewritten (PR takeover mitigated). The commit is built with `commit-tree` from the tree recorded at the path guard on the commit recorded at worktree creation, so files, commits or HEAD moves made later by the re-scan or test command never reach the PR or the patch. The patch artifact is taken before the re-scan and test command, and every git call uses `--no-replace-objects`, so a replace ref cannot change it. | `TestOpenPRExistingBranchSkipped`, `TestOpenPRDedupUpdatesBody`, `TestOpenPRCreatesDraftGitHub`, `TestOpenPRForeignPRRefused`, `TestOpenPRActionsTokenIdentity`, `TestOpenPRIgnoresChangesAfterVerification`, `TestPatchIgnoresReplaceRefs` | Built |
| FX12 | Secret exfiltration to the LLM endpoint: a file's secrets, or environment credentials, are sent in a prompt. | Hostile repo content, operator error | Opt-in only. A file with any secret-engine finding is never sent and secret findings are never selected. Excerpts, messages and rules are redacted (keys, token shapes, credential assignments, high entropy, every credential-named env value, the API key). The key comes only from the named env var. | `TestLLMCanarySecretsNeverSent`, `TestLLMGitleaksFileNeverSent`, `TestLLMStylesAndKeyNeverLeaks`, `TestRedact` | Built |
| FX13 | The LLM request goes to, or is redirected to, another host or over cleartext; the key follows. | Hostile config, hostile endpoint | `fix.llm.endpoint` must be https with no credentials, path or query; the host is the sole allowlist entry; every redirect is refused (same host or not), so the key and source are never resent; no retries. The pipeline must set `GATELO_LLM_ENDPOINT` to the same host, so a pull request that edits `fix.llm.endpoint` cannot redirect the key. The key variable is fixed (`GATELO_LLM_API_KEY`); config cannot name another, such as `SYSTEM_ACCESSTOKEN`. | `TestLLMHTTPEndpointRefused`, `TestLLMRedirectOffHostRefused`, `TestHTTPEndpointRefused`, `TestRedirectOffHostRefused`, `TestRedirectsAllRefused`, `TestFixLLMInvalid`, `TestLLMEndpointMustMatchPipelinePin` | Built |
| FX14 | A malicious or prompt-injected diff edits CI files, config or the lock file, other files, or creates, deletes, renames or re-moded files. | Hostile repo content steering the model | One-file unified diff only: any other path, protected path, traversal, absolute or symlinked path, binary, mode change, rename, new or deleted file is rejected before `git apply`; the diff is rebuilt from its hunks; `git apply --check` then apply by argv in the detached worktree; the shared path guard runs again on the result. | `TestLLMMaliciousDiffsRejected`, `TestPathGuardRejects` | Built |
| FX15 | An LLM patch is accepted without the deterministic checks. | Model error | The `llm` class uses the same re-scan (targets gone, no new key), limits and test command as other classes, and runs after them. A cluster whose patch is rejected is skipped and reported (`llm_skipped`); only the patched clusters are verified, and a request-cap, auth (401/403/404) or redirect failure stops the class. | `TestLLMHappyPath`, `TestLLMClassRunsLast`, `TestVerifyTargetRemains` | Built |
| FX16 | Cost or runaway: unbounded requests or oversized prompts and replies. | Bug, hostile repo | Hard caps `max_requests_per_run`, `max_prompt_tokens` (chars/4), `max_completion_tokens`, plus a timeout; exceeding one errors and never truncates. Disabled by default; zero requests when off. | `TestLLMCapsAreHardErrors`, `TestLLMDisabledByDefaultMakesNoRequest`, `TestCapsAreHardErrors`, `TestCompletionCap` | Built |
| FX17 | Reviewers mistake LLM output for a deterministic fix; the audit leaks content. | Reviewer | PR body leads with an LLM-GENERATED notice, model, deployment, prompt and response sha256 and token usage. Only hashes and counts are recorded; never prompt or response bodies or the key. | `TestLLMPRBodyLabelled`, `TestLLMHappyPath` | Built |
| FX18 | Model output executed in CI: a hostile or compromised endpoint returns a patch that passes the re-scan and path guard, and the test command then runs it with the job's network and environment. | Hostile endpoint, prompt injection | `fix.test_command` is not run on an `llm` tree unless `fix.llm.run_tests: true`; the re-scan only reads files; the README names the endpoint a code-execution boundary and asks for a sandbox (no network, no credentials) if opting in. The allow-list environment (FX3) still applies. Residual: with `run_tests: true` the endpoint is trusted like a committer. | `TestLLMPatchNotExecutedByDefault` | Built |

### Coding agent from a filed issue (option, not built)

A team may hand a `gatelo report` issue to a coding agent; see [coding-agent.md](coding-agent.md). gatelo runs no agent, so these controls are the team's. Status is **Documented**.

| ID | Threat | Actors | Control | Test | Status |
|---|---|---|---|---|---|
| CA1 | Prompt injection through the issue body (finding text, paths, snippets) steers the agent. | PR author, hostile repo content | A human triager starts the agent by assignment or a restricted label; never on issue creation. | None (process) | Documented |
| CA2 | The agent merges, approves or auto-completes its own change. | Agent, bug | Branch protection requires a human approval the agent identity cannot give; no bypass; bots never merge. | None (process) | Documented |
| CA3 | The agent's token or build exfiltrates secrets or edits CI. | Agent, hostile repo | Token scoped to its own branches and PRs; PR builds get no write token or secrets; CODEOWNERS on CI files, `gatelo.yml`, `engines.lock`. | None (process) | Documented |
| CA4 | The agent claims a fix that is not one. | Agent | The PR build re-scans with the gate; `close_missing` closes only after the fix lands with full engine coverage. | Gate and lifecycle tests | Documented |
| CA5 | Reviewers cannot tell agent output from human work. | Reviewer | PR body names the agent, the issue and the model, and marks the change machine-generated. | None (process) | Documented |

---

## 6. What the quality gate does and does not guarantee

### 6.1 Terms

- **Serverless (advisory) mode:** `gatelo scan --local` runs in the PR's own job. The gate comes from `gatelo.yml`, and the CI's own token posts the decoration (§4.1). Delivered in Phase 1.
- **Server mode:** the job uploads a bundle, and the server evaluates the gate and posts the decoration (§4.2, §4.5, §4.6). Delivered in Phase 2a for GitHub and 2b for ADO.
- **Enforced setup:** server mode plus the per-platform setup that the plan says it will document (§4.8). Three conditions apply: (a) the scan runs from a pipeline the PR cannot edit; (b) only the server's identity can satisfy the merge rule; (c) the gate and profile come from the server or the target branch.

Every statement in this section describes the **planned** design. Server mode is not built; serverless decoration is built as `gatelo decorate` (rows E5, I1, I4, T11) and has run against live GitHub and Azure DevOps pull requests. Of serverless mode, only the local scan, the local gate and the Gitleaks engine runner (§4.1) exist today.

### 6.2 GitHub, serverless (advisory)

**What it does**
- Runs the engines pinned in `engines.lock`, checked against SHA-256 (Phase 0/1), and evaluates the gate in `gatelo.yml` against the PR's changed lines.
- Fails the job and posts a check run, a review and a summary comment with `GITHUB_TOKEN` (Phase 1).
- Gives honest authors fast feedback at no infrastructure cost.

**What it does NOT guarantee**
- **Resistance to the PR author.** The author can edit `gatelo.yml`, the workflow, or the scan step (§4.1, critique §1).
- **Who posted the check.** It is posted with `GITHUB_TOKEN`, and "any workflow can post a same-named check with `GITHUB_TOKEN`" (critique §1). Making this check required does not turn it into a control.
- **Fork PRs.** A fork's job has a read-only token (research 03, verified), so decoration goes through the `workflow_run` pattern, and its input artifact is controlled by the attacker (critique §2). The verdict reflects whatever the fork supplied.
- **Triage.** There is no server, so the only way to dismiss a false positive is a suppression in the repository, which the PR author controls.
- **Issues induced in unchanged code.** In serverless mode, new code means the set of changed lines, plus the touched files for findings without a line. Matching against a baseline needs the server (§4.4).

### 6.3 GitHub, server mode

**What it guarantees in an enforced setup (all three conditions hold)**
- A passing verdict was posted by the server's GitHub App, not by a workflow. This assumes App pinning on required checks works as §4.5 describes, which is **unverified** (research 03 gap list).
- The thresholds and conditions applied are the server's or the target branch's, not the PR's (§4.8). The profile is guaranteed only once gap T2 is closed.
- The bundle was uploaded by a job whose OIDC token names the expected repository, commit and workflow (§4.8).
- A failed gate turns into a pass only through a code change, a new analysis, or a triage or gate change made by someone holding that permission, and that change is audited (§4.7, §4.8).
- PR issues count as new when they have no match in the target branch's baseline, so issues a change causes in unchanged code are caught (§4.4).

**What it does NOT guarantee**
- **Honest findings when the job runs PR code.** C# through `gatelo exec`, Java/Kotlin builds and test runs all execute PR code in the same job as the scanner. Assume that code can change the scanner's output and use the job's credentials, including the per-job OIDC token (T3, I3). The OIDC claim then proves only that the right workflow ran, which §4.8 already concedes. For C#, a primary target, this applies to all Roslyn analyzer findings.
- **Coverage and test-result conditions, in any mode.** They come from files written by running the PR's tests.
- **Fork PRs.** The analysis is marked untrusted (§4.5), but the plan does not say what an untrusted analysis does to the check (Q1). Until it does, treat fork PR verdicts as advisory.
- **Repositories without a protected workflow.** If the PR can edit the workflow, server mode records that the pipeline changed (§4.8) and still accepts the bundle. That makes tampering visible at best. It does not prevent it.
- **Legitimate suppressions.** Suppressions in the PR are counted and can be disallowed (§4.8). By default they are not prevented.
- **Freshness.** The verdict reflects the target branch at the time of analysis. Merge queues are covered through `merge_group` (§4.5).

### 6.4 Azure DevOps, serverless (advisory)

**What it does**
- Runs the same scan and local gate. The task posts a PR status and threads with `System.AccessToken` and publishes the `CodeAnalysisLogs` artifact (Phase 1).

**What it does NOT guarantee**
- **Resistance to the PR author.** PR validation builds run the PR's YAML (critique §1), so the author can change the YAML or `gatelo.yml`, or remove the task.
- **Who posted the status.** The build identity posts it, and that identity needs "Contribute to pull requests". Research 03 verifies that posting a status needs this permission; that the build identity needs it is marked as inference. Any pipeline that runs as that identity can post the same `genre/name`, so a Status-check policy on it is advisory.
- **A small blast radius.** If the permission goes to the collection-scoped build identity, which research 03 says is the default unless configured otherwise, every pipeline in the collection gets it (E3).
- **Fork PRs.** The plan defines a fork pattern for GitHub only.

### 6.5 Azure DevOps, server mode

**What it guarantees in an enforced setup (all three conditions hold)**
- The thresholds applied are the server's (§4.8).
- The bundle names a build that ADO reports as existing for the stated repository and commit (§4.6).
- The status is iteration-scoped, so a verdict on an earlier iteration stops counting once new commits are pushed. This depends on the policy resetting on new changes, which research 03 says Microsoft recommends. The plan does not say `setup-policy` sets it (T11).
- Triage is audited and new code is judged against a baseline, as on GitHub.

**What it does NOT guarantee**
- **That the bundle came unaltered from that build.** The upload credential is a stored project secret, not a per-job identity (§4.6). Anything that can read it can upload for any real build of that commit, including a pipeline edited by a PR if the secret is exposed to PR builds. Build verification proves the build exists. It does not tie the bundle to it (S4).
- **That only the server can satisfy the policy.** Unless the policy can be restricted to the server's identity (not in the plan, and **unverified**), any identity with "Contribute to pull requests" can post `gatelo/gate` = `succeeded`. That includes a build identity granted the permission for serverless use (S2).
- **That "required templates" protect the scan.** §4.8 names the mechanism, but neither the plan nor the research describes or verifies it, including whether it applies to PR validation builds.
- **Any of the limits listed for GitHub server mode:** build-coupled analysis, coverage and test conditions, suppressions, freshness.
- **ADO Server behavior.** ADO Server uses PAT authentication, and research 03 marks its per-version behavior **unverified**.

### 6.6 GitHub repositories built by Azure Pipelines

The data model allows this combination: the SCM host and CI host are separate fields (§4.3). The plan does not say how upload claims are verified in this case. GitHub OIDC is not available to an ADO pipeline, so ADO build verification would have to confirm that the build's repository is the GitHub repository ID being decorated. Treat this combination as advisory until the plan specifies it (Q9).

### 6.7 Summary

| Property | GitHub serverless | GitHub server, enforced setup | ADO serverless | ADO server, enforced setup |
|---|---|---|---|---|
| PR cannot change gate thresholds | No | Yes | No | Yes |
| Only gatelo can post the passing verdict | No | Yes, if App pinning works as planned (**unverified**) | No | Not in plan (**unverified** whether ADO supports it) |
| Bundle tied to a specific job | n/a | Yes (OIDC, per job) | n/a | Partly: the build exists, but the bundle is not bound to it |
| Findings honest when PR code runs in the job | No | No | No | No |
| Coverage and test conditions tamper-resistant | No | No | No | No |
| Fork PRs | Advisory | Advisory until "untrusted" is defined | Not specified | Not specified |
| Triage requires permission and is audited | n/a (no server) | Yes | n/a (no server) | Yes |

---

## 7. Residual risks

These remain after every planned mitigation and every gap above is closed.

1. **Results computed in CI.** This is a deliberate design choice: the server never runs user code (§4). The gate is only as trustworthy as the job that produced the bundle.
2. **PR code in the scan job.** Build-coupled analysis and coverage need PR code to run. Splitting jobs moves the problem rather than solving it, because the trusted job then consumes output from the untrusted one, just as in the fork pattern.
3. **A malicious engine release that passed review.** `engines.lock` pins exactly what was reviewed. Detection depends on upstream disclosure, and the response is a fast revocation release (§9).
4. **Trusted administrators.** Server admins can change any gate. Platform admins who can edit rulesets, branch protection or branch policies can remove the requirement entirely, which is outside gatelo's control. Until audit streaming ships (Phase 4), a database operator can edit the audit trail.
5. **Server compromise.** The server holds credentials that can forge verdicts and read source for every connected repository (E4).
6. **Rule quality.** A passing gate means the configured rules found nothing new. It does not mean the code is secure. C# taint coverage is the weakest area, and the maintenance status of Security Code Scan is **unverified** (§6 Phase 3, §9).
7. **Fail-closed availability.** In enforced setups, a platform rate limit, an outage or a server outage blocks merges (D2). Any emergency bypass is outside this model.
8. **Unverified platform behavior.** Everything marked **unverified** in this document can change the conclusions in §6.
9. **Issue filing is advisory and outside the gate.** `gatelo report` never changes the gate result, and its trust rests on the CI condition and token scope (TR8), not on the binary.
10. **GitHub `Count` is always 0 on `List`.** Issues carry no count, so every run plans an update for every open issue. This is extra API traffic and edit noise, not a security gap (TR4's call cap bounds it).
11. **GitHub secondary rate limits are not retried.** A 403 secondary limit is reported as access denied and the run fails with exit 2; the next run converges. Only 429 and `Retry-After` are honoured.
12. **Foreign SARIF with no path, logical location, fingerprint or hash** still shares one key per rule (TR12, addressed for findings with a logical location in #21).
13. **No `close_missing` yet (#16).** Fixed findings leave their issues open until a human closes them, and `max_open` can fill with stale items, which pushes new findings into the summary item.

---

## 8. Open questions

| ID | Question | Why it matters |
|---|---|---|
| Q1 | What does an "untrusted" analysis (fork PR, §4.5) do to the check: pass, neutral, fail, or wait for maintainer approval? | Until this is defined, fork PR verdicts are forgeable in server mode. |
| Q2 | What is the gate result when a required engine fails or times out, or when a changed file is in no engine's analysed set? (`gatelo scan --local` answers the first part: exit `2`, no gate.) | Without an answer, crashing an engine is a bypass (T5). |
| Q3 | In server mode, does the scanner fetch the profile from the server? Does the server reject or flag a profile-hash mismatch? | §4.8 promises the profile never comes from the PR head, but §4.1 selects engines in CI (T2). |
| Q4 | What does the server do when a PR changed the pipeline definition (§4.8): fail, require approval, or only display it? | Recording the change does not enforce anything. |
| Q5 | Can an ADO Status-check policy be restricted to the identity that posts the status? If not, how is S2 prevented? | ADO enforced mode depends on it. |
| Q6 | Does pinning a required check to an App work in rulesets and in branch protection, on GitHub.com and on the GHES versions we support? | GitHub enforced mode depends on it. Research 03 lists it as a gap. |
| Q7 | Which ADO mechanism does "required templates" refer to, and does it apply to PR validation builds? | §4.8 relies on it, but it is not described anywhere. |
| Q8 | How is an ADO bundle bound to its build: one bundle per build, build still running, pipeline definition checked? The critique (§11) also offered server-side validation of `System.AccessToken` as an alternative to a stored token. Was it rejected, and why? | The stored upload token is the weakest link on ADO (S4). |
| Q9 | How are claims verified for a GitHub repository built by Azure Pipelines? | §4.3 allows this case, but no verification path is defined. |
| Q10 | How are fork PRs handled on ADO, both for Azure Repos forks and for GitHub forks built by Azure Pipelines? | The plan covers GitHub forks only. |
| Q11 | What happens when a head SHA belongs to more than one open PR? | Resolving the PR server-side (§4.5) needs a tie-break. |
| Q12 | Where does secret redaction happen: in the scanner, before the bundle, the `CodeAnalysisLogs` artifact and decoration? | §4.7 redacts only in storage (I1). |
| Q13 | How is "no network unless needed" enforced on Linux, Windows and macOS agents and inside the scanner image? | §4.1 and §9 rely on it, but no mechanism is named. |
| Q14 | Do server permissions for viewing source follow the platform's permissions? | Without that, server users may read code they cannot see on the platform (I2). |
| Q15 | How are platform credentials stored on the server, and are they in backups? | I5, E4. |
| Q16 | Which phase delivers signature verification for engines, the inline suppression policy, the enforced-setup documentation, SLSA provenance and SBOMs, and no-network enforcement? | These are in the plan's text but in no phase. |
| Q17 | Re-check the unverified facts this model depends on: fork OIDC behavior (research 03 marks it unverified, while the critique and the plan state it as certain), the OIDC audience and repository-ID claim, ADO threads schema, service hook delivery and retry, the ADO Server and GHES version matrix, Node handler support on ADO Server 2022, and the 2027-01-27 end date for global PATs. | Listed in plan §9 and research 03. Several change §6. |

---

## 9. Sources and confidence

- `docs/implementation-plan.md`: §4.1 scanner and serverless mode, §4.3 data model, §4.4 tracking and new code, §4.5 GitHub, §4.6 Azure DevOps, §4.7 supply chain, §4.8 trust model for the gate, §4.9 operations, §6 phases, §9 risks. This is design intent only.
- `docs/research/05-plan-critique.md`: items 1 (forgeable gate), 2 (fork PRs), 3 (merge ref versus head), 6 (partial runs), 11 (ADO auth), 15 (authorization model). The critic labels each item's confidence. Item 11 is "moderate confidence".
- `docs/research/03-github-and-azure-devops-integration.md`: platform facts. Its V (verified), I (inference) and U (unverified) labels are carried into this document. Wherever this document says **unverified**, research 03 or plan §9 marked the fact as U, as a gap, or did not cover it.
- Statements about built code (§4.1 and rows marked **Built (partial)**) come from the code and its tests with fake engines. The planned design is untested.
- Update this document whenever §4.5–§4.8 of the plan change, and close each **Gap** row either by changing the plan or by recording an explicit risk acceptance.
