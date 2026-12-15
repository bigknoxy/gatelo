# Gatelo

**[Architecture and design diagrams → docs/architecture.html](docs/architecture.html)** · [Implementation plan](docs/implementation-plan.md) · [Research](docs/research/)

A free, fully open-source (Apache-2.0) alternative to SonarQube Enterprise: branch and pull request
analysis, a new-code quality gate, PR decoration and merge blocking, with GitHub and Azure DevOps
as first-class platforms. The name `gatelo` was chosen after screening GitHub, npm, PyPI and crates.io. No trademark search has been done; a trademark check is still required before anything is published.

Not affiliated with or endorsed by SonarSource. SonarQube is a trademark of SonarSource SA.

Project policies: [Governance](GOVERNANCE.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Code of Conduct](CODE_OF_CONDUCT.md)

## Status

Pre-alpha. Phase 0 (foundations) is in progress. The skeleton runs, but it does not upload or
store analysis results yet. The table lists only what has been built and verified.

| Feature | Status |
|---|---|
| Implementation plan and market research | Done (`docs/`) |
| `gatelo-server`: health, readiness and version endpoints, embedded UI shell, security headers (CSP, no inline script or style) | Built |
| PostgreSQL schema (migration `0001_init`: 29 tables, 48 partitions; applied on start) | Built |
| Job queue library (leases, heartbeat, fencing token, backoff) | Built; no worker loop yet |
| `gatelo` CLI: `gatelo version`, `gatelo scan --local` | Built. `gatelo scan --local` imports SARIF and coverage files that other tools produced, and can run Gitleaks, Ruff, staticcheck and gosec with `--engine`; it does not upload to a server |
| Engine manager (`engines.lock`, SHA-256 verification, private locked cache, safe extraction) | Built; used by `gatelo scan --engine`; Gitleaks 8.30.1, Ruff 0.17.6, staticcheck 2026.2.2 and gosec 2.30.0 are listed, with three runtimes (Go 1.27.5, Python and Node); no signature verification. It can also provision pinned runtimes and file-set engines (wheel and npm unpack), and `scan` can launch a script engine through its runtime; the Roslyn NetAnalyzers 10.0.202 nupkg is pinned for `gatelo exec`; Bandit 1.9.4 (pinned Python runtime) and ESLint 9.39.5 with typescript-eslint 8.75.0 (pinned Node 26.15.0 runtime) are script engines, each with its entry script embedded in the binary. staticcheck and gosec need the pinned Go runtime and run offline; see [Go projects](#go-projects) |
| Tree-sitter spike (`spikes/treesitter/`) | Done: pure-Go runtime chosen, behind an interface |
| Issue-tracking matcher (`internal/server/tracking`) | Prototype: a pure library with unit tests and a replay on real git history (`spikes/tracking/`); not connected to the server |
| MSBuild analyzer injection spike (`spikes/msbuild/`) | Done on macOS with the .NET SDK; not tested on Windows or with `msbuild.exe` |
| Scanner libraries (`internal/scanner/`): finding model, SARIF 2.1.0 import and export, changed-line (new code) set from `git diff`, coverage import (LCOV, Cobertura, OpenCover, Go cover), `gatelo.yml` parsing, local quality gate, cross-engine deduplication | Built with unit and fuzz tests; called by `gatelo scan --local`. SARIF and coverage test fixtures are hand-written, not captured engine output. Deduplication merges findings from different engines when they share a canonical rule ID; the rule map and engine precedence come from the `dedup:` section of `gatelo.yml`. No built-in rule map ships yet |
| Engine adapters (`internal/scanner/runner`) | Gitleaks (directory tree, not git history), Ruff, Bandit (Python tree; see below), ESLint (JS and TS tree; see below), staticcheck and gosec (Go modules; see [Go projects](#go-projects)). Tested with fake engines; Ruff 0.17.6, staticcheck 2026.2.2 and gosec 2.30.0 also against the real binaries (opt-in tests); the real Gitleaks binary has not yet been run through it |
| `gatelo report`: files SARIF findings as GitHub issues or Azure DevOps work items (`internal/tracker`, `internal/scanner/reportcmd`) | Built. Dry run by default; creates, updates and reopens items, and with `close_missing: true` closes items whose finding is gone, but only when the producing engine ran completely. Tested against fake backends only; not yet run against a live GitHub or Azure DevOps. Needs a release that includes `report`; releases cut before it was merged do not have it |
| Server upload from `gatelo scan`, ingest | Not started |
| `gatelo decorate`: GitHub check run, or Azure DevOps pull request status and thread (`internal/decorate`) | Built; see [Pull request decoration](#pull-request-decoration-gatelo-decorate). Run live on a GitHub pull request (check run and annotations posted) and an Azure DevOps pull request build (step wired; posting needs the build service permission below). Needs a release that includes `decorate` |
| Server-side GitHub and Azure DevOps integration (app, webhooks, enforced gate) | Not started |

## Quick start

Needs Docker with Compose.

```bash
docker compose -f deploy/docker-compose.yml up -d --build
curl -s localhost:8080/healthz          # {"status":"ok"}
curl -s localhost:8080/readyz           # {"status":"ready"}; 503 when PostgreSQL is down or the server is draining
curl -s localhost:8080/api/v1/version
```

The UI shell is at <http://localhost:8080/>. The compose file uses a fixed development database
password, binds to `127.0.0.1` only, and is not a production setup. The version endpoint reports
`dev` unless `VERSION`, `COMMIT` and `DATE` are set for the build (`make docker` sets them).

To scan a checkout and post the result on a pull request without a server, see
[Pull request decoration](#pull-request-decoration-gatelo-decorate).

### Local scan (advisory gate, no server)

`gatelo scan --local` reads SARIF 2.1.0 and coverage reports that your own tools wrote, marks
findings on changed lines as new code, and evaluates the quality gate from `gatelo.yml`.

```bash
make build
bin/gatelo scan --local --sarif results.sarif --coverage lcov.info --base origin/main --out merged.sarif
```

| Flag | Meaning |
|---|---|
| `--local` | Required. Server upload is not built yet. |
| `--config FILE` | Path to `gatelo.yml`. Without it, `gatelo.yml` in the root is used when present, otherwise defaults. |
| `--sarif FILE` | SARIF 2.1.0 input; repeatable. |
| `--allow-skipped-sarif` | Import `--sarif` files that may be incomplete: skipped failure results, results in external property files, or a tool that reported unsuccessful execution or error-level notifications. Without it such a file fails the scan (exit `2`). An error notification whose location is outside the root always fails. |
| `--coverage FILE` | LCOV, Cobertura, OpenCover or Go cover input; repeatable. |
| `--engine NAME` | Run a pinned engine over the root and merge its findings; repeatable. `gitleaks`, `ruff`, `bandit`, `eslint`, `staticcheck` or `gosec`. The two Go engines need the module's dependencies available offline; see [Go projects](#go-projects). `roslyn` is not run by `scan`: it needs evidence from `gatelo exec` and fails with exit `2` without it. |
| `--exec-results DIR` | Import verified `gatelo exec` evidence from DIR as engine `roslyn`. Without the flag, `ROOT/.gatelo/exec` is used when it holds a `bundle.json`, and a notice says so. See [C# with Roslyn analyzers](#c-with-roslyn-analyzers). |
| `--base REF` | Git ref to diff against (merge base). Without it, every finding counts as new code, and coverage on new code has no data, so a new-line coverage condition is reported as `NO DATA` and does not fail the gate. |
| `--result FILE` | Write the gate verdict and the scanned commit (`head_sha`) as JSON, for `gatelo decorate`. |
| `--out FILE` | Write the merged, deduplicated findings as SARIF 2.1.0, with engine file coverage in the run properties (see Engines). |
| `--root DIR` | Directory to analyse; default is the current directory. It can be a subdirectory of the git repository. Paths in SARIF and coverage files, and relative `--config`, `--sarif`, `--coverage` and `--out` paths, are relative to it. |

Exit codes: `0` gate passed, `1` gate failed, `2` usage or input error. The local gate is
advisory: a pull request author can change `gatelo.yml`, so it is not a tamper-resistant gate. With
none of `--sarif`, `--coverage` and `--engine` the command reports that there is nothing to analyse
and exits `2`. With coverage but neither SARIF nor an engine it prints a warning and still evaluates
the gate.

SARIF import is strict, for `--sarif` files and for engine output alike. A malformed value fails the
whole file (exit `2`) instead of being guessed at:

- a `level` that is not `none`, `note`, `warning` or `error`, or a `security-severity` that is not a
  number from 0 to 10;
- a rule reference that contradicts itself: `ruleId` and `rule.id` differ, a rule index is out of
  range or below `-1`, an index names a rule with another id (a hierarchical id such as `A/sub` on
  rule `A` is accepted when no rule `A/sub` exists), a `toolComponent` names no extension or more
  than one, or an id without an index matches several rules;
- a rule id, or a path or URI, over its length limit (1024 and 4096 bytes);
- an object that repeats a key Gatelo reads, including keys that differ only in case.

A finding's severity is the highest of its level, the result's `security-severity` and the rule's
`security-severity`. A rule id with no rule of its own is looked up again with its last `/segment`
removed, at most 8 times. A path under a `uriBaseId` is taken as relative to the root only for
`%SRCROOT%`, `SRCROOT`, `ROOTPATH` and `PROJECTROOT` when the file does not resolve that id; other
unresolved ids make the path invalid. These rules have been tested with hand-written SARIF only, so
output from a real tool may be rejected; the error names the run and result.

#### Engines

```bash
bin/gatelo scan --local --engine gitleaks
```

The first use of an engine downloads it from the URL in [`engines.lock`](engines.lock) (embedded in
the binary) and verifies its size and SHA-256; signatures are not verified. If an engine cannot be
provisioned, fails, times out (10 minutes) or writes missing or unreadable SARIF, the command prints
the reason, exits `2` and does not evaluate the gate. Engines get only `PATH`, `HOME`, `TMPDIR`,
`TEMP`, `TMP`, `LANG`, `LC_ALL` (and `SystemRoot` on Windows), so proxy settings are not passed to
them. An engine adapter can add variables or replace these; the Go adapters do (see [Go projects](#go-projects)). The run
fails, without starting the engine, if the adapter reports an error, sets a variable twice or with
an invalid name, sets `LD_*`, `DYLD_*`, `NODE_OPTIONS`, `NODE_PATH`, `PYTHONPATH`, `PYTHONSTARTUP`,
`PYTHONHOME`, `BASH_ENV`, `ENV`, `NODE_TLS_REJECT_UNAUTHORIZED`, `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`,
`SSL_CERT_DIR` or a name ending in `_proxy` (any case), or sets a `PATH` with an
element that is not an absolute path, without `..`, inside the engine executable's directory or a
provisioned runtime (the committed lock lists one: Go 1.27.5). Each element must exist and still lie inside one of
those directories after links are resolved.
A script engine (a file set; Bandit and ESLint are pinned) is started as its pinned runtime's interpreter, with
fixed flags (Python `-I -S -B`, Node `--no-addons --no-global-search-paths` and an embedded bootstrap that confines `require` to the install, and refuses a module whose real path lies outside it; dynamic `import()` is not covered), then the engine's entry
file and arguments, under the same environment; its `PATH` may name directories inside the engine's
install directory or the runtime. The run fails if the entry or interpreter lies outside its install
or if either install lies inside the analysed root. A native engine that requires a runtime runs its
own executable.
Engines are not sandboxed and network access is not blocked.

An engine adapter can report which files its engine analysed and which it skipped. Ruff,
staticcheck and gosec do; Gitleaks does not, so for Gitleaks that set is unknown. The run fails if the adapter reports an
error, lists a path that is not a regular file of the tree under its exact name (reached without
symlinks), lists a file as both analysed and skipped or as skipped for two reasons, or if it claims
to know the analysed set and a finding lies outside it. Skipped files alone do not fail the run or
the gate: the command prints a warning with the count for up to 8 reasons, the number of other reasons, and the first 20 paths, and
`analysis partial` for that engine. For each engine that ran and reported coverage (a known analysed
set, or at least one skipped file) the summary prints
`Coverage <engine>: <A> analysed, <S> skipped`; when the analysed set is unknown, `<A>` is `?` and the
line ends with ` (analysed set unknown)`. The `--out` file has one run, whose property
`gatelo/coverage` maps each such engine name to `known`, `analysed` and `skipped` counts (`analysed`
is not meaningful when `known` is false) and `skippedByReason`, with the same cleaning of reasons and
the same bound of 8 distinct reasons as the warning; files with further reasons are counted under
`other`. Without any coverage the run has no properties. Neither output lists the paths. The path
check has no limit on the number of directories: it keeps at most 4096 directory handles open
(slightly more only if a single path is itself that deep) and verifies a directory again if it has to
reopen it. It does limit the names it reads: a report fails the run if checking it reads more than
1,000,000 directory entries or 64 MiB of entry names in total (a directory read again counts again),
if a directory it has to list has more than 100,000 entries, or if a path has more than 256
components. The analysed and skipped lists share one such total; the finding paths have their own.

An engine adapter can have the runner keep stdout, either as the SARIF result or as extra input to
its validation step; staticcheck (SARIF) and gosec (JSON report) do, and for other engines stdout is discarded. Kept stdout
fails the run if it exceeds 64 MiB (the engine is then killed), cannot be stored, or is still held
open 5 seconds after the engine exits, whatever the exit code. Stderr is never merged into it.

An engine may also be not applicable to a tree: an engine that has nothing to
analyse (for example a Go engine in a tree with no Go files) is checked before it
is provisioned, so it neither downloads nor runs. A not-applicable engine is
listed separately in the summary and is never counted as a clean run, and the
scan continues with the next engine. Gitleaks has no such check and always runs; Ruff is not applicable to a tree with no Python files.
An error from the applicability check fails the scan the same way a provisioning
failure does (exit `2`, gate not evaluated).

Suppressions in engine output are ignored: the finding counts toward the gate, its message ends
with `[suppression ignored: <kind>: <reason>]`, and one warning per engine gives the count.
Suppressions in `--sarif` files are kept.

Gitleaks scans the files in the root, not git history. Secret values are redacted, and every leak is
rated `major`. Gatelo pins Gitleaks to its built-in default rules,
`gitleaks:allow` comments are ignored, a `.gitleaks.toml` in the root is ignored with a warning, and a
`.gitleaksignore` in the root makes the engine fail (exit `2`) because Gitleaks has no flag to ignore
it. Gatelo reads artifact paths as file paths, preserving percent escapes, scheme-like prefixes,
and Unix backslashes. Each reported path must name an existing regular file under the scan root,
with no symlink components. Gitleaks can skip unreadable files or directories and still report
success. Its default rules also skip some paths by name. A pull request author can still change
`gatelo.yml` (including `dedup`). Validation and scanning use the live checkout, and runtime
behavior on Windows is untested. On Unix, processes left in the engine's process group are killed
when it ends; this is cleanup, not containment. The real Gitleaks binary has not been run through
the adapter yet; see the [threat model](docs/threat-model.md).

Ruff (`--engine ruff`) lints every `.py` and `.pyi` file under the root, including those in `.venv`,
`build` or `.gitignore`d paths, with its built-in default rules. Configuration in the tree
(`pyproject.toml`, `ruff.toml`) and `# noqa` comments are ignored, and Ruff writes no cache. Findings take
the SARIF level, so every Ruff finding, including a syntax error, is `major`. Notebooks (`.ipynb`) are
skipped (reason `notebook`), as are look-alikes Ruff does not lint, such as `A.PY` or an extensionless
python shebang script (reason `extension`); skips make the run partial with a warning. A tree with
none of these files is not applicable. A directory or file Ruff cannot read fails the run (exit `2`).

Bandit (`--engine bandit`, Bandit 1.9.4 on the pinned Python runtime) analyses every `.py` file under the root. It runs
as `python -I -S -B` with the embedded entry script, which reads the install from `GATELO_ENGINE_DIR`; the install's
`site/` holds the unpacked wheels, and no sdist is ever installed. Repo configuration is ignored: Bandit gets an
empty `--ini` file, so a `.bandit` file or `pyproject.toml` in the tree does not skip checks, and `# nosec` comments
are ignored (`--ignore-nosec`), so each such finding still counts. Bandit's default directory exclusions are
replaced by a fixed list, and symlinks are recorded as skipped. Bandit's `LOW`, `MEDIUM` and `HIGH` severities map to
the SARIF levels, and an unknown severity fails the run. A file Bandit reports as an error (for example a syntax
error) fails the run (exit `2`), as does a `.py` file missing from Bandit's per-file metrics. A tree with no `.py`
files is not applicable.

ESLint (`--engine eslint`, ESLint 9.39.5 and typescript-eslint 8.75.0 on the pinned Node 26.15.0 runtime) analyses every
`.js`, `.cjs`, `.mjs`, `.jsx`, `.ts`, `.tsx`, `.mts` and `.cts` file under the root. It runs as `node --no-addons
--no-global-search-paths` with an embedded bootstrap and an embedded `.cjs` entry script; the install's `node_modules/`
holds the unpacked npm tarballs, and no install script ever runs. The entry builds its own flat configuration (`eslint:recommended`,
typescript-eslint's recommended set for TypeScript files, and `no-eval`, `no-implied-eval` and `no-new-func`) and lints
exactly the files Gatelo listed. Gatelo reads each of those files itself, through a root-anchored open that follows no
link, and hands the bytes to the entry on standard input; the entry opens nothing in the tree. The entry's report keeps
only the path, the rule, severity, message and position of each finding, never source text, and its stderr is a fixed
message. A result path is kept literal, so `a%20b.js` and `a b.js` stay two files. Repo configuration is ignored: `eslint.config.*`, `.eslintrc*`, `.eslintignore` and
`package.json` settings are never loaded or executed, and inline `eslint-disable` comments are ignored, so each such
finding still counts. `no-undef` is off, because the scan has no type or environment information. There is no
type-aware TypeScript analysis. Files under `node_modules`, `*.min.js` files and `.d.ts` declaration files (only those
two suffixes; `.min.cjs` or `.d.mts` are analysed) are skipped with reasons (`vendored`, `minified`, `declaration`), as are
files over 4 MiB (`too-large`); more than 256 MiB of source fails the run. Extensions and these suffixes match in any case
on every platform: `A.JS` is analysed and `A.MIN.JS` is skipped. Symlinks are not followed, and a run that skipped any (a JS or TS name, or a link to a directory) says so in a
warning. A file ESLint cannot parse fails the run (exit `2`), as does a file missing from ESLint's results, a
suppressed message, a message without a rule, a report missing an explicit `messages` or `suppressedMessages` array or repeating a key, or any output on stderr, a blank line included. A tree with no JS or TS files is not applicable.

staticcheck (`--engine staticcheck`) and gosec (`--engine gosec`) analyse a Go module. Each runs as its own
executable under the pinned Go runtime (Go 1.27.5) as toolchain, with the hermetic environment described under
[Go projects](#go-projects). They load the packages under the root with the host platform's build context and
cgo off. A tree with no `.go` file (a case look-alike such as `A.GO` counts) is not applicable. Both write SARIF.
Configuration in the tree does not apply: the check set is fixed on the command line, so a `staticcheck.conf` is
ignored, and gosec gets no config file. Suppressions are ignored the same way as for the other engines
(`//lint:ignore` for staticcheck, `#nosec` for gosec), so the finding counts toward the gate and its message ends
with `[suppression ignored: ...]`.

staticcheck runs `-tests=true` over `./...` with all checks except the style checks ST1000 (package comment),
ST1003 (naming), ST1016, and ST1020 to ST1023 (doc comment form, receiver names), and reports findings from
`_test.go` files too. A package that does not load or compile is reported as rule `compile` with exit `0`; the run
fails, because that package was not analysed. A `matched no packages` warning on stderr also fails the run (for
example a tree whose only Go files need cgo).

gosec runs with `-tests`, `-no-fail`, `-nosec` (which makes it ignore `#nosec` comments) and
`-exclude-generated=false` over `./...`, so generated files stay in scope and the exit status does not depend on
findings. It also writes its JSON report to stdout, which the adapter checks. The run fails when gosec reports a
package that failed to load or type-check (on stderr or in the report's `Golang errors`), when the report is
missing, or when the report's file count is lower than the number of Go files the inventory lists as analysed
(gosec visits files once per test variant, so a higher count is normal). gosec's SARIF level is lossy, so severity
(from the rule's tags) and confidence (from the rule's `precision`) come from the rule properties:

| gosec severity | gosec confidence | Gatelo severity |
|---|---|---|
| `HIGH` | `HIGH` or `MEDIUM` | `critical` |
| `HIGH` | `LOW` | `major` |
| `MEDIUM` | `HIGH` | `major` |
| `MEDIUM` | `MEDIUM` or `LOW` | `minor` |
| `LOW` | `HIGH` or `MEDIUM` | `minor` |
| `LOW` | `LOW` | `info` |

A rule missing either property fails the run.

#### Go projects

`staticcheck` and `gosec` need the scan root to be one Go module with its dependencies available offline:

- **`go.mod` at the root**, a regular file. Without it the run fails.
- **No workspaces.** `go.work` or `go.work.sum` at the root is refused, because the run sets `GOWORK=off` and
  would analyse only the root module. Scan each module separately.
- **No nested modules.** A `go.mod` below the root is refused, because `./...` stops at a module boundary and
  those packages would go unanalysed. `vendor` and the directories the Go tool ignores (`testdata`, names
  beginning with `_` or `.`) are not searched. A `replace` directive to a local path, in `go.mod` or in
  `vendor/modules.txt`, is refused too.
- **Offline only.** The run never fetches (`GOPROXY=off`, `GOSUMDB=off`, `GOVCS=*:off`). Provide the dependencies
  one of two ways:
  - **Vendor them:** `go mod vendor` in the tree. When `vendor/` is a real directory with a regular
    `vendor/modules.txt`, the run uses `-mod=vendor`. Symlinks inside `vendor` fail the run.
  - **Or prepare a module cache:** populate one with `go mod download`, then set `GATELO_GOMODCACHE` to its
    absolute directory. It must be clean (no `..`, list separator, NUL or newline), must exist as a directory,
    and must not lie inside the scanned tree, symlinks resolved. When it is unset the cache is the run's own,
    under its private directory, and empty, so a module that is not vendored cannot load its dependencies.

  A package that fails to load for a missing dependency is reported as
  `dependencies not available offline: run `go mod vendor`, or `go mod download` with GATELO_GOMODCACHE=<dir>`.
- **Toolchain.** The module's `go` directive must not be newer than the pinned runtime (1.27.5). The run fails
  before the engine starts otherwise.

The engine runs with a fixed environment: `GOTOOLCHAIN=local`, `GOPROXY=off`, `GOSUMDB=off`, `GOVCS=*:off`,
`GOENV=off`, `GOWORK=off`, `GOTELEMETRY=off`, `CGO_ENABLED=0`, `GOFLAGS=-mod=vendor` or `-mod=readonly` (so
`go.sum` is never modified), `GOCACHE`, `GOPATH`, `HOME` and the other cache variables under the run's private
directory, `GOROOT` the pinned runtime and `PATH` only its `bin`. `GATELO_GOMODCACHE` sets `GOMODCACHE`.

Skipped files make the run partial with a warning, as for other engines. The inventory classifies every `.go` file:

- a file that imports `"C"`: skipped, reason `cgo` (cgo is off);
- a file whose build constraints exclude it on the host platform: `build-constraints`;
- a file in a `testdata`, `_...` or `.`-prefixed directory: `go-ignored-dir`;
- a look-alike such as `A.GO`: `extension`.

`vendor` is not analysed and not counted. A symlink named like a Go file, `go.mod`, `go.sum` or `staticcheck.conf`,
or a symlinked directory, fails the run, because the engine would read through it and the target may lie outside
the tree. Other symlinks are ignored.

Coverage starts with this inventory because neither staticcheck nor gosec lists the files it visited. Before
either engine starts, Gatelo runs `go list -json -e -test=false ./...` with the same pinned Go toolchain and
hermetic environment. It fails if an analysed inventory file is absent from the loaded package file lists, if
an inventory package or its dependencies has a Go load error, or if `go list` output cannot be parsed. The run
also fails on engine-reported package load errors, on "matched no packages", and when gosec's file count is
below the analysed count.

With `--base`, Gatelo maps the lines changed between the merge base of `--base` and `HEAD`, and
a finding counts as new code when:

- any line in its reported range is new or changed;
- it names no line and its file was touched at all. Gitleaks reports file rules such as
  `pkcs12-file` with every region field `0`; a missing region or a region without a start line is
  treated the same. Touched means added, renamed, copied, changed in type or content since the
  merge base, changed in the checkout, or untracked;
- its path has no exact byte match in Git's checkout path list;
- its file is untracked, missing or unreadable when Gatelo compares the checkout, or its
  checkout bytes differ from the HEAD blob. The whole file is then new.

A finding without a line on a file that is unchanged since the merge base is existing code. When
`dedup` merges findings, the one kept is new if any of them was.

Gatelo runs Git from the top level of the working tree, so neither the scan root nor
`diff.relative` can drop paths from the diff. Every Git command gets fixed options that override
configuration that changes diff output (header prefixes, `diff.relative`, algorithm, order file,
colour, inter-hunk context, external diff and textconv drivers, `core.quotePath`, submodules).
Replace refs, `info/grafts` and the commit-graph file are ignored. Every inherited `GIT_*`
variable is dropped, including `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, object directory,
replace-ref and `GIT_CONFIG_*` parameter variables, except `GIT_CONFIG_GLOBAL`,
`GIT_CONFIG_SYSTEM` and `GIT_CONFIG_NOSYSTEM`, which only choose the runner's own configuration
files. If the top level and prefix Git reports do not lead back to the scan root (for example
because `core.worktree` points elsewhere), or Git fails, the scan exits `2`.

What `--base` still gets wrong:

- **Fails open:** without `--base`, `new_code.base` comes from `gatelo.yml` in the checkout,
  which the pull request controls. CI should always pass `--base`, as a commit SHA.
- **Fails open:** in a shallow clone Git can pick an older merge base, and a line deleted on the
  base branch after it and re-added by the pull request then counts as existing. Fetch full
  history (`fetch-depth: 0`). If the clone is too shallow for any merge base, the scan exits `2`.
- **Fails open:** the checkout is not snapshotted. A process that rewrites files after the engine
  ran, or a build step that moves the base ref, plants a nested `.git` or edits the repository,
  decides what Git reports. Run the scan before untrusted build steps.
- **Fails closed (noisy):** every file converted on checkout (`core.autocrlf`, Git LFS pointers,
  `ident`, other filters) differs from its HEAD blob and counts as new in full. A conversion such
  as `working-tree-encoding` can also change what Gitleaks detects in the first place.
- **Fails closed:** Gatelo needs Git 2.41 or later (it passes `--attr-source`). An older Git
  rejects the option and the scan exits `2`. The version comes from the Git release notes; older
  Git versions were not run.
- **Fails closed:** Gatelo counts the added and removed lines of every file in the patch and
  compares them with a separate `git diff --numstat`. If they differ, or a hunk has no added or
  removed line, the scan exits `2`. This check compares counts only, not line numbers.
- **Fails closed:** attributes from `.gitattributes`, the global attributes file and the system
  attributes file are ignored. `.git/info/attributes` cannot be overridden: if it marks a changed
  file as binary, the scan exits `2`.

Two engines often report the same problem under different rule IDs. Map them to one canonical
rule in `gatelo.yml` and the scan keeps one finding per location:

```yaml
dedup:
  canonical_rules:            # "<engine>/<rule ID>": canonical rule ID
    "bandit/B105": "hardcoded-password"
    "ruff/S105": "hardcoded-password"
  precedence: [ruff, bandit]  # the first listed engine's finding is kept
```

The engine name is the normalised SARIF `tool.driver.name`: lower case, with every run of
characters other than letters, digits, `.`, `_` and `-` replaced by `-` (`Ruff` becomes `ruff`).
A key is split at the first `/`. A key without an engine or a rule part, or an engine name that is
not in the normalised form (in a key or in `precedence`), is a configuration error (exit `2`).
Engines not listed in `precedence` come after the listed ones, in alphabetical order.

### C# with Roslyn analyzers

> **Trust precondition.** `gatelo exec` evidence is only trustworthy when the build runs in a trusted context
> (protected-branch CI, no untrusted pull-request code). The build runs code from the repository (MSBuild targets,
> source generators, analyzers), and that code can forge the evidence, including every digest in it. Do not gate
> untrusted pull requests on it, and do not accept a `.gatelo/` directory that was committed to the repository or
> produced by an earlier untrusted job. `gatelo exec` prints this precondition on every successful run.

Roslyn analyzers run inside the compiler, so gatelo cannot run them on a source tree alone. `gatelo exec` runs
**your own build** with the analyzers switched on and their SARIF recorded, then verifies the evidence:

```
gatelo exec [--root DIR] [--out DIR] [--sdk-analyzers] -- dotnet build MySolution.sln
gatelo scan --local --exec-results .gatelo/exec
```

It sets MSBuild environment variables (a before-props and an after-targets file in a private temp directory, chained
after any `CustomBefore/AfterMicrosoftCommon*` you already use) and starts the command in the root. For each project
and target framework it records a started marker, a manifest and the compiler's SARIF under `--out` (default
`ROOT/.gatelo/exec`). `--out` must not exist yet: gatelo creates it, never deletes or reuses one, and refuses symlinks,
so remove the old directory before running again. Keep `.gatelo/` out of version control. The NetAnalyzers 10.0.202
package is pinned in `engines.lock` and the loaded assemblies are compared with it by SHA-256; `--sdk-analyzers` uses
the analyzers bundled with the SDK instead.

Evidence is fail-closed, and `gatelo exec` exits `2` when:

- the build command fails (including a repo that makes a specific warning an error), or no project was compiled;
- a started project has no manifest or SARIF, the marker and manifest disagree on project or target framework, or the
  SARIF is stale, does not parse, or is not exactly one run;
- `RunAnalyzers` is false, either NetAnalyzers assembly (common and C#) was not loaded, or a loaded one differs from
  the pin;
- the compiler reports that an analyzer failed to load or crashed (`AD0001`, `CS8032`, `CS8034` and similar), or an
  invocation is malformed or unsuccessful;
- a security rule listed below is not loaded or not enabled in a compile;
- analysis rules are turned off: a `CA` rule, category or all rules set to `none`, `silent` or `refactoring` in an
  `.editorconfig`, `.globalconfig` or ruleset, `generated_code = true`, `WarningLevel=0`, or an
  `AnalysisLevel`/`AnalysisMode` of none. A UTF-16 configuration file or a ruleset with `<Include>` also fails, because
  gatelo does not read it;
- a source file changed after it was compiled, or a result's primary location cannot be mapped to a path;
- a project compiles a file under the root that gatelo's source inventory does not cover: one in `bin`, `obj`,
  `node_modules`, `.git` or `.gatelo`, or reached through a symlinked directory. The exception is the project's own
  `BaseIntermediateOutputPath` and `BaseOutputPath` (generated files), unless that folder also holds the project.

`gatelo scan` accepts the bundle only if it matches the checkout: the SARIF hash, the SHA-256 of every `.cs` file and
repository analyzer configuration file (none added, removed or changed), and the digest of the build files this gatelo
injects. A `.cs` file that no built project compiled makes the analysis partial: `scan` exits `2` with `analysis
incomplete; the quality gate was not evaluated`. Results for generated files (such as `obj/`) and related locations
outside the root are dropped and counted.

Repo configuration is not trusted: `NoWarn` is reset to the SDK default, warnings-as-errors is switched off, and an
injected `.globalconfig` (`global_level = 100`) sets the severity of the Security and Reliability categories and also
enables, by id, every Security rule of the pinned set at `warning`, including those that ship disabled:

| Area | Rules |
|---|---|
| SQL, sealed interfaces, corrupted-state exceptions | `CA2100`, `CA2119`, `CA2153` |
| Insecure deserialization | `CA2300`-`CA2302`, `CA2305`, `CA2310`-`CA2312`, `CA2315`, `CA2321`, `CA2322`, `CA2326`-`CA2330`, `CA2350`-`CA2356`, `CA2361`, `CA2362` |
| Injection (taint analysis) | `CA3001`-`CA3012` |
| XML, XSLT, antiforgery | `CA3061`, `CA3075`-`CA3077`, `CA3147` |
| Cryptography, certificates, tokens, cookies and related | `CA5350`, `CA5351`, `CA5358`-`CA5405` |

Taint analysis can make the build noticeably slower. Other rules that ship disabled stay disabled. `#pragma` and `[SuppressMessage]` suppressions
are counted and ignored. The build's own `ErrorLog` is replaced, and the network is not blocked during the build
(restore may download). The .NET SDK and the build command are yours. Tested on macOS with SDK 10.0.202; not tested on
Windows or with `msbuild.exe`.

### GitHub Actions

`action.yml` at the repository root is a composite action. By default it downloads the gatelo
release pinned in `deploy/gatelo-release.lock`, checks the release's `SHA256SUMS` against the pinned
digest and the binary against `SHA256SUMS`, then runs `gatelo scan --local` with the given engines,
writes the merged SARIF and copies the output into the job summary. Its exit status is the scan's.
Inputs: `engines` (space-separated, default `gitleaks`), `args` (extra `scan` arguments), `out`
(default `gatelo.sarif`), `version` and `sha256sums` (override the pin), `repository` and `token`
(where the release is downloaded from), `build-from-source` (build from the action's source with
the runner's Go instead), and `decorate` (default `false`) with `decorate-security-details`
(default `count`), see [Pull request decoration](#pull-request-decoration-gatelo-decorate). Inputs reach the shell through environment variables, never by expression
substitution. `.github/workflows/dogfood.yml` runs it on this repository for every pull request,
once built from source and once from the pinned release.

### Continuous integration

Every pull request and every push to `main` runs:

| Workflow | What it checks |
|---|---|
| `ci.yml` | gofmt, `go vet`, the docs-drift and release-pin check, the version script's tests, race tests against PostgreSQL, tests on Linux, macOS and Windows, `go mod verify` and `go mod tidy -diff`, govulncheck, staticcheck, gosec, actionlint and zizmor on the workflows, a double build that must give the same `SHA256SUMS`, the Docker image and the web UI. A `changes` job (`scripts/ci-changes.sh`) lets pull requests that touch only docs skip the Go jobs and only web code skip the cross-OS tests; pushes to `main`, a weekly schedule and manual runs always run everything. The `ci-ok` job passes only when each job passed or was skipped by that filter: it is the one check to read before merging. |
| `dogfood.yml` | gatelo scans its own pull requests, built from source and from the pinned release. |
| `scorecard.yml` | OpenSSF Scorecard, weekly and on `main`; the SARIF is kept as a workflow artifact. |

Every workflow starts with no token permissions and each job asks for only what it uses, checkouts
do not keep the token, jobs have time limits, actions and container images are pinned by digest,
and Dependabot proposes one grouped update per ecosystem each month, skipping releases younger than a week. Jobs use `GITHUB_TOKEN`, except the post-release pins commit, which is pushed with a token from the
`gatelo-release-bot` GitHub App (`RELEASE_APP_CLIENT_ID` variable and `RELEASE_APP_PRIVATE_KEY` secret in the main-only `release`
environment), the
only actor allowed to bypass `main`'s pull-request and `ci-ok` rules. The release uses the workflow's OIDC
token only for signing and provenance.

### Releases

Releases are cut automatically. When a merge to `main` passes `ci` and `dogfood`,
`.github/workflows/auto-release.yml` works out the next version with `scripts/next-version.sh`,
tags the commit, and calls `.github/workflows/release.yml`, which tests, builds the CLI twice for
Linux, macOS and Windows (failing if the two builds differ), and publishes the binaries,
`SHA256SUMS` and an SPDX SBOM as a GitHub release. A bot commit then points
`deploy/gatelo-release.lock`, `docs/ci-rollout.md` and the architecture page at the new release.
The daily Azure DevOps pipeline `deploy/azure-pipelines/gatelo-feed-sync.yml` pulls the pinned
release into Azure Artifacts, verifying `SHA256SUMS` first. Grant the project build service
Contributor access to the feed and mirror the publisher script and lock with the templates.

When the source also lives in Azure Repos, that copy can build its own releases instead:
`deploy/azure-pipelines/release.yml` runs on each pushed `v*` tag, tests, builds the binaries with
`scripts/build-release.sh` (byte-identical to the GitHub release of the same tag) and publishes them
to the feed, skipping versions already there. `deploy/azure-pipelines/ci.yml` is the matching pull
request validation build for a branch policy on `main`.

The version comes from the previous tag, never from commit message conventions:

| Merged pull request has | Next version |
|---|---|
| nothing special | patch bump (`v1.2.3` → `v1.2.4`); after a pre-release tag such as `v1.2.3-rc.1`, `v1.2.3` |
| label `release:minor` or `release:major`, or a `release: minor` line in the merge message | that bump |
| a `Release-As: X.Y.Z` line in the merge message | exactly `vX.Y.Z` (must be newer) |
| label `release:skip` or a `release: skip` line | no release |

Changes that touch only Markdown, `docs/` or the release lock are not released. Pushing a `v*` tag
by hand still runs `release.yml`.

### Verifying a release

1. Check the download against the checksums:
   `sha256sum -c SHA256SUMS --ignore-missing`. `SHA256SUMS` also lists the SPDX SBOM, so the
   signature below covers it too. To pin a release, pin the SHA-256 of `SHA256SUMS`
   itself (see [docs/ci-rollout.md](docs/ci-rollout.md)).
2. If the release has `SHA256SUMS.sigstore.json` (keyless signing is opt-in, see below), check
   the signature:

   ```bash
   cosign verify-blob --bundle SHA256SUMS.sigstore.json \
     --certificate-identity-regexp '^https://github.com/bigknoxy/gatelo/.github/workflows/release.yml@refs/' \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
   ```

3. Each binary also has SLSA build provenance:
   `gh attestation verify gatelo-linux-amd64 --repo bigknoxy/gatelo`.
4. Rebuild it yourself: check out the tag, run `scripts/build-release.sh <tag> dist` with the Go
   version in `go.mod`, and compare `dist/SHA256SUMS` with the published one. The published file
   has one extra last line, the SBOM's checksum; every binary line must match.

Keyless signing writes the repository and workflow name to Sigstore's public transparency log, so
it is enabled by setting the repository variable `GATELO_COSIGN_SIGN` to `true`. Build
provenance needs a public repository (or GitHub Enterprise Cloud).

### Azure Pipelines

`deploy/azure-pipelines/gatelo-scan.yml` is a step template. It downloads the `gatelo` Universal
Package from an Azure Artifacts feed, checks it against the pinned `sha256sums` the same way the
action does, scans `root` with the given `engines` and publishes the SARIF as the `CodeAnalysisLogs`
artifact (the name the SARIF SAST Scans Tab extension reads). `decorate: true` also posts the result
on the pull request (see [Pull request decoration](#pull-request-decoration-gatelo-decorate)). In a pull request build it gates only
new code against the PR's target branch (the checkout needs `fetchDepth: 0`). Parameters and agent
directories reach the shell through environment variables, never as macros pasted into a script.
Logging commands in the scan's output are neutralised, and the scan step may set only its own two
variables (`target.settableVariables`), so scanned code cannot steer a later step that holds a token.

[docs/ci-rollout.md](docs/ci-rollout.md) shows how to publish a release to a feed, the
per-organisation wrapper template and the lines each repository or pipeline adds.

### Pull request decoration (`gatelo decorate`)

`gatelo decorate` is a second step after the scan. The scan writes two files and sends nothing;
`decorate` reads them and posts the verdict and the new-code findings on the pull request. Releases
cut before `decorate` was merged do not have it. It has been tested against fake GitHub and Azure
DevOps APIs only, never a live one.

```bash
gatelo scan --local --base origin/main --out gatelo.sarif --result gatelo-result.json
gatelo decorate --sarif gatelo.sarif --result gatelo-result.json --dry-run   # print the requests
```

GitHub Actions: set `decorate: "true"` on the action. Check out the head commit, because that is
where the check run and its annotations go. The job needs `checks: write` and `pull-requests: read`
besides `contents: read`:

```yaml
on: pull_request
permissions:
  contents: read
  checks: write
  pull-requests: read
jobs:
  gatelo:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<commit-sha>
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          fetch-depth: 0
          persist-credentials: false
      - uses: <owner>/<repo>@<commit-sha>
        with:
          args: --base origin/${{ github.base_ref }}
          decorate: "true"
```

The scan then also writes the gate result to the runner's temporary directory, after deleting any
earlier result and `out` file, and a following step runs `gatelo decorate` with the job's
`GITHUB_TOKEN`. It runs on the `pull_request` event only, when the scan exited `0` or `1`; with
`decorate: "true"` the action fails on `pull_request_target`, and for a pull request from a fork
the step does not run. With `decorate: "true"`, `args`
cannot contain `--root`, `--config`, `--result` or `--out`: the working directory is the scan root, and
`gatelo.yml` there is the configuration. Nothing is posted, with a warning, unless the
working directory is checked out at the head commit or at `GITHUB_SHA` (GitHub's merge commit for
the pull request), so a scan of the base
branch can never pass the head. A failure to post is a warning
and never changes the gate result. `decorate-security-details` (default `count`) is passed as `--security-details`.

Azure Pipelines: set `decorate: true` on the [step template](#azure-pipelines). The build service
identity needs **Contribute to pull requests** on the repository:

```yaml
- template: deploy/azure-pipelines/gatelo-scan.yml # or your wrapper template
  parameters:
    # feed, version, sha256sums: see docs/ci-rollout.md
    decorate: true
```

The scan then also writes the gate result to the agent's temporary directory, after deleting any
earlier result and SARIF, and a following step runs `gatelo decorate` with `System.AccessToken`
mapped into that step only. `args` cannot contain `--root`, `--config`, `--result` or `--out`: set the
`root` parameter instead. It runs in pull request builds, when the scan exited `0` or `1`. For a
pull request from a fork the step does not run, so the token is never mapped. Also skipped is a `root` that is not checked out at the source commit or
at `Build.SourceVersion` (the merge commit the build checks out). A failure to post is a warning and never changes the gate result.
`decorateSecurityDetails` (`count`, the default, or `show`) is passed as `--security-details`.

| Flag | Meaning |
|---|---|
| `--sarif FILE`, `--result FILE` | Required. The `--out` and `--result` files of the scan. |
| `--platform github\|ado\|auto` | Default `auto`, from `GITHUB_ACTIONS` or `TF_BUILD`. |
| `--security-details show\|count` | Default `count`: security findings are reduced to a total per severity. Only this flag can enable `show`. |
| `--config FILE` | Default `gatelo.yml` in the current directory, if it exists. The CI wrappers run `decorate` in the scan root. |
| `--dry-run` | Print the requests; send nothing. |

Exit status: `0` posted or skipped, `2` usage or environment error, `3` the files could not be read,
the result does not name the pull request's head or merge commit, or the platform refused. The gate verdict does not change it; the scan step carries that.

`decorate` posts only a result whose `head_sha`, the commit checked out when the scan ran, is the
pull request's head commit or the platform's merge commit (`GITHUB_SHA` on a `pull_request` run,
`BUILD_SOURCEVERSION` on Azure DevOps). A result without one is refused. `--dry-run` does not check.

What is posted:

- GitHub: a check run `gatelo/gate` on the head commit, with a summary and at most 1000
  annotations. A pull request from a fork is skipped, with or without a token, because its token
  cannot write checks.
- Azure DevOps: a status `gatelo/gate` on the pull request iteration of the built commit, and one
  summary thread that later runs update. A build older than the newest iteration leaves the thread
  alone. A pull request from a fork is skipped, with or without `System.AccessToken`. Azure DevOps
  Server versions have not been tried.

Limits: posting takes several requests and is not atomic. When one fails, `decorate` exits `3` and
what was already sent stays:

- GitHub: the check run is then completed as failed, even if the gate passed, possibly with only
  some of the annotations. If that last request fails too, the check run stays in progress.
- Azure DevOps: the status is posted first, so the summary thread can be missing or still show an
  older run that contradicts it. An existing thread is updated in two requests, so a new failing
  summary can stay in a closed thread.

Run the step again to repair it; on GitHub that creates a new check run.

Security findings: posted as counts per severity unless the pipeline passes
`--security-details show`. `decoration.security_details` in `gatelo.yml` comes from the pull
request's checkout, so it can only lower that to `count`, never raise it; the repository's
visibility changes nothing. Secrets are never shown in any mode. A finding counts as security related by its rule tags or
`security-severity`; gatelo's own SARIF sets that score on every blocker and critical finding, so
all of those are withheld in `count` mode, while a security rule that carries neither is not.

Annotation paths are relative to the scan root, so keep `--root` at the repository root. Finding
text is untrusted and is escaped before it is posted. See
[docs/research/decoration-render-check.md](docs/research/decoration-render-check.md).

### Filing issues (`gatelo report`)

`gatelo report` reads SARIF (gatelo's merged output, or another tool's) and files one tracker item
per group of findings that share a root cause: a GitHub issue or an Azure DevOps work item. It is
separate from `scan`, never changes the gate result, and is a dry run unless `tracker.enabled` is
`true` in `gatelo.yml`. A dry run prints the planned actions as JSON and uses no network and no token.

```
Usage: gatelo report --sarif FILE [options]

Options:
  --sarif FILE     SARIF 2.1.0 input, gatelo's or another tool's (repeatable, required)
  --tracker KIND   github or ado (default: tracker.kind from the configuration)
  --config FILE    configuration file (default: gatelo.yml when present)
  --dry-run        print the planned actions as JSON; no network, no token
  --max-new N      new items this run (overrides tracker.max_new_per_run; at most 10000)

Refuses to run for pull request builds. Credentials come from the environment:
  github: GITHUB_TOKEN, GITHUB_REPOSITORY (owner/repo), GITHUB_API_URL (optional)
  ado:    SYSTEM_ACCESSTOKEN, SYSTEM_COLLECTIONURI, SYSTEM_TEAMPROJECT,
          GATELO_ADO_BOT_IDENTITY
```

Configuration (`tracker:` in `gatelo.yml`). Counts and list lengths are limited as noted; a value
outside its limit is a configuration error (exit `2`).

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | `false` is a dry run. `true` requires `kind`. |
| `kind` | none | `github` or `ado`. `--tracker` overrides it. |
| `branches` | `[main]` | Branches `report` may run on. On any other branch it exits `2`. At most 50 entries. |
| `group_by` | `root_cause` | `root_cause`: one item per engine and rule (per rule and file for dependency CVEs). `finding`: one item per finding. Secret findings are always one item per rule and file. |
| `max_new_per_run` | `10` | New items created in one run, highest severity first. The rest go into one summary item. `0` creates none. At most 10000. |
| `max_open` | `50` | New items are not created while this many gatelo items are open. At most 10000. |
| `exclude_engines` | none | Engine IDs whose findings are not filed. At most 50 entries. |
| `close_missing` | `false` | `true` closes an open, bot-created item when its finding is gone and the engine that produced it ran completely over the whole scan root (recorded by `gatelo scan` in the SARIF `gatelo/engines` run property). Items without an engine marker (older items, the summary item's engine) and items from incomplete, partial, imported or foreign-SARIF engines are never closed. |
| `max_close_per_run` | `10` | Items closed in one run, sorted by key. The rest wait for the next run. At most 10000. |
| `ado.close_state` | `Closed` | Work item state set when closing. |
| `github.labels` | `[gatelo]` | Labels put on created issues. Gatelo lists issues by these labels. |
| `ado.area_path` | project default | Area path for created work items. |
| `ado.work_item_type` | `Bug` | Work item type. |
| `ado.tags` | `[gatelo]` | Tags put on created work items. Gatelo lists work items by these tags. |

Each item carries a hidden key. A group whose key already has an item is updated only when its
finding count changed, and a closed item is reopened when its key comes back. Only items created
by the configured bot identity count: an item the bot did not create is ignored, even if it has
the label or tag and a forged key.

Closing: each item also carries a hidden `gatelo-engine:<id>` marker (Azure DevOps also tags it).
With `close_missing: true`, an item is closed only when all hold: it is open and created by the
bot, its key is not in this run, and its engine is recorded complete in every SARIF given to
`--sarif`. The closing comment says which engine and version ran. A closed item whose key returns
is reopened. When no group overflowed the create cap, an open summary item is closed too. Items
created before this feature have no engine marker and are never closed. Changing `group_by`, or
rule or file changes that alter keys, can make old keys disappear and close those items (capped
by `max_close_per_run`). Scan SARIF now records the engine ID per result, so keys of items filed
from older scan SARIF (engine shown as `gatelo`) change once; the old items are left open.

Environment variables:

| Platform | Variable | Meaning |
|---|---|---|
| GitHub | `GITHUB_TOKEN` | Token used for the API. Required unless dry run. |
| GitHub | `GITHUB_REPOSITORY` | `owner/repo`. Required unless dry run. |
| GitHub | `GITHUB_API_URL` | API base URL, for GitHub Enterprise Server. Optional. |
| Azure DevOps | `SYSTEM_ACCESSTOKEN` | The build service token. Required unless dry run. |
| Azure DevOps | `SYSTEM_COLLECTIONURI`, `SYSTEM_TEAMPROJECT` | Organisation URL and project. Required unless dry run. |
| Azure DevOps | `GATELO_ADO_BOT_IDENTITY` | Identity of the build service. Only work items it created are trusted. Required unless dry run. |

Permissions, as small as they go:

- GitHub: the workflow token needs `issues: write` and nothing else (`permissions: { contents: read, issues: write }` in the job).
- Azure DevOps: the project's build service identity needs Edit work items in the one area path
  the items go to, and no other work item rights. Set `GATELO_ADO_BOT_IDENTITY` to that identity.

Run it on main or on a schedule, never in a pull request build. A pull request controls its own
`gatelo.yml` and workflow, so `report` refuses when `GITHUB_EVENT_NAME` is `pull_request` or
`pull_request_target`, or `BUILD_REASON` is `PullRequest`. Only run it on a branch listed in
`tracker.branches`, from a job that checks out a trusted ref. A real run without a known branch
(`GITHUB_REF_NAME` or `BUILD_SOURCEBRANCH`) also refuses.

Output is JSON on standard output: `{"dry_run": true, "groups": N, "actions": [...]}` for a dry
run, and `{"dry_run": false, "applied": [...], "failed": [...]}` for a real run. Exit codes: `0`
success, `2` usage, configuration, input or environment error, a refused run, or any action that
failed (the others are still applied and listed). `report` never exits `1`.

What is never included: the text of a secret. Secret findings (Gitleaks) are filed with the rule,
the file and a count only, with no line, message, snippet, fingerprint or hash. For other findings
the item holds the rule, up to five file and line locations and a count, not the finding message.
All values are escaped before they go into the title or body. Requests go through a client that
allows only the tracker's own host, caps calls, response size and redirects, and never logs the
token.

### Autofix (`gatelo fix`)

`fix` reads a SARIF file, and for each class in `--classes`
(`ruff`, `npm-audit`, and the opt-in `llm` fallback) tries to fix the findings of that class in a throwaway `git worktree` of HEAD.
It never touches your checkout or branches. Without `--open-pr` it does not commit or open a PR; see below for `--open-pr`.

```
gatelo fix --sarif gatelo.sarif --classes ruff,npm-audit [--dry-run] [--config gatelo.yml] [--root .] [--out fix.json]
```

Per class: select targets and their tracker keys, make a clean worktree (always removed), run the
fixer, check the diff against a path guard and size limits, re-run the pinned engines and require
every target key gone and no new key, then run `fix.test_command`. Accepted classes get a unified
diff `fix-<class>.patch` next to `--out`. Rejected classes carry a reason and no patch.

- `ruff`: `ruff check --fix --select <target rules>` on the target `.py` files only, using the pinned ruff.
- `npm-audit`: `npm audit fix --ignore-scripts --package-lock-only` (never `--force`) in the package directories with findings.

```yaml
fix:
  classes: [ruff, npm-audit]   # allowed classes
  max_files: 20                # reject a class that changes more files
  max_lines: 500               # reject a class that adds plus deletes more lines
  test_command: ["make", "test"]   # argv, no shell; empty skips the test step
  test_timeout: 10m
```

Run it on main or a schedule only. Like `report`, it refuses pull request builds. Fixers and the
test command run with a minimal environment: `GITHUB_TOKEN`, `SYSTEM_ACCESSTOKEN` and any `*_TOKEN`,
`*_KEY`, `*_SECRET` variable are removed. The test command is your own code, so keep it on trusted refs.
Uncommitted changes in the source tree are not included (the worktree is HEAD). Output is JSON on stdout and in
`--out`. Exit `0` when the command ran, even if every class was rejected, `2` on an error.

### LLM fallback (`--classes llm`, opt-in)

Off by default. For findings no deterministic class fixed (not handled, or rejected), `fix` can ask an
OpenAI-compatible chat endpoint for a one-file unified diff. The diff goes through the same worktree, path guard,
limits, re-scan, new-key check and `fix.test_command` as any other fix, and is labelled LLM-generated and
needing human review. `llm` always runs after the deterministic classes, and only when it is named in
`--classes` and `fix.llm.enabled` is true.

```yaml
fix:
  classes: [ruff, npm-audit, llm]
  llm:
    enabled: true
    endpoint: https://my-resource.openai.azure.com   # https only; this exact host is the only one contacted
    deployment: my-gpt-deployment                    # Azure deployment name, or the model name for openai style
    api_style: azure                                 # azure (api-key header) or openai (Authorization: Bearer)
    api_version: 2024-10-21                          # azure only
    max_requests_per_run: 5
    max_prompt_tokens: 6000                          # estimated as characters / 4
    max_completion_tokens: 2000
    timeout: 60s
    run_tests: false                                 # default; see below before turning on
```

Azure AI Foundry setup: deploy a chat model in your Azure OpenAI or AI Foundry resource, set `endpoint` to
the resource URL and `deployment` to the deployment name, then export the resource key as
`GATELO_LLM_API_KEY` in the trusted job (a masked CI secret). The job must also set `GATELO_LLM_ENDPOINT` to the
same resource URL: a pull request can edit `gatelo.yml`, so the endpoint is pinned by the pipeline and a mismatch
refuses to send the key. The key variable name is fixed; `api_key_env` is rejected if it names anything else. The key is read only from that environment
variable; there is no config field for it, and it is never logged, put in argv or written to JSON.

What is sent: the rule id, the finding message, the file path and a bounded excerpt of about 15 lines around each finding,
after redaction of private keys, well-known token shapes, `user:pass@` URLs, credential-looking assignments,
high-entropy strings and the value of every credential-named environment variable. Temperature is 0. A file
that has any secret-engine finding (gitleaks, and similar) is never sent, and secret findings are never selected.
Exceeding a cap (requests, prompt size, completion size) is a hard error, never a truncation.

The endpoint is a code-execution trust boundary. A model-written patch is checked by the re-scan (which only reads
files), the path guard and the size limits, but by default `fix.test_command` is **not** run on it, and the class
result says so. Set `run_tests: true` only if you trust the endpoint as much as a committer, or if the test command
runs in a sandbox with no network and no credentials. Either way, a human reviews the draft PR before anything merges.

The reply must be one unified diff for the finding's file. It is rejected if it touches another file, a protected
path (CI files, `gatelo.*`, `engines.lock`), a traversal, absolute or symlinked path, a binary, a mode change,
a rename or a new or deleted file. Each accepted or rejected request is audited in the JSON output
(`llm`: model, deployment, prompt and response sha256, token usage, outcome, reason); prompt and response
bodies are never recorded. With `--open-pr` the PR body leads with an LLM-generated notice and the same audit.

One request is made per file cluster. A cluster whose prompt, request, reply or patch fails (bad diff, path guard,
`git apply`, oversize prompt or reply, a server error) is skipped: it is listed in the class result as `llm_skipped`
(file and reason), shown in the PR body, and its findings stay open, while the other clusters are still applied and
verified together. If every cluster is skipped the class is rejected with the reasons. These stop the whole class
instead: the `max_requests_per_run` cap, a 401, 403 or 404 reply, a redirect, and cancellation.

### Open a draft PR (`gatelo fix --open-pr`)

```
gatelo fix --sarif gatelo.sarif --classes ruff --open-pr [--platform github|ado] [--base-branch main] [--remote origin]
```

For each accepted class, `--open-pr` commits the verified patch in the fix worktree, pushes the branch
`gatelo/fix-<class>-<shortkeyhash>` (based on the exact HEAD commit that was verified) and opens one
**draft** PR. It never merges, approves, reviews, votes, sets auto-merge or auto-complete, and never
force-pushes. If the branch already exists on the remote the class is skipped with reason `branch exists`.
If an open PR from that branch exists, carries gatelo's hidden marker, was opened by the identity of the token in use and has its head in this repository (no fork), only its body is updated. Any other open PR on that branch name is left alone, nothing is pushed, and the class fails (exit `2`) naming the PR.
Secret-engine classes (for example gitleaks) are refused. Cannot be combined with `--dry-run`.

The PR body is an audit record: finding keys, class, fixer and engine versions, verify and test results,
diff stats, gatelo version, run URL and a hidden `<!-- gatelo-fix:<class>:<hash> -->` marker. Each class in
the JSON output gains `pr {url, id, status created|updated|skipped|failed, reason}`. Exit `2` if any PR
failed, after the other classes were reported.

Environment (the token is read from the environment only, and reaches git through its environment, never
argv, URLs or logs):

- GitHub: `GITHUB_TOKEN`, `GITHUB_REPOSITORY`, `GITHUB_API_URL`. Needs `contents: write` and `pull-requests: write`.
  PRs opened with `GITHUB_TOKEN` do not trigger workflows, so checks will not run on them. Use a GitHub App
  token (or a PAT) instead, or start the workflow with `workflow_dispatch` on the new branch.
- Azure DevOps: `SYSTEM_ACCESSTOKEN`, `SYSTEM_COLLECTIONURI`, `SYSTEM_TEAMPROJECT`, `BUILD_REPOSITORY_ID`, `BUILD_REPOSITORY_NAME`.
  The project build service identity needs Contribute, Create branch and Contribute to pull requests on the repo.
  Set `persistCredentials` off; gatelo supplies its own header.

The `origin` remote must be an https URL on the platform host; any other host is refused before the token is used.

### Security

C# analysis through `gatelo exec` is only trustworthy when the build runs in a trusted context (protected-branch CI,
no untrusted pull-request code); see [C# with Roslyn analyzers](#c-with-roslyn-analyzers).

The server sends a strict `Content-Security-Policy`, `X-Content-Type-Options: nosniff`,
`X-Frame-Options: DENY` and `Referrer-Policy: no-referrer`, accepts only `GET` and `HEAD`, and runs
as a non-root user in the container. There is no authentication yet, because there is no data API
yet. See [SECURITY.md](SECURITY.md) and [docs/threat-model.md](docs/threat-model.md).

gatelo refuses to run a `git` binary whose path has a directory that is not owned by root or
the current user, or that is group- or world-writable. On macOS, Homebrew's `/opt/homebrew/Cellar`
is often group-writable by `admin`, so that git is refused. Put Apple's `/usr/bin/git` first on
`PATH`, or remove group write from the Homebrew tree (`chmod -R g-w /opt/homebrew`).

### Excluding files (`sources.exclude`)

`sources.exclude` in `gatelo.yml` is a list of globs for repo-relative, `/`-separated paths (at most 100).
`gatelo scan` drops findings in matching files, from imported SARIF and from engines, before new-code
marking, deduplication and the gate, and drops matching files from the coverage totals. Syntax: `*`, `?`
and `[...]` match within one path segment; a whole segment `**` matches zero or more segments. A pattern
matches the whole path, so `vendor/**` matches `vendor/x/y.go` but not `src/vendor/y.go`; use
`**/vendor/**` for that.

For the Go engines (staticcheck, gosec) a nested module (`go.mod` below the root) is normally an error.
A nested module whose `go.mod` or directory matches `sources.exclude` is skipped instead: its files are
reported as skipped (`excluded-nested-module`) and gosec is told to leave its directory out. `gatelo fix`
does not read `sources.exclude`.

```yaml
sources:
  exclude: ["vendor/**", "**/*.generated.cs"]
```

### Gate conditions: `on_no_data`

A coverage condition (`line_coverage`, `new_line_coverage`) with no coverage data is reported as
`NO DATA`. By default (`on_no_data: pass`) that does not fail the gate. Set `on_no_data: fail` on the
condition so a dropped coverage report fails the gate ("no coverage data") instead of passing silently.
It is rejected on findings metrics.

```yaml
gate:
  conditions:
    - {metric: line_coverage, op: lt, threshold: 70, on_no_data: fail}
```

### Configuration

| Variable | Default | Meaning |
|---|---|---|
| `GATELO_DATABASE_URL` | none, required | PostgreSQL connection URL. The server exits if it is not set. |
| `GATELO_LISTEN` | `:8080` | Listen address. |
| `GATELO_CACHE_DIR` | `<user cache dir>/gatelo/engines` | `gatelo scan --engine`: where downloaded engines are cached. |
| `GATELO_GOMODCACHE` | none | `gatelo scan --engine staticcheck` and `gosec`: absolute directory of a prepared Go module cache outside the scanned tree (see [Go projects](#go-projects)). |

### Development

Needs Go 1.26 (the exact version is in `go.mod`), Node 24 and pnpm 12.

```bash
make web      # build the UI into web/dist (embedded in the server binary)
make build    # bin/gatelo and bin/gatelo-server
make lint
GATELO_TEST_DATABASE_URL=postgres://... make test   # without it the database tests are skipped
```

## Documentation

- `docs/implementation-plan.md` — the approved plan: parity target, architecture, phases, risks.
- `docs/research/` — the market and integration research the plan is built on, and the
  independent critique that was folded into it.
- `docs/architecture.html` — topology and data-flow diagrams (standalone HTML, no build step).
- `docs/ci-rollout.md` — rolling gatelo out in GitHub Actions and Azure Pipelines, and the release trust chain.
- `docs/threat-model.md` — what the quality gate does and does not guarantee.
- `docs/coding-agent.md` — option: hand a filed issue to a coding agent; bots never merge.
- `docs/bundle-format-v1.md` — draft analysis bundle format. `docs/engines-lock.md` — engine lock file format.
- `api/openapi.yaml` — API contract.
- `CONTRIBUTING.md`, `GOVERNANCE.md`, `SECURITY.md`.

## License

Apache-2.0 for everything in this repository. No paid tier and no source-available directory.
