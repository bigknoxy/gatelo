# Spike: staticcheck 2026.2.2 and gosec 2.30.0 behaviour (plan step 2)

Raw captures from the pinned engines (go1.27.5 toolchain, darwin/arm64), run under the hermetic env
of plan D8: `env -i` plus `PATH GOROOT GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOVCS=*:off GOENV=off
GOWORK=off GOTELEMETRY=off CGO_ENABLED=0 GOFLAGS=-mod=readonly GOCACHE GOPATH GOMODCACHE HOME XDG_CACHE_HOME`
(modcache empty). Layout: `<engine>/<case>/{stdout.sarif,stderr.txt,exit.txt,gosec.sarif}`.
`ROOT` = fixture root, `HOME` = home dir (scrubbed). Fixture sources: `fixtures/<case>/*.txt`
(strip `.txt`; every fixture is module `example.com/m`, go 1.27). gosec stderr carries timestamps.

The `finding` and `nosec` fixtures had a random 24-character password literal (gosec G101 needs one with
high entropy). It is replaced by `FAKE_SECRET_PLACEHOLDER_` here and in the captures so the repository's
own secret scan stays clean; substitute any random 24-character string before re-capturing.

Commands:
- staticcheck: `staticcheck -f sarif -tests=true -show-ignored -checks all ./...` (stdout = SARIF)
- gosec: `gosec -fmt sarif -out gosec.sarif -no-fail -tests -nosec -exclude-generated=false ./...`
- Extra cases: `*-nochecksflag` (staticcheck without `-checks all`), `finding-nolintignoreflag` (staticcheck
  without `-show-ignored`/`-checks`), `nosec-withoutnosecflag` / `finding-withoutnosecflag` (gosec without
  `-nosec`), `gosec/{syntaxerr,missingdep}-fmt{text,json}` (gosec with other formats; `gosec.text`/`gosec.json`).

## Table: case x engine

| case | staticcheck exit | staticcheck result | gosec exit | gosec result |
|---|---|---|---|---|
| clean | 0 | 0 results, executionSuccessful=true | 0 | 0 results |
| finding | **0** | ST1000, SA4000, SA4017 | 0 | G101 (error), G104 (warning) |
| syntaxerr | **0** | 1 result ruleId `compile`, msg `# example.com/m\n./m.go:3:11: syntax error: unexpected {, expected )`; executionSuccessful=true; stderr empty | 0 | 0 results; stderr only `Error building the SSA representation of the package m: package m has type errors, skipping SSA analysis, no ssa result` |
| missingdep | **0** | 1 result `compile`, msg `missing go.sum entry for module providing package example.org/ext (imported by example.com/m); to add:\n\tgo get example.com/m`; stderr empty | 0 | 0 results; stderr same SSA line as syntaxerr |
| lintignore (`//lint:ignore SA4017` + conf `checks=["-all"]`) | 0 | with `-checks all`: ST1000 + SA4017 carrying `suppressions:[{kind:"inSource"}]`; without `-checks all`: 0 results | 0 | 0 results |
| confonly (conf `checks=["-SA4017"]`) | 0 | with `-checks all`: ST1000 + SA4017; without: 0 results | 0 | 0 results |
| nosec (`// #nosec G101`, `// #nosec G104`) | 0 | ST1000 | 0 | G101 + G104 still reported (with `-nosec`); with no `-nosec` flag: 0 results |
| buildtag (pkg `ign` only file `//go:build ignore`, pkg `ok`) | 0 | ST1000 (for ok); nothing about `ign`; stderr empty | 0 | 0 results; stderr only `Import directory: ROOT/buildtag/ign` with no `Checking package` for it |
| cgo (`import "C"`, CGO_ENABLED=0) | 0 | 0 results; stderr `warning: "./..." matched no packages` | 0 | 0 results; no error; file silently not checked |

## Answers

**Q1. Does `-checks all` override `staticcheck.conf`?** Yes. confonly: conf disables SA4017; without the
flag 0 results, with `-checks all` SA4017 reported. lintignore: conf `-all` gives 0 results without
the flag, results with it. So the tree cannot switch checks off while `-checks all` is passed.

**Q2. Does `-show-ignored` report `//lint:ignore`d findings?** Yes. The SA4017 hit under
`//lint:ignore SA4017` appears in `lintignore/stdout.sarif` with `"suppressions":[{"kind":"inSource"}]`.
Non-suppressed results have `"suppressions":[]`. The adapter MUST NOT drop results just because
`suppressions` is present, and should count them as findings (that is the point of the flag).
(Note: `-show-ignored` is a SARIF/formatter-level flag; the finding is emitted, marked suppressed.)

**Q3. Exit code on compile error vs findings (sarif)?** Plan D6 assumption is WRONG for `-f sarif`: exit is
**0** for clean, for findings, AND for compile errors. Compile errors appear only as a result with
ruleId `compile` (no level; `executionSuccessful` stays true; no toolExecutionNotifications). With
`-f text` and `-f json` the same findings/compile cases exit 1 (checked). So with SARIF, exit code
carries no signal: Validate must scan results for ruleId `compile` (and treat non-zero exit as
error as usual). Do not rely on exit 1 = findings.

**Q4. gosec load errors.** Exact stderr, for both syntax error and missing dep (ONLY this line; no
"Golang errors" text in SARIF mode):
`[gosec] <date> <time> Error building the SSA representation of the package m: package m has type errors, skipping SSA analysis, no ssa result`
(`m` = package name). Exit 0 (with -no-fail). The SARIF carries NO trace of it: `results: []`, no
`invocations`, no toolExecutionNotifications. The "Golang errors in file: [...]" text lives only in
`-fmt text` (`Golang errors in file: [<path>]:` then `> [line L : column C] - msg`) and in `-fmt json`
(`"Golang errors": {"<abs path>": [{"line","column","error"}]}`); see `gosec/*-fmt{text,json}/`. So
plan D7(b) (toolExecutionNotifications) does not hold; only layer (a), a stderr check on `Error building
the SSA representation`, works with SARIF. A missing-dep run also shows JSON error `could not import
example.org/ext (invalid package name: "")`. Alternative worth deciding: run gosec a second time with
`-fmt json` (or json + sarif) and fail on a non-empty `Golang errors` object, which is a stable
structured signal; or accept the stderr substring `Error building the SSA representation`
(unstable text). Note: SSA error lines also reflect only analyzers needing SSA; a package with errors
is still skipped from rule results, so treat any such line as load failure (fail closed).

**Q5. Does `#nosec` get ignored with `-nosec`?** Yes (confusingly named): with `-nosec` both
`// #nosec G101` and `// #nosec G104` findings are reported (G101 error + G104 warning).
Without the flag (`nosec-withoutnosecflag`) both are suppressed (0 results, no suppression marker).
`-nosec` is required.

**Q6. Build-tag-only package (R8) and missing-dep exact strings.**
- Build-tag-only: neither engine prints "build constraints exclude all Go files". staticcheck: empty
  stderr, exit 0, no result for that package. gosec: stderr shows `Import directory: ROOT/buildtag/ign`
  and no `Checking package`, exit 0. So R8's whitelist is unneeded for these invocations, but harmless.
  (cgo with CGO_ENABLED=0 behaves similarly: staticcheck `warning: "./..." matched no packages`,
  gosec silent.) A tree where ALL packages are excluded would yield 0 results and empty analysis: the
  inventory-vs-analysed coverage must catch that.
- Missing dep: staticcheck result `compile` message
  `missing go.sum entry for module providing package example.org/ext (imported by example.com/m); to add:\n\tgo get example.com/m`
  (it is the go list error under `-mod=readonly`, GOPROXY=off); gosec: the SSA stderr line above only.

**Q7. Is `-checks all` too noisy on clean?** On the well-formed `clean` fixture (package comment, doc
comments): 0 findings. It adds style/non-default checks: e.g. ST1000 (missing package comment) fires
on every fixture lacking one (finding, confonly, lintignore, nosec, buildtag/ok). On real code expect many
ST1000/ST1003/ST1016/ST1020-22 etc. style hits (all of ST1xxx are non-default). Product decision (R3): `all`
is noisy for style; consider `-checks SA*,S*` + maybe ST later. Needs `-checks` regardless, since flag
precedence over conf holds (Q1). Not measured on a large real repo (modcache offline).

**Q8. Writes outside GOCACHE/GOPATH/HOME/XDG?** No. mtimes of `~/Library/Caches/staticcheck`,
`~/Library/Caches/go-build`, `~/.cache`, `~/go` unchanged before/after the whole run (staticcheck cache
went to `$HOME/Library/Caches/staticcheck` under the scratch HOME since `os.UserCacheDir` uses HOME on
darwin; `XDG_CACHE_HOME` is ignored on darwin but honoured on linux). gosec has no cache dir
(`~/Library/Caches/gosec` doesn't exist).

## Other facts the adapters need
- staticcheck SARIF: top-level keys `tool, results, invocations`; `invocations[].executionSuccessful`
  was true in EVERY case including compile errors (not a usable failure signal); no `toolExecutionNotifications`.
  Result `kind:"fail"`, no `level`, URIs relative with `uriBaseId:"%SRCROOT%"`. SARIF is ~144 KB even when
  empty (rule catalogue of 149 rules).
- gosec SARIF: `level` error/warning, uris relative, empty clean SARIF ~1 KB, taxonomies CWE.
- Early run (not kept): a `//lint:ignore` naming a check that did not fire produced a result with ruleId `staticcheck`
  (probably the unmatched-directive report). Treat as a normal finding unless proven otherwise; not re-captured.
