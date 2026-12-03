# MSBuild injection spike (Roslyn analyzers + per-project SARIF)

Machine: macOS arm64, .NET SDK 10.0.202 (only the net10.0 runtime installed). All claims below were run unless tagged
**not tested**. Sample projects: `Lib` (multi-targets `net8.0;net10.0`; the net8.0 targeting pack restored fine from
nuget.org, so no netstandard2.0 fallback), `App` (net10.0, references Lib), `sample/Directory.Build.props` (repo's own:
`Nullable=enable`, `RepoMarker`, and a target that prints them).
Note: `dotnet new sln` on SDK 10 creates `.slnx` by default; sample uses `--format sln` so `Sample.sln` exists.

## Verification status
Run twice: once by the author of the spike, then findings 1, 2, 3 (stale SARIF on the second build, approach B), 4 and the
result counts in 5 were re-run independently on 2026-12-02 with `run.sh` and matched. Findings 3 (approach A, the
`dotnet test` `MSB1001` claim), 6, 7, 8, 9 and 10 were observed once only and have not been re-run.

## Files
- `inject/gatelo.before.props`  (hook `CustomBeforeMicrosoftCommonProps`): analyzer switches (`EnableNETAnalyzers`, `AnalysisLevel=latest`, `AnalysisMode=All`, `RunAnalyzers*`, `EnforceCodeStyleInBuild`, `CodeAnalysisTreatWarningsAsErrors=false`). Imported BEFORE the project body, so repo values can override; use `Condition="'$(X)'==''"` for soft defaults.
- `inject/gatelo.after.targets` (hook `CustomAfterMicrosoftCommonTargets`): `ErrorLog`, optional `<Analyzer Include>`, `GateloForceCompile` target. Imported AFTER the project body / Directory.Build.props, so these win.
- `run.sh`: env-var-only run, then a second run without cleaning, then SARIF summary. Knobs (env): `GATELO_NOCLEAN=1`, `GATELO_SKIP2=1`, `GATELO_CMD=msbuild`, `GATELO_ARGS=...`, `GateloForceCompile=true`, `GateloExtraAnalyzerDir=...`, `GateloDisableTwae=true`, `GateloNoSharedCompilation=true`.
- `packages/` (gitignored): `roslynator.analyzers` 4.12.9 nupkg downloaded from nuget.org and unzipped.

## Findings

**1. Env vars honoured? (observed)** Yes. With `CustomBeforeMicrosoftCommonProps=.../gatelo.before.props`,
`CustomAfterMicrosoftCommonTargets=.../gatelo.after.targets`, `GateloOutDir=...` exported, plain `dotnet build sample/Sample.sln`
produced `27 Warning(s) 0 Error(s)` and SARIF files; without injection the same build had `2 Warning(s)`.
Right hook: props file for defaults that a repo may override (analyzer switches); targets file for anything that must win
over the repo (`ErrorLog`, `Analyzer` items, targets). `ErrorLog` can't be built from `$(TargetFramework)` in the props
file for single-TFM projects (the project body hasn't set it yet), so it lives in the targets file. Repo's own
Directory.Build.props still applied (observed): `[repo-props] RepoMarker=repo-own-props-applied Nullable=enable [Lib/net8.0]` printed for all three project/TFM builds in injected runs.

**2. One SARIF per project x TFM (observed)**: `App__net10.0.sarif`, `Lib__net10.0.sarif`, `Lib__net8.0.sarif`. Outer
multi-target build produces nothing (ErrorLog only set when `TargetFramework` is non-empty). Files are ~480 KB each
(full rule metadata).

**3. Incremental behaviour (observed)**
- Second identical `dotnet build` with no clean: `0 Warning(s)`, 0.45s, SARIF **left stale** (identical mtimes 15:39:38). If `out/sarif` is deleted but `obj/` is intact: SARIF **missing** (0 files).
- Plain (un-injected) build first, then injected build without clean: compiler only re-ran for Lib/net8.0; only `Lib__net8.0.sarif` appeared, the other two **missing**. Injection alone does not reliably trigger recompilation.
- Approach A `dotnet build --no-incremental`: all 3 SARIF rewritten (mtime 15:39:52), 27 warnings. Works.
- Approach B `GateloForceCompile=true` (target in gatelo.after.targets deletes `@(IntermediateAssembly)` in obj/ before `CoreCompile`, touching no repo source): all 3 rewritten, 27 warnings. Works, and is env-var only (no CLI flag), and works for `dotnet test` where `--no-incremental` is unsupported (`MSB1001 Unknown switch` observed).
- Recommended: B (or A for `dotnet build`). Also pre-delete the SARIF out dir.

**4. SARIF 2.1.0 (observed)**: `version: "2.1.0"`, `$schema: "http://json.schemastore.org/sarif-2.1.0"`, one run, tool driver
`Microsoft (R) Visual C# Compiler`. Example:
`{"ruleId":"CA2211","level":"warning","message":{"text":"Non-constant fields should not be visible"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"file:///<repo>/spikes/msbuild/sample/Lib/Class1.cs"},"region":{"startLine":9,"startColumn":23,"endLine":9,"endColumn":30}}}]}`
URIs are absolute `file:///` (not repo-relative). Per file: CA1031 x2, CA1305 x4, CA1716, CA1822 x5, CA1823, CA2211, CS0169 (Lib); CA1305 (App). IDE0051 did not appear (IDE rules need editorconfig severities); CA1823 and CS0169 covered the unused field.

**5. Suppressed diagnostics (observed)**: present, with `suppressions`. Pragma: `"suppressions":[{"kind":"inSource","properties":{"suppressionType":"Pragma Directive"}}]` (CA1305, line 20). SuppressMessage: `{"kind":"inSource","justification":"spike","properties":{"suppressionType":"SuppressMessageAttribute"}}` (CA1031, line 27). Consumers must filter on `suppressions`; the 15 results per Lib file include 2 suppressed.

**6. Project already sets `ErrorLog` (observed)**: temporarily set in Lib.csproj (reverted). With injection the injected path wins (`original ErrorLog=...own.sarif` printed, `own.sarif` NOT written); without injection `sample/Lib/own.sarif` was written. So injection silently replaces the repo's own ErrorLog (single path; the Csc task takes one). The target records the original in `GateloOriginalErrorLog`.

**7. `dotnet msbuild` / `dotnet test` (observed)**: `dotnet msbuild sample/Sample.sln -restore -t:Rebuild` produced all 3 SARIF. `dotnet test sample/Sample.sln` with `GateloForceCompile=true` ran injection and wrote only `Lib__net10.0.sarif`, `Lib__net8.0.sarif` (App not built in that run; sample has no real test project, so a genuine test-project run is **not tested**).

**8. TreatWarningsAsErrors (observed)**: policy chosen: leave the repo's TWAE semantics, but stop injected CA analyzers from failing the build via `CodeAnalysisTreatWarningsAsErrors=false`. With repo `TreatWarningsAsErrors=true` in Lib.csproj (temporary, reverted): un-injected build `2 Error(s)` (CS0169, the repo's own compiler warning); injected with only CA-protection: still 2 CS0169 errors but all CA results stayed `level: warning` (CS0169 in SARIF `level: error`). With `GateloDisableTwae=true` (sets TWAE=false in targets): `27 Warning(s) 0 Error(s)`, all warnings. A scanner that wants complete results on a TWAE repo should use `GateloDisableTwae=true`. Third-party (Roslynator RCS*) analyzers under TWAE: **not tested** (CodeAnalysisTreatWarningsAsErrors may not cover them).

**9. Third-party analyzer (observed)**: `GateloExtraAnalyzerDir=packages/roslynator/analyzers/dotnet/roslyn4.7/cs` (Roslynator.Analyzers 4.12.9) with force: 31 warnings, SARIF gained RCS1075 x2, RCS1169, RCS1213 (19 results). Driver name stays the compiler; analyzers don't appear as separate runs.

**10. Shared compilation (observed)**: after `dotnet build-server shutdown`, a build starts `VBCSCompiler` (1 process left running). SARIF produced identically with warm server (3 files) and with `GateloNoSharedCompilation=true` (3 files, 0 VBCSCompiler, same result counts 15/15/1). No effect on output seen. Always `dotnet build-server shutdown` after.

## Not tested
Old-style (non-SDK) csproj; `msbuild.exe`/Visual Studio on Windows; Windows path quoting/backslashes in `ErrorLog` and env vars (note: ErrorLog uses forward slashes after `$(GateloOutDir)`); paths with spaces; real xunit test project; repo that already defines `CustomBefore/AfterMicrosoftCommon*` itself (we'd overwrite it; chaining untested); .NET Framework / VB projects; Directory.Build.targets interaction.
