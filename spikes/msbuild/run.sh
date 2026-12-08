#!/usr/bin/env bash
# Usage: ./run.sh [extra env assignments are taken from the environment, e.g. GateloForceCompile=true GateloExtraAnalyzerDir=...]
set -u
cd "$(dirname "$0")"
export PATH="$PATH:$HOME/.dotnet"
HERE="$(pwd)"
export GateloOutDir="$HERE/out/sarif"
export CustomBeforeMicrosoftCommonProps="$HERE/inject/gatelo.before.props"
export CustomAfterMicrosoftCommonTargets="$HERE/inject/gatelo.after.targets"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
TARGET="${GATELO_CMD:-build}"

if [ "${GATELO_NOCLEAN:-}" != 1 ]; then
  rm -rf out sample/*/bin sample/*/obj
fi
mkdir -p "$GateloOutDir"

summ() {
  echo "== SARIF files =="; ls -l --time-style=+%T "$GateloOutDir" 2>/dev/null || ls -lT "$GateloOutDir"
  for f in "$GateloOutDir"/*.sarif; do
    [ -f "$f" ] || continue
    echo "-- $(basename "$f"): version=$(jq -r .version "$f") total=$(jq '[.runs[].results[]]|length' "$f") suppressed=$(jq '[.runs[].results[]|select(.suppressions)]|length' "$f")"
    jq -r '[.runs[].results[].ruleId]|group_by(.)|map("   \(.[0]) x\(length)")|.[]' "$f"
  done
}

echo "##### RUN 1: dotnet $TARGET (env-var injection)"
dotnet $TARGET ${GATELO_ARGS:-sample/Sample.sln} 2>&1 | grep -E "gatelo|repo-props|error|Warn|Error|Elapsed" | grep -v "warning CA\|warning IDE\|warning CS\|warning RCS"
summ
if [ "${GATELO_SKIP2:-}" != 1 ]; then
  echo; echo "##### RUN 2: same command, NO clean"
  sleep 1
  dotnet $TARGET ${GATELO_ARGS:-sample/Sample.sln} 2>&1 | grep -E "gatelo|repo-props|error|Warn|Error|Elapsed" | grep -v "warning CA\|warning IDE\|warning CS\|warning RCS"
  summ
fi
