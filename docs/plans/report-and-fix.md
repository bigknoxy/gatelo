# Plan: issue filing (`gatelo report`) and autofix (`gatelo fix`)

Status: phase 1 done (issues #2-#15 closed). Phase 2: #16 (per-engine completeness, close/reopen) done. #17 (`gatelo fix`, deterministic ruff and npm-audit fixers, worktree, path guard, verify) done. #18 (`gatelo fix --open-pr`, draft PRs on GitHub and ADO) done. #19 (opt-in LLM patch fallback, `fix.llm`, class `llm`) done. #20 (coding agent from a filed issue, [docs/coding-agent.md](../coding-agent.md)) done.
its phase, dependencies and acceptance checks. An agent picking this up should read this file, then the open issues.

## Decisions taken

- LLM endpoint: an OpenAI-compatible chat completions endpoint (Azure AI Foundry / Azure OpenAI
  first). No other provider is in scope. Endpoint, model and key come from configuration and
  environment, never hard-coded.
- Order: issue filing first, then deterministic fixers, then the LLM fallback.
- Bots never merge, approve or set auto-complete. Every fix is a draft pull request that a human
  reviews under the target repository's branch policy.

## Feature A: `gatelo report`

A subcommand separate from `scan`. `scan` keeps no network code. `report` reads SARIF (gatelo's
merged output, optionally other tools' SARIF such as Trivy) and creates, updates, closes or
reopens tracker items.

```
gatelo report --sarif gatelo.sarif [--sarif other.sarif ...] --tracker github|ado
              [--config gatelo.yml] [--dry-run] [--max-new N]
```

- Exit 0 on success, 2 on error. Never changes the gate result.
- Dry run unless `tracker.enabled: true`; dry run prints the planned actions as JSON.
- Refuses to run for pull request builds (the PR controls the config). The CI templates pass the
  trusted build reason; `report` also checks `BUILD_REASON` / `GITHUB_EVENT_NAME` itself.

Config (`gatelo.yml`):

```yaml
tracker:
  enabled: false
  kind: ado              # ado | github
  branches: [main]
  group_by: root_cause   # root_cause | finding
  max_new_per_run: 10
  max_open: 50
  close_missing: false   # closes only when the engine ran completely
  max_close_per_run: 10
  exclude_engines: []
  ado: { area_path: "", work_item_type: Bug, tags: [gatelo] }
  github: { labels: [gatelo] }
```

Keys and grouping:

- Each item carries `gatelo-key:<sha256>` (ADO tag plus hidden marker; GitHub hidden body marker
  plus label search).
- Per finding: a pure hash of engine, canonical rule, path and partial fingerprint, falling back to
  line hash then block hash (reusing `tracking.LineHash`/`BlockHash`). `tracking.Match` keys are
  stateful and cannot be reused. Foreign SARIF uses `tool.driver.name` as the engine and
  rule + logical location (package@version) when the file is not in the checkout.
- Only items created by the bot identity are trusted; others carrying a marker are ignored.
- Rendered text escapes markdown, HTML and @mentions, strips control characters and is capped.
- Root cause: dependency CVEs by ecosystem + package + fixed version; style rules by rule ID with a
  count and top locations; secrets by file, never including secret text.

Lifecycle (`close_missing` is off by default and uses the per-engine completeness in the SARIF):
create; update count and last-seen run; close only when the producing engine ran
completely; reopen when a closed key returns. Over `max_new_per_run`, the rest go into one
summary item. Back off on HTTP 429 / `Retry-After`, cap total API calls.

HTTP: host allowlist, auth dropped on cross-host redirect, timeouts, response size cap, token
redaction. Partial failure exits 2 after reporting applied actions; the next run converges.

The PR-build check via environment is defence in depth; the real control is the CI condition plus
token scope.

Auth: GitHub `issues: write` only. ADO `System.AccessToken`, build service granted work item edit
on one area path. Tokens from environment only.

Code layout: `internal/tracker` (interface, key, pure `plan` diff of desired vs existing),
`internal/tracker/github`, `internal/tracker/ado`, `internal/scanner/reportcmd`; wire in
`cmd/gatelo/main.go`; config schema in `internal/scanner/config`; optional steps in `action.yml`
and `deploy/azure-pipelines/gatelo-scan.yml`.

## Feature B: `gatelo fix`

```
gatelo fix --sarif gatelo.sarif --classes ruff,npm-audit [--llm] [--dry-run] [--open-pr]
```

Loop per fix class: clean worktree; apply fixer (or LLM patch limited to the finding's files);
re-run the same pinned engines and the configured test command; open a draft PR only if the
target finding is gone, nothing new appears, tests pass and the diff is within limits.

- Deterministic fixers first (ruff `--fix`, npm audit fix).
- LLM fallback: OpenAI-compatible endpoint; output parsed as a unified diff only; no tools.
  Never sends gitleaks findings; file content is redacted before sending. Patches may not touch
  CI files, gatelo config, `engines.lock` or lockfiles outside the fix class.
- PR body records finding keys, engine versions, endpoint host, model, prompt template hash,
  token counts and gatelo version.
- GitHub PRs opened with `GITHUB_TOKEN` do not trigger workflows; document a GitHub App token or
  `workflow_dispatch`. ADO PRs: build service needs Contribute and Create branch; `isDraft`, no
  auto-complete.

## Phases

1. `report` for GitHub and ADO: keys, grouping, plan, caps, dry run, CI wiring, docs.
2. Close/reopen lifecycle tied to engine completeness.
3. `fix` with deterministic fixers and the verify loop; draft PRs on both platforms.
4. LLM fallback over an OpenAI-compatible endpoint: redaction, path guard, cost caps, audit body.
5. Document the option of a coding agent working from a filed issue.

## Tests

Pure golden tests for `plan`; key stability under line moves; `httptest` fakes for ADO (WIQL,
work item PATCH) and GitHub (issues, search) including 429, pagination and auth failures; a fake
LLM returning canned and malicious diffs; a test that no secret content reaches the LLM. No live
API calls in CI.
