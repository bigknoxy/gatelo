# Gatelo

**[Architecture and design diagrams → docs/architecture.html](docs/architecture.html)** · [Implementation plan](docs/implementation-plan.md) · [Research](docs/research/)

A free, fully open-source (Apache-2.0) alternative to SonarQube Enterprise: branch and pull request
analysis, a new-code quality gate, PR decoration and merge blocking, with GitHub and Azure DevOps
as first-class platforms. The name `gatelo` was chosen after screening GitHub, npm, PyPI and crates.io. No trademark search has been done; a trademark check is still required before anything is published.

## Status

Pre-alpha. Phase 0 (foundations) is in progress. The skeleton runs, but it does not analyse code
yet. The table lists only what has been built and verified.

| Feature | Status |
|---|---|
| Implementation plan and market research | Done (`docs/`) |
| `gatelo-server`: health, readiness and version endpoints, embedded UI shell, security headers (CSP, no inline script or style) | Built |
| PostgreSQL schema (migration `0001_init`: 29 tables, 48 partitions; applied on start) | Built |
| Job queue library (leases, heartbeat, fencing token, backoff) | Built; no worker loop yet |
| `gatelo` CLI: `gatelo version`, `gatelo scan --local` | Built. `gatelo scan --local` imports SARIF and coverage files that other tools produced; it does not run any engine and does not upload to a server |
| Engine manager (`engines.lock`, SHA-256 verification, private locked cache, safe extraction) | Built as a library; no engines listed yet; no signature verification |
| Tree-sitter spike (`spikes/treesitter/`) | Done: pure-Go runtime chosen, behind an interface |
| Issue-tracking matcher (`internal/server/tracking`) | Prototype: a pure library with unit tests and a replay on real git history (`spikes/tracking/`); not connected to the server |
| MSBuild analyzer injection spike (`spikes/msbuild/`) | Done on macOS with the .NET SDK; not tested on Windows or with `msbuild.exe` |
| Scanner libraries (`internal/scanner/`): finding model, SARIF 2.1.0 import and export, changed-line (new code) set from `git diff`, coverage import (LCOV, Cobertura, OpenCover, Go cover), `gatelo.yml` parsing, local quality gate, cross-engine deduplication | Built with unit and fuzz tests; called by `gatelo scan --local`. SARIF and coverage test fixtures are hand-written, not captured engine output. Deduplication merges findings from different engines when they share a canonical rule ID; the rule map and engine precedence come from the `dedup:` section of `gatelo.yml`. No built-in rule map ships yet |
| Engine adapters, server upload from `gatelo scan`, ingest | Not started |
| GitHub integration | Not started |
| Azure DevOps integration | Not started |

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
| `--coverage FILE` | LCOV, Cobertura, OpenCover or Go cover input; repeatable. |
| `--base REF` | Git ref to diff against (merge base). Without it, every finding counts as new code, and coverage on new code has no data, so a new-line coverage condition is reported as `NO DATA` and does not fail the gate. |
| `--out FILE` | Write the merged, deduplicated findings as SARIF 2.1.0. |
| `--root DIR` | Directory to analyse; default is the current directory. It can be a subdirectory of the git repository. Paths in SARIF and coverage files, and relative `--config`, `--sarif`, `--coverage` and `--out` paths, are relative to it. |

Exit codes: `0` gate passed, `1` gate failed, `2` usage or input error. The local gate is
advisory: a pull request author can change `gatelo.yml`, so it is not a tamper-resistant gate. With
neither `--sarif` nor `--coverage` the command reports that there is nothing to analyse and exits
`2`. With coverage but no SARIF it prints a warning and still evaluates the gate.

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

### Security

The server sends a strict `Content-Security-Policy`, `X-Content-Type-Options: nosniff`,
`X-Frame-Options: DENY` and `Referrer-Policy: no-referrer`, accepts only `GET` and `HEAD`, and runs
as a non-root user in the container. There is no authentication yet, because there is no data API
yet. See [SECURITY.md](SECURITY.md) and [docs/threat-model.md](docs/threat-model.md).

### Configuration

| Variable | Default | Meaning |
|---|---|---|
| `GATELO_DATABASE_URL` | none, required | PostgreSQL connection URL. The server exits if it is not set. |
| `GATELO_LISTEN` | `:8080` | Listen address. |

### Development

Needs Go 1.26, Node 24 and pnpm 12.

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
- `docs/threat-model.md` — what the quality gate does and does not guarantee.
- `docs/bundle-format-v1.md` — draft analysis bundle format. `docs/engines-lock.md` — engine lock file format.
- `api/openapi.yaml` — API contract.
- `CONTRIBUTING.md`, `GOVERNANCE.md`, `SECURITY.md`.

## License

Apache-2.0 for everything in this repository. No paid tier and no source-available directory.
