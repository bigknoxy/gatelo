# Gatelo

**[Architecture and design diagrams → docs/architecture.html](docs/architecture.html)** · [Implementation plan](docs/implementation-plan.md) · [Research](docs/research/)

A free, fully open-source (Apache-2.0) alternative to SonarQube Enterprise: branch and pull request
analysis, a new-code quality gate, PR decoration and merge blocking, with GitHub and Azure DevOps
as first-class platforms. The name `gatelo` was chosen after screening GitHub, npm, PyPI and crates.io. No trademark search has been done; a trademark check is still required before anything is published.

## Status

Pre-alpha. Phase 0 (foundations) is in progress. Nothing here is usable yet; the feature table
below is filled in as phases ship, and only lists what has been built and verified.

| Feature | Status |
|---|---|
| Implementation plan and market research | Done (`docs/`) |
| `gatelo` scanner CLI | Not started |
| `gatelo-server` | Not started |
| GitHub integration | Not started |
| Azure DevOps integration | Not started |

## Quick start

There is nothing to run yet. This section will hold the `docker compose up` quick start when
Phase 0 exits.

## Documentation

- `docs/implementation-plan.md` — the approved plan: parity target, architecture, phases, risks.
- `docs/research/` — the market and integration research the plan is built on, and the
  independent critique that was folded into it.
- `docs/architecture.html` — topology and data-flow diagrams (standalone HTML, no build step).

## License

Apache-2.0 for everything in this repository. No paid tier and no source-available directory.
