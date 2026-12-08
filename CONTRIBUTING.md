# Contributing to Gatelo

Gatelo is licensed under Apache-2.0. Contributions are accepted under the same license.

## Sign-off (DCO), no CLA

Every commit must carry a `Signed-off-by` line, certifying the [Developer Certificate of Origin](https://developercertificate.org/) 1.1. Add it with:

```bash
git commit -s
```

There is no Contributor License Agreement and none will be introduced. Copyright stays with each contributor; the license cannot be changed by a single owner. See GOVERNANCE.md.

## Build and test

The repository is in an early phase and some of these paths may not exist yet. When they do:

```bash
go build ./...
go test ./...
```

For the web UI, use `pnpm` inside `web/`:

```bash
cd web
pnpm install
pnpm test
pnpm build
```

Run the relevant tests before opening a pull request.

## Engines are separate processes

Gatelo runs third-party analysis engines as separate processes, listed in `engines.lock`. Rules:

- Do not link engine code into the `gatelo` or `gatelo-server` binaries.
- Do not vendor or copy GPL-licensed code (or code under any license incompatible with Apache-2.0) into this repository.
- Adding or bumping an engine means updating `engines.lock` (version, URL, SHA-256, signature) and is reviewed explicitly.
- Rule descriptions copied from a third-party engine are allowed only where that engine's license permits it. If unsure, write the description yourself.

## Documentation in the same commit

A commit that adds, removes or changes a feature, endpoint or config option updates the docs in that same commit:

- `README.md` (quick start, feature list)
- `docs/architecture.html` (diagrams, tables, footer date) when topology, routing, limits, costs or security controls change

## Rules need fixtures

Every rule contribution must include both:

- a compliant fixture (code that must not be flagged), and
- a non-compliant fixture (code that must be flagged).

A rule without both will not be merged.

## Pull requests

- Keep changes focused. Describe what changed and why.
- Add tests for behavior changes. Adapters use recorded engine output as golden tests.
- Security issues are not reported through pull requests or public issues; see SECURITY.md.
