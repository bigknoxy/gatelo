# Security Policy

## Status and supported versions

Gatelo is pre-alpha. There are no released versions and therefore no supported versions. Do not use it to protect production systems yet.

| Version | Supported |
|---|---|
| pre-alpha (no releases) | none |

## Reporting a vulnerability

Report vulnerabilities privately. Do not open a public issue or pull request for a suspected vulnerability.

> **TODO (maintainer):** No private reporting channel exists yet. Before the first public release, set up one (for example a private security advisory feature of the hosting platform, or a dedicated mailbox) and put the real instructions here. Until then, this section is a placeholder and no response time is promised.

When a channel exists, a useful report includes: affected component and commit, reproduction steps, impact, and any suggested fix.

## Scope

In scope once released: the `gatelo` scanner, `gatelo-server`, the analysis bundle ingest path (see docs/bundle-format-v1.md), release artifacts, and the engine supply chain (`engines.lock`).

The planned trust model for the quality gate is described in `docs/threat-model.md` (planned for Phase 0; it may not exist yet).
