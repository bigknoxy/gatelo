# Security Policy

## Supported versions

Gatelo is pre-alpha. Only the latest 0.1.x release is supported. Older releases are not. Do not use it to protect production systems yet.

| Version | Supported |
|---|---|
| latest 0.1.x | yes |
| older releases | no |

## Reporting a vulnerability

Report vulnerabilities privately through GitHub private vulnerability reporting: open the repository's Security tab and choose "Report a vulnerability", or go to https://github.com/bigknoxy/gatelo/security/advisories/new. Never open a public issue or pull request for a suspected vulnerability.

A useful report includes: affected component and commit, reproduction steps, impact, and any suggested fix. This is a volunteer project and no response time is promised.

## Scope

In scope once released: the `gatelo` scanner, `gatelo-server`, the analysis bundle ingest path (see docs/bundle-format-v1.md), release artifacts, and the engine supply chain (`engines.lock`).

The planned trust model for the quality gate is described in `docs/threat-model.md`.
