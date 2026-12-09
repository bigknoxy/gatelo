# Changelog

Release notes live on the [GitHub Releases page](https://github.com/bigknoxy/gatelo/releases).
Each merge to `main` that changes code is tagged automatically (see
[docs/ci-rollout.md](docs/ci-rollout.md)), and the release notes list every
commit since the previous tag.

Versioning follows [Semantic Versioning](https://semver.org/). A pull request
picks its bump with a `release:major`, `release:minor` or `release:patch` label;
without one, a merge bumps the patch number. `release:skip` merges without a
release.
