### Gatelo quality gate: failed

| Result | Metric | Condition | Value | Detail |
| --- | --- | --- | --- | --- |
| failed | new\_findings \(major and above\) | fails if gt 0 | 4 | new findings at major or above \(threshold 0\) |
| no\_data | new\_line\_coverage | fails if lt 80 | 0 | new line coverage\:⁠ no data |

Findings in new code: 4 (blocker 1, critical 1, major 1, minor 1)

Findings without an annotation (invalid file path): 2

Security findings withheld: 1 (blocker 1)
Security finding details withheld; see the CI log or SARIF artifact.

| Severity | Rule | Location | Message |
| --- | --- | --- | --- |
| critical | ruff E999 | `pkg/b.py` | message E999 |
| major | gosec G401 | `crypto/hash.go`:12 | message G401 |
| minor | ruff F401 | `pkg/a.py`:3 | message F401 |

Posted by gatelo dev
