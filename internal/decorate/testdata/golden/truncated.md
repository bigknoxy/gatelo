### Gatelo quality gate: failed

| Result | Metric | Condition | Value | Detail |
| --- | --- | --- | --- | --- |
| failed | new\_findings \(major and above\) | fails if gt 0 | 40 | new findings at major or above \(threshold 0\) |
| no\_data | new\_line\_coverage | fails if lt 80 | 0 | new line coverage\:⁠ no data |

Findings in new code: 40 (minor 40)

| Severity | Rule | Location | Message |
| --- | --- | --- | --- |
| minor | ruff F401 | `pkg/a.py`:1 | message F401 |
| minor | ruff F401 | `pkg/a.py`:2 | message F401 |
| minor | ruff F401 | `pkg/a.py`:3 | message F401 |
| minor | ruff F401 | `pkg/a.py`:4 | message F401 |
| minor | ruff F401 | `pkg/a.py`:5 | message F401 |
| minor | ruff F401 | `pkg/a.py`:6 | message F401 |
| minor | ruff F401 | `pkg/a.py`:7 | message F401 |
| minor | ruff F401 | `pkg/a.py`:8 | message F401 |
| minor | ruff F401 | `pkg/a.py`:9 | message F401 |
| minor | ruff F401 | `pkg/a.py`:10 | message F401 |
| minor | ruff F401 | `pkg/a.py`:11 | message F401 |
| minor | ruff F401 | `pkg/a.py`:12 | message F401 |
| minor | ruff F401 | `pkg/a.py`:13 | message F401 |

_…27 more findings not shown._

Posted by gatelo dev
