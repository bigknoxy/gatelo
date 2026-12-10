### Gatelo quality gate: passed

| Result | Metric | Condition | Value | Detail |
| --- | --- | --- | --- | --- |
| ok | new\_findings \(major and above\) | fails if gt 0 | 1 | new findings at major or above \(threshold 0\) |
| no\_data | new\_line\_coverage | fails if lt 80 | 0 | new line coverage\:⁠ no data |

Findings in new code: 1 (minor 1)

| Severity | Rule | Location | Message |
| --- | --- | --- | --- |
| minor | ruff F401 | `pkg/a.py`:3 | message F401 |

Posted by gatelo dev
