# Option: a coding agent working from a filed issue

Status: documented option. gatelo does not ship, call or configure a coding agent. This page
says how a team can put one behind `gatelo report` safely, and which controls stay with the
team. Threat rows `CA1`..`CA5` in [threat-model.md](threat-model.md) cover it.

## Where it fits

`gatelo report` files one issue or work item per finding group. `gatelo fix` covers what a
deterministic fixer (and, if enabled, the `llm` class) can verify on its own. Some findings
need more: a refactor, a design choice, a change spread over many files. For those a team may
hand the filed issue to a coding agent of its choosing (a hosted agent on GitHub or Azure
DevOps, or a self-hosted one in CI).

```mermaid
flowchart LR
  R[gatelo report] -->|files issue| I[Issue / work item]
  H[Human triager] -->|assigns or labels| I
  I -->|trigger| A[Coding agent]
  A -->|draft PR, own branch| P[Pull request]
  P --> G[gatelo gate + tests in PR build]
  G --> V[Human review and approval]
  V -->|human merges| M[main]
```

## Rules

1. **Bots never merge.** Neither gatelo nor the agent merges, approves, or sets
   auto-complete. Branch protection on the default branch requires a human approval that the
   agent's identity cannot give. This is the same rule as `gatelo fix --open-pr`.
2. **A human starts the agent.** Do not trigger on issue creation. The issue body carries
   finding text, file paths and snippets from the repo, all attacker-influenced (prompt
   injection). A triager reads the issue, then assigns or labels it.
3. **Draft PR on a new branch.** The agent pushes only its own branch and opens a draft PR.
   It never pushes to the default branch or to someone else's branch.
4. **Least privilege.** The agent's token can read the repo, write its own branches and open
   PRs. It has no admin, no secret or variable access, no pipeline edit rights, and no access
   to the tracker beyond the issue it works on.
5. **The PR build is untrusted.** The agent's PR runs the same PR pipeline as any
   contributor: `gatelo` gate, tests, and no write tokens or deployment secrets. Changes to CI
   files, `gatelo.yml` or `engines.lock` need a CODEOWNERS review.
6. **The gate decides, not the agent.** The agent's claim that a finding is fixed counts for
   nothing; the PR build re-scans. `close_missing` closes the issue only after the fix lands
   on the scanned branch with full engine coverage.
7. **Keep an audit trail.** The PR body names the agent, the issue it worked from and the
   model, and says the change is machine-generated, like the `llm` class notice.

## Checklist

- [ ] Branch protection: required human approval, required gatelo status check, no bypass for
      the agent's identity.
- [ ] CODEOWNERS on CI files, `gatelo.yml`, `engines.lock`.
- [ ] Agent trigger is a human action (assignment or a label only triagers can apply).
- [ ] Agent token scoped as in rule 4; no pipeline secrets in its environment.
- [ ] PR builds from the agent's branches get no write token.
