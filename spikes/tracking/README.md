# Issue-tracking replay spike

## Purpose

Validate the issue-tracking matcher (`internal/server/tracking`, plan section 4.4 item 1)
against real git history: do issue keys stay stable across commits, renames and moved code,
or does the matcher "churn" (close an issue and open an equivalent one in the same commit)?

## How to run

    go run ./spikes/tracking -repo <path> [-max N] [-glob '*.go']

`-max N` replays the newest N first-parent commits (default: all). `-glob` is matched against
file base names. The tool is read-only: it runs `git -C <repo>` with `rev-list`, `ls-tree`,
`cat-file --batch` and `diff --name-status -M` only. Output is a JSON summary on stdout.

## Algorithm summary

For each first-parent commit, oldest to newest: read matching files, run a deterministic toy
analyser (`TODO`/`FIXME` -> `toy:todo`; line over 120 chars -> `toy:longline`; `panic(` ->
`toy:panic`), compute `LineHash`/`BlockHash`, take renames from `git diff -M` against the
previous commit, and call `tracking.Match`, carrying the resulting issues forward. Paths that
vanish without a rename are passed as deleted. Matcher passes: fingerprint, exact (same file,
line hash, message), line hash, block hash (moved code, any file); closing is scoped to
analysed files of engines that completed.

Self-checks in the output:

- `open_equals_findings_every_commit`: non-fixed issues equal findings at every commit.
- `churn`: commits where an issue closed and a new issue with the same rule and line hash
  opened in the same commit (likely tracking misses), with up to 20 `churn_examples`.

## Results

Run on 2026-12-02 against a clone of the public `spf13/cobra` repository (HEAD `adbc881`,
950 first-parent commits, `-glob '*.go'`, all commits replayed, about 49 s wall time):

| Measure | Value |
|---|---|
| Findings at HEAD / open issues at HEAD | 70 / 70 |
| Outcomes: matched / kept / new / closed / reopened | 27387 / 36346 / 155 / 89 / 4 |
| Matches by pass: exact / block / linehash / fingerprint | 27386 / 5 / 0 / 0 |
| Close reasons: fixed / file_deleted | 84 / 5 |
| `open_equals_findings_every_commit` | true |
| `churn` | 0 |

The clone's working tree was unchanged after the run (`git status` clean).

### What this does and does not show

- It shows that keys stay stable over a long real history for line-based rules, that the
  block pass fires on real moved code, and that closed issues reopen with their key.
- The toy rules give every finding of a rule the same message, so the `linehash` pass
  (same line, changed message) cannot fire here. The toy analyser emits no fingerprints, so
  the `fingerprint` pass is not exercised either. Both are covered only by unit tests.
- The engine always succeeds and analyses every file in the replay, so the scoped-closing
  paths (`engine_missing`, `engine_failed`, `file_not_analysed`, `rule_removed`,
  `engine_changed`) are covered only by unit tests.
- Both self-checks are weak evidence. `open_equals_findings_every_commit` is true by
  construction: every finding becomes exactly one non-fixed issue, and every unmatched
  previous issue is closed because the replay analyses every file. `churn` compares rule
  and line hash, which the exact pass already matches inside one file, so it can be
  non-zero only when equivalent code moves between files without git reporting a rename.
- A review of the first matcher version found defects this replay did not show (triage
  status lost on close and reopen, a fixed issue taking a match from an open one, wrong
  pairing of identical lines after a shift, order-dependent results). They are fixed and
  covered by `internal/server/tracking/regression_test.go`. The replay was run again on the
  fixed matcher and gave the same numbers as the table above.
- Real engines (Phase 1) must be replayed before the matcher is trusted for Phase 2a.

## Open items for Phase 2a

- `Issue.ClosedFrom` (the status an issue had before it was closed) has no column in the
  `issues` table yet. The ingest worker needs a migration that adds it, or triage is lost
  when a closed issue reopens.
- Hash version 1 has two known limits, listed at `HashVersion` in
  `internal/server/tracking/hash.go`.
