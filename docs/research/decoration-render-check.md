# Decoration render check

Date: 2026-12-09. Scope: step 13 of the decoration plan. **Only the offline half was done.** Nothing
was posted to GitHub or Azure DevOps and no Markdown renderer was run, so how either platform
renders these bodies is **unverified**.

## Method

Two hand-made SARIF files were imported with `gatelo scan --local --out --result`, and the output
was given to `gatelo decorate --dry-run --security-details show` for each platform:

- hostile: each string of `internal/decorate/testdata/hostile.txt` as a rule message, as a rule ID
  and as part of a file path (60 findings);
- big: 3000 findings, to reach the size limits.

The printed request bodies were inspected as text with `grep` and `jq`.

## Observed

| Check | GitHub | Azure DevOps |
|---|---|---|
| Largest summary or comment, big input (bytes) | 59812 (limit 60000) | 63881 (limit 64000) |
| Truncation notice, big input | `…N more findings not shown.` present | present |
| Annotations, big input | 1000, and the summary says 2000 have none | not applicable |
| `<` or unescaped `](` outside code spans (the ADO marker comment excluded) | none | none |
| U+202E, U+2066, U+200B from the input | none left | none left |
| Path with bidi characters | no annotation; the summary says 1 has none | not applicable |

Inside code spans (file paths) the input stays literal, including `<script>`, `@<GUID>`, `#12` and
`[text](url)`. This relies on the platform not processing anything inside a code span.

Annotation titles and messages are sent unescaped (for example `<script>alert(1)</script>` and
`@octocat`). This relies on GitHub showing annotations as plain text.

## Still to do by hand

Post both inputs to a private demo pull request on each platform and confirm:

1. No links, images, mentions, work item or issue references, or HTML render, in the summary and in
   annotations. Check `@<GUID>` and `#12` inside code spans on Azure DevOps in particular.
2. Tables stay intact for paths and messages containing `|` and backticks.
3. The truncation notice is visible.
4. The Azure DevOps status belongs to the iteration of the built commit and does not carry over to a
   new push, and a second run updates the one summary thread.
5. A fork pull request is skipped, and a missing permission gives the documented error.
6. Whether the Azure DevOps Server version in use accepts `api-version=7.1`.
