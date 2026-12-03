# Analysis Bundle Format v1

**Status: DRAFT. No implementation exists yet.** Everything below is a proposal derived from `docs/implementation-plan.md` (sections 4.1, 4.4, 4.7, 4.8, 4.9). Names, field sets and limits can change until the first implementation ships. Items needing a decision are listed under "Open questions".

## 1. Purpose

The analysis bundle is the single artifact produced by `gatelo scan` and consumed by `gatelo-server` ingest. Analysis runs in CI; the server never executes user code. The bundle carries results and metadata only.

The bundle is **untrusted input**. Every identifier and claim inside it is a claim, never a fact (section 9).

## 2. Container

- A tar archive (POSIX ustar or pax), compressed with zstd. Conventional file name: `analysis.qbundle.tar.zst`.
- Entries are regular files and directories only. Symlinks, hard links, devices and FIFOs are invalid.
- All paths are relative, use `/`, are UTF-8, and contain no `..`, no empty or `.` segments, and no leading `/`.
- JSON files are UTF-8 without BOM. Unless stated otherwise, large record sets use JSON Lines (`.jsonl`: one JSON object per line, `\n` separated).

## 3. File layout

```
manifest.json                  required
engines/<engine-id>.json       one per engine run; required (at least one) unless manifest.engines_run is empty
findings/<engine-id>.jsonl     one per engine record; required for each engine whose status is success or partial
measures.json                  required
files.jsonl                    required   per-file metrics and line hashes
coverage.json                  optional   present only if coverage was imported
tests.json                     optional   test results summary
sbom.cdx.json                  optional   SBOM slot (CycloneDX JSON)
duplications.jsonl             optional
source/<repo-relative-path>    optional   full-source upload (see open questions)
```

`<engine-id>` matches `[a-z0-9][a-z0-9._-]{0,63}`. Any other top-level entry name is rejected (section 8).

The set of file names in `engines/` and `findings/` is cross-checked against `manifest.engines_run`.

## 4. manifest.json

Field type notation: `string`, `int`, `bool`, `object`, `array<T>`. R = required, O = optional.

| Field | Type | R/O | Description |
|---|---|---|---|
| `format_version` | string | R | Bundle format version, `"1.<minor>"` (e.g. `"1.0"`). |
| `scanner.version` | string | R | Semantic version of the `gatelo` scanner that produced the bundle. |
| `scanner.commit` | string | O | Scanner build commit. |
| `created_at` | string | R | RFC 3339 UTC timestamp. Claim only. |
| `engines_lock_sha256` | string | R | Lowercase hex SHA-256 of the `engines.lock` used. |
| `profile.key` | string | R | Quality profile key used by the scanner (claim; the server uses its own configured profile). |
| `profile.sha256` | string | R | Hash of the effective profile used. |
| `scm.host_kind` | string | R | `github` or `azure_devops`. Reserved for more kinds. |
| `scm.host_url` | string | R | Base URL of the SCM instance (claim). |
| `scm.repository_id` | string | R | Platform's immutable repository ID (not the name). Claim. |
| `scm.repository_name` | string | O | Display name at scan time. Informational only. |
| `ci.host_kind` | string | R | `github_actions`, `azure_pipelines`, `local`, or `other`. Separate from `scm`; they can differ. |
| `ci.host_url` | string | O | Base URL of the CI instance. |
| `ci.run_id` | string | O | CI run/build ID. Claim; the server cross-checks it against the platform. |
| `ci.workflow_ref` | string | O | Workflow/pipeline reference. Claim. |
| `ci.pipeline_changed_by_pr` | bool | O | Scanner's observation only; the server records its own determination. |
| `branch.name` | string | R | Branch being analysed (for PRs, the source branch name). |
| `branch.is_default` | bool | O | Claim. |
| `pull_request.id` | string | O | PR ID/number. Claim; the server resolves the PR from the head SHA itself. |
| `pull_request.target_branch` | string | O | Claim. |
| `scm.head_sha` | string | R | Commit that checks and comments attach to. |
| `scm.merge_sha` | string | O | PR merge commit that was actually checked out and analysed, when it differs from head. If absent, the analysed tree is `head_sha`. |
| `scm.base_sha` | string | O | Merge-base commit used for the new-code computation. |
| `scm.tree_analysed` | string | R | `head` or `merge`: which commit's tree was analysed. |
| `new_code.kind` | string | R | `previous_version`, `days`, `reference_branch`, `analysis`, or `merge_base` (PRs always use `merge_base`). |
| `new_code.value` | string or int | O | Parameter of the definition (N days, branch name, version, analysis ID). |
| `new_code.changed_lines_basis` | string | R | Commit the changed-line set was computed against. |
| `project.key` | string | O | Project key within the repository (monorepos have several projects per repository). |
| `project.path_scope` | string | O | Repo-relative path prefix for the project. |
| `engines_run` | array<string> | R | Engine IDs, matching `engines/*.json`. |
| `limits_declared.files` | int | O | Number of entries in `files.jsonl`, for cross-checking. |
| `sarif_origin` | bool | O | `true` if all findings came from imported SARIF without a native adapter. |

Unknown fields inside `manifest.json` are ignored by readers of the same major version but must be preserved when re-serialized by tools; the server stores none of them as trusted data.

## 5. Per-engine records: engines/<engine-id>.json

| Field | Type | R/O | Description |
|---|---|---|---|
| `engine_id` | string | R | Must equal the file name stem. |
| `status` | string | R | `success`, `failed`, `timeout`, or `partial`. |
| `version` | string | R | Engine version actually executed. |
| `lock_entry_sha256` | string | R | SHA-256 recorded for the engine in `engines.lock`. |
| `ruleset_sha256` | string | R | Hash of the rule set/config given to the engine. |
| `started_at` / `finished_at` | string | R | RFC 3339 UTC. |
| `exit_code` | int | O | Engine process exit code. |
| `error` | string | O | Short, redacted failure description. Max 4 KiB. |
| `analysed_files` | array<string> | R | Repo-relative paths the engine analysed. For `success` this is the full set it covered; for `partial` it is only the files it finished; for `failed`/`timeout` it may be empty. |
| `analysed_files_ref` | string | O | Alternative to inline `analysed_files`: name of a file `engines/<engine-id>.files.txt` (one path per line) for large sets. Exactly one of `analysed_files` or `analysed_files_ref` is present. |
| `rules_active` | array<string> | R | Engine rule IDs that were enabled. |

Server semantics (from plan 4.4): an old issue is closed only if its engine record is `success`, its rule is still active, and its file is in `analysed_files`. `failed`, `timeout` and `partial` records must never cause mass closure. The server enforces this itself; the bundle only supplies the claims.

(Adding `engines/<engine-id>.files.txt` to the layout is a draft detail; if `analysed_files_ref` is kept, it becomes a permitted entry. See open questions.)

## 6. Findings: findings/<engine-id>.jsonl

One JSON object per line.

| Field | Type | R/O | Description |
|---|---|---|---|
| `canonical_rule_id` | string | R | ID of the canonical rule in the `rules/` catalog, e.g. `gatelo:csharp:S0001` (format to be fixed; see open questions). |
| `engine_rule_id` | string | R | The engine's own rule ID. |
| `engine_id` | string | R | Must equal the file's engine. |
| `location.path` | string | R | Repo-relative path, `/` separators. |
| `location.start_line` | int | R | 1-based. |
| `location.start_column` | int | O | 1-based. |
| `location.end_line` | int | O | |
| `location.end_column` | int | O | |
| `secondary_locations` | array<object> | O | Same shape as `location`, plus `message` (string). Max 50 entries. |
| `line_hash` | string | R | Hash of the normalized text of the primary line. |
| `block_hash` | string | O | Hash of the surrounding block, used for moved-code matching. |
| `fingerprints` | object<string,string> | O | Engine-supplied fingerprints (e.g. SARIF `partialFingerprints`), keyed by fingerprint name. |
| `message` | string | R | Finding message. Secrets are redacted before writing (plan 4.7). Max 8 KiB. |
| `severity` | string | O | Engine's severity; the server uses the canonical rule's severity. |
| `is_new_code` | bool | R | Scanner's new-code flag (claim; the server can recompute from its baseline). |
| `suppressed` | object | O | `{kind: "inline"|"engine", reason: string}` if a suppression comment applied. |
| `engine_extra` | object | O | Opaque engine data, max 4 KiB per finding. |

A finding whose `engine_rule_id` has no mapping in the server's catalog is stored under an "unmapped" canonical rule and flagged; it does not fail validation.

## 7. Measures, files, coverage, SBOM

### measures.json

| Field | Type | R/O | Description |
|---|---|---|---|
| `project` | object<string,number> | R | Project-level metrics, e.g. `ncloc`, `comment_lines`, `complexity`, `duplicated_lines`. |
| `new_code` | object<string,number> | R | New-code variants of the same metrics. |
| `languages` | object<string,object> | O | Per-language `ncloc` and file counts. |

Metric keys are lowercase `[a-z_]+`. Unknown keys are accepted, stored, and flagged as unknown. Values are finite JSON numbers.

### files.jsonl

| Field | Type | R/O | Description |
|---|---|---|---|
| `path` | string | R | Repo-relative. |
| `language` | string | O | |
| `ncloc` | int | R | |
| `comment_lines` | int | O | |
| `complexity` | int | O | |
| `line_hashes` | array<string> | R | One hash per line. |
| `changed_lines` | array<int> | O | New-code line set (1-based). Ranges may be encoded in `changed_ranges: array<[int,int]>` instead. |
| `renamed_from` | string | O | Previous path, if git reports a rename. |

### duplications.jsonl (optional)

`{path, blocks: [{start_line, end_line, group_id}]}` per file; `group_id` is a string unique within the bundle.

### coverage.json (optional)

| Field | Type | R/O | Description |
|---|---|---|---|
| `source_format` | string | R | `lcov`, `cobertura`, `jacoco`, `opencover`, `gocover`, `sonar_generic`. |
| `files` | array<object> | R | `{path, lines_to_cover:int, covered_lines:int, covered_line_numbers:array<int>, uncovered_line_numbers:array<int>, branches_to_cover?:int, covered_branches?:int}`. |

Coverage on new code is computed by the server from `changed_lines` and the line numbers above.

### tests.json (optional)

`{format, tests, failures, errors, skipped, duration_ms}` with ints; `format` is one of `junit`, `trx`, `nunit`, `xunit`.

### sbom.cdx.json (optional, slot)

A CycloneDX JSON document. v1 reserves the name and the optional status only. The CycloneDX spec version and the properties the server reads are an open question; until decided, the server stores it as an opaque blob and validates only that it is valid JSON within size limits.

## 8. Size limits (initial, configurable by server operator)

| Item | Default limit |
|---|---|
| Compressed bundle | 256 MiB |
| Uncompressed total | 2 GiB |
| Compression ratio (uncompressed / compressed) | 100:1, aborted when exceeded during streaming |
| Tar entries | 100,000 |
| Path length | 1,024 bytes; segment 255 bytes |
| `manifest.json` | 256 KiB |
| Single JSON file (non-JSONL) | 64 MiB |
| JSONL line | 1 MiB |
| Findings per engine | 500,000 |
| Findings total | 1,000,000 |
| Message | 8 KiB |

These numbers are placeholders chosen to be safe, not measured. They are to be tuned against the 1M LOC performance budget (plan section 8).

## 9. Server-side validation rules

The server validates before any data is used, and processes the bundle by streaming; it never extracts to the filesystem by trusting entry names.

1. **Container**: valid zstd and tar; entry types limited to regular files and directories; reject on symlink, hard link, device, or any other type.
2. **Path safety**: reject absolute paths, `..` segments, empty or `.` segments, backslashes, NUL bytes, invalid UTF-8, duplicate entry names, and names differing only by case or Unicode normalization. Paths inside JSON (`location.path`, `analysed_files`, etc.) follow the same rules.
3. **Unknown top-level entries**: any entry outside the layout in section 3 is rejected (not ignored). `source/` entries are accepted only if the server has full-source upload enabled.
4. **Limits**: all limits in section 8 are enforced while streaming; exceeding one aborts with a specific error.
5. **Schema**: each JSON document is validated against the JSON Schema for its `format_version` (schemas to be published with the implementation). Required fields present, types exact, enums known, integers in range, numbers finite. Unknown fields in objects are tolerated except where this document says otherwise.
6. **Cross-references**: `engines_run` equals the set of `engines/*.json`; every `findings/<id>.jsonl` has a matching engine record with status `success` or `partial`; `engine_id` fields match file names; `limits_declared.files` (if present) equals the line count of `files.jsonl`; finding paths exist in `files.jsonl` (findings for paths not listed are dropped and counted, or the bundle is rejected; see open questions).
7. **Identifiers are claims, never trusted.** `scm.repository_id`, `scm.head_sha`, `scm.merge_sha`, `ci.run_id`, `ci.workflow_ref`, `pull_request.*`, `branch.*`, `profile.*`, `project.*`, `created_at` and anything else identifying where the bundle came from are verified or replaced as follows (plan 4.5, 4.6, 4.8):
   - The upload credential (GitHub OIDC token, or project-scoped upload token) determines which repository and project the upload is for. A manifest that disagrees is rejected.
   - The server verifies the claimed repository ID, commit SHA and CI run against the platform API where the platform allows it, and records the result.
   - For fork PRs the server resolves the PR from the head SHA itself, ignores PR identifiers in the bundle, and marks the analysis untrusted.
   - The quality gate and profile come from server configuration or the target branch, never from the bundle or PR head. `profile.*` is stored for audit and drift detection only.
   - `is_new_code`, severities and ratings are advisory inputs; the server can recompute them.
8. **Idempotency**: the server derives a bundle digest (SHA-256 of the compressed bytes) and treats re-uploads of the same digest for the same (project, branch, head SHA) as idempotent.
9. **Redaction**: the server does not rely on the scanner for secret redaction; findings of secret-detection rules are stored with message and extra data redacted regardless of what the bundle contains (to be specified; see open questions).
10. **Errors** are reported with a stable machine-readable code and the entry or field that failed. A rejected bundle changes no issue state.

## 10. Versioning and compatibility

- `format_version` is `MAJOR.MINOR`. v1 is `1.x`.
- Minor versions only add optional fields, optional files, and enum values documented as extensible. A reader of `1.n` must accept `1.m` for `m > n` by ignoring unknown optional fields, but server and scanner must still obey the entry-name rule in section 9.3: new optional files require the server to know that minor version.
- A major version change can break the format.
- **Scanner compatibility (plan 4.9):** the server accepts bundles from scanners of the current minor version and the previous two minor versions (by `scanner.version`). Other scanners are rejected with an upgrade message that names the oldest accepted version.
- Interaction between `format_version` and `scanner.version` is not fully defined: it is an open question whether the check is on the scanner version only, on the format version, or on both.
- `engines.lock` is tied to the scanner release (plan 4.4); therefore `engines_lock_sha256` is expected to be one of the hashes known for that scanner version. The server records mismatches and does not hard-fail on them.

## 11. Open questions

1. Canonical rule ID format and namespace (`canonical_rule_id`).
2. Whether full-source upload (`source/`) lives inside the bundle or as a separate artifact; maximum size; how it interacts with the unknown-entry rule.
3. Whether `analysed_files_ref` (`engines/<id>.files.txt`) is worth the extra entry type, versus a size cap on inline `analysed_files`.
4. Whether findings for paths absent from `files.jsonl` are dropped or reject the bundle.
5. SBOM: CycloneDX version, minimum required properties, and whether SPDX is also accepted.
6. ~~Exact hash algorithm and normalization for `line_hash` and `block_hash`.~~ **Decided for the prototype (hash version 1, `internal/server/tracking/hash.go`):** `line_hash` is SHA-256 of the line with all Unicode whitespace removed, truncated to the first 16 bytes, lowercase hex (32 characters); an empty or whitespace-only line has the empty string as its hash. `block_hash` is the same digest over the normalized lines from two above to two below the primary line (clipped at the file bounds), empty lines skipped, joined with `\n`; it is empty when the window has no content. The bundle must carry the hash version, and hashes of different versions must not be compared. Still open: where the version field lives in `manifest.json`, and whether the five-line window survives testing with real engines (it is sensitive to edits next to the finding).
7. Server-side secret redaction (rule 9.9): how the server recognizes secret findings and what is stored.
8. Format-version versus scanner-version compatibility check (section 10).
9. Streaming validation details: whether the server requires `manifest.json` as the first tar entry.
10. Whether per-finding data like `suppressed` and `secondary_locations` need caps or semantics for the gate.
11. Whether `engines_lock_sha256` mismatches should reject rather than record.
12. Limits in section 8 are untested placeholders.
13. Whether the bundle needs a detached signature or attestation for provenance; the trust model currently relies on upload authentication and server-side verification only.
14. Treatment of monorepos: one bundle per project or one bundle for a repository with several `project` sections (the manifest currently allows one `project`).
