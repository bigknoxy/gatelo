# engines.lock

`engines.lock` (repo root) pins every third-party analysis engine the scanner may download. Implementation: `internal/scanner/engines/`. See implementation plan sections 4.1 and 4.7.

## Format

The file is **JSON** (not YAML/TOML). This is deliberate: the scanner uses the Go standard library only, and strict parsing (unknown and duplicate keys rejected, trailing data rejected) is built on `encoding/json`. A YAML lock would need a third-party dependency in the supply-chain-critical path.

```json
{
  "schema_version": 1,
  "engines": [
    {
      "name": "example",
      "version": "1.2.3",
      "license": "Apache-2.0",
      "artifacts": [
        {
          "os": "linux",
          "arch": "amd64",
          "url": "https://example.com/example-1.2.3-linux-amd64.tar.gz",
          "sha256": "<64 lowercase hex>",
          "size": 12345678,
          "archive": "tar.gz",
          "executable": "example/bin/example",
          "signature": { "scheme": "cosign", "url": "...", "identity": "..." }
        }
      ]
    }
  ]
}
```

Rules enforced at parse time:

- `schema_version` must be `1` or `2` (see [Schema 2](#schema-2)). A schema 1 file may not use any schema 2 key.
- Keys are checked by a token-level pre-scan before the strict decode: a **duplicate key** in any object is an error, and any key that is not **byte-exactly** a schema name is an error (so `"SHA256"` or `"Sha256"` is refused, not silently matched as Go's decoder would). Unknown fields are an error and trailing data is an error.
- `name`: `[a-z0-9][a-z0-9._-]*`, unique. `version` and `license` (SPDX id/expression) non-empty.
- Artifacts are a list of `os`/`arch` entries (Go `GOOS`/`GOARCH` names); duplicates per platform are an error.
- `url` must be `https`, with a host and no userinfo. `http` is accepted only for `127.0.0.1`, `localhost`, `::1` and only when the caller sets `AllowInsecureLoopback` (tests). The same check is applied to every redirect hop; at most 5 redirects are followed.
- `sha256` must be exactly 64 lowercase hex characters.
- `size` is required and is the hard download cap. Limits: `archive: none` is 1 byte to 1 GiB (the extraction cap, so the lock can never pin something extraction would refuse); `tar.gz`/`zip` are 1 byte to 2 GiB. This is rejected at parse time. `New` also rejects, for engines and runtimes alike, an `archive: none` artifact larger than `Options.MaxExtractBytes` and a file set whose `unpack: none` files together exceed it.
- `archive` is `none` (the download is the executable), `tar.gz` or `zip`.
- `executable` is the path of the executable inside the archive (a plain file name when `archive` is `none`); it must be relative, with no `..`, and must pass the same entry-name rules as archive entries (below).
- `signature` is **reserved**: shape-checked, never verified (see below).

## Schema 2

Schema 2 adds runtimes, `requires` and file-set artifacts. Everything above still applies. `Manager.Provision` installs them (see [Provisioning](#provisioning-managerprovision)); `gatelo scan` uses it, and the committed lock is schema 2 (it pins a runtime and engines that require it).

```json
{
  "schema_version": 2,
  "runtimes": [
    { "name": "python", "version": "3.x.y", "license": "PSF-2.0",
      "artifacts": [ { "os": "linux", "arch": "amd64", "url": "https://example.com/python.tar.gz",
        "sha256": "<64 lowercase hex>", "size": 123, "archive": "tar.gz", "executable": "bin/python3" } ] }
  ],
  "engines": [
    { "name": "example", "version": "1.2.3", "license": "Apache-2.0", "requires": ["python"],
      "artifacts": [ { "os": "linux", "arch": "amd64", "kind": "file-set", "entry": "boot.py",
        "files": [
          { "url": "https://example.com/boot.py", "sha256": "<64 lowercase hex>", "size": 123, "unpack": "none", "dest": "boot.py" },
          { "url": "https://example.com/pkg.whl", "sha256": "<64 lowercase hex>", "size": 456, "unpack": "wheel", "dest": "pkg.whl" }
        ] } ] }
  ]
}
```

- A schema 2 lock needs at least one engine.
- `runtimes` entries have the shape of engines but are never selectable as engines. They cannot have a `requires` key, whatever its value (an empty list or `null` is an error too), and their artifacts must be of kind `archive`. Runtime and engine names share one namespace: a name used by both is an error.
- `requires` lists runtime names. Each must exist in `runtimes` and appear once. An engine that has the key names **exactly one** runtime, which is its interpreter (an empty list or `null` is an error), and that runtime must have an artifact for **every platform** the engine has.
- `kind` is `archive` (the schema 1 shape, and the default when the key is absent) or `file-set`. An empty or `null` value is an error. An artifact may not carry a key of the other kind, whatever its value (`null`, `""` and `0` included): `files` and `entry` belong to `file-set`; `url`, `sha256`, `size`, `archive` and `executable` belong to `archive`.
- `file-set` has `files` and `entry`; `signature` stays reserved. It needs 2 to 10000 files. Each file has its own `url` and `sha256` (same rules as above), `size`, `unpack` (`none`, `wheel` or `npm`; required) and `dest`.
- `dest` is a relative slash-separated path, at most 512 bytes, already clean: no `.` or `..` element, no empty element (so no leading, trailing or doubled `/`), no backslash, colon or control character, plus the entry-name rules below. It is unique within the set, and no `dest` may be a parent directory of another (`a` and `a/b`), both ignoring case.
- `entry` is required and equals the `dest` of one of the files, and that file must have `unpack: none`.
- `entry` may instead be `embedded:<name>` (name: lowercase letters, digits, `.`, `_`, `-`; at most 64 characters). The script is then gatelo's own, embedded in the binary and registered under that name, not a file of the set, so the set (and its key) holds third-party files only and may have no `unpack: none` file. Nothing is written to the cache for it: for every launch the runner writes the bytes from the binary, read-only, into a new private temporary directory (mode 0700, outside the analysed root), runs the interpreter on that file and removes the directory afterwards. That per-run directory, which also holds the Node bootstrap, is private only because the OS temporary directory is: it relies on that directory being private to the user (on Windows, the per-user %TEMP% ACL), since the 0700 mode alone is not an ACL there. For a Node entry the module search is confined to `<install>/node_modules`. An unregistered name fails before anything is downloaded.
- Size limits: each file 1 byte to 1 GiB; all files of a set together at most 2 GiB; the `unpack: none` files of a set together at most 1 GiB.
- Error messages quote at most 200 bytes of lock content, with control characters escaped or replaced.

## The committed lock

The repository-root `engines.lock` is embedded in the `gatelo` binary (`engineslock.go`, `go:embed`). `gatelo scan --engine` reads only that embedded copy; there is no option to use another file, so changing a pin means rebuilding. Checksums must come from real release artifacts, never be invented.

It pins seven engines, Gitleaks 8.30.1 (MIT), Ruff 0.17.6 (MIT, Linux builds are the static musl ones), staticcheck 2026.2.2 (MIT), gosec 2.30.0 (Apache-2.0), Bandit 1.9.4 (Apache-2.0), ESLint 9.39.5 (MIT) and Roslyn NetAnalyzers 10.0.202 (MIT, a nupkg zip, one artifact for all five platforms because it is managed code; executable `analyzers/dotnet/Microsoft.CodeAnalysis.NetAnalyzers.dll`, loaded by `gatelo exec` rather than run), and three runtimes, Go 1.27.5 (BSD-3-Clause), CPython 3.13.18 (PSF-2.0, python-build-standalone release 20261208) and Node 26.15.0 (MIT, from nodejs.org, checked against the release's `SHASUMS256.txt`; tar.gz archives, zip on Windows, executable `node-v26.15.0-<platform>/bin/node`, `.exe` beside it on Windows). The engines and the runtime each cover `linux/amd64`, `linux/arm64`, `darwin/arm64`, `darwin/amd64` and `windows/amd64`. Bandit is a file set of wheels (the closure of Bandit for CPython 3.13: PyYAML, stevedore, rich, markdown-it-py, mdurl, Pygments, and colorama on Windows; PyYAML's wheel is the platform-specific one), with the embedded entry `embedded:bandit-entry.py` and `requires: ["python"]`. ESLint is a file set of `unpack: npm` tarballs from registry.npmjs.org: the closure of ESLint 9.39.5, `@eslint/js` 9.39.5, typescript-eslint 8.75.0 and typescript 5.9.3 (109 packages, none with an install script or an `os`/`cpu` restriction), identical on every platform, with the embedded entry `embedded:eslint-entry.cjs` and `requires: ["node"]`. An npm file's `dest` is its path under `node_modules/`; a package nested in another package's `node_modules` (such as a different minimatch version) is allowed only as `<parent dest>/node_modules/<name>` when the parent is also an npm file. The python runtime is an `install_only_stripped` tar.gz (also on Windows) with executable `python/bin/python3.13` (`python/python.exe` on Windows). The wheels are generated and checked by `go run ./scripts/lockgen` (see below); there is no sdist. staticcheck and gosec are native executables (`staticcheck/staticcheck`, `gosec`, with `.exe` on Windows) that name the runtime in `requires`; the runtime's executable is `go/bin/go` (`go/bin/go.exe` on Windows, a zip archive). The `schema_version` is 2 because of the runtime and `requires`. One artifact, as an example (schema 1 shape; the committed file is schema 2):

```json
{
  "schema_version": 1,
  "engines": [
    {
      "name": "gitleaks",
      "version": "8.30.1",
      "license": "MIT",
      "artifacts": [
        {
          "os": "linux",
          "arch": "amd64",
          "url": "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz",
          "sha256": "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
          "size": 8230402,
          "archive": "tar.gz",
          "executable": "gitleaks"
        }
      ]
    }
  ]
}
```

ESLint's pins are generated the same way from `scripts/lockgen/eslint/package-lock.json`: `go run ./scripts/lockgen -engine eslint -npm-lock scripts/lockgen/eslint/package-lock.json -node 26.15.0` refuses link packages, install scripts, `os`/`cpu`-specific packages and non-registry URLs, checks each tarball against the lock's sha512 integrity, records its sha256 and size, and reads the Node archives' hashes from `SHASUMS256.txt`.

Bandit's pins are generated, not edited by hand. `scripts/lockgen/bandit.requirements.txt` holds exact `==` pins with a `--hash=sha256:` for every wheel of the closure on every platform (made with `pip download --only-binary=:all: --python-version 3.13 --platform <tag>` per platform; no sdist ever). `go run ./scripts/lockgen > fragment.json` looks each hash up on PyPI, downloads the wheel from files.pythonhosted.org, checks its sha256, records its size, downloads each python-build-standalone archive and checks it against the release's `SHA256SUMS`, and prints the `python` runtime and `bandit` engine entries to merge into `engines.lock`. The embedded entry reads its install directory from `GATELO_ENGINE_DIR`, which the runner sets for embedded launches.

On a version bump, for each changed engine and the runtime:

- recompute every artifact `size` and `sha256` from the release bytes and compare with the release's checksums file; never invent a digest;
- recheck the flags against the new version's defaults and SARIF output: `internal/scanner/runner/gitleaks`, `ruff`, `staticcheck` and `gosec`. The Go engines share the module layout checks, the file inventory, the skip reasons and the load-error wording (offline markers, gosec's stderr wording, which can drift with the Go toolchain) in `internal/scanner/runner/golang`, and the environment in `internal/scanner/runner/goenv`. Re-run the spike in `internal/scanner/runner/golang/testdata/spike` on any Go runtime, staticcheck or gosec bump;
- for a runtime bump, check that the engines' `requires` still resolves for every platform and that the `VERSION` file in the archive still starts with `go<version>`, which the layout check reads;
- confirm the executable path inside each archive still matches the lock;
- run the full CI before committing the bump.

## Verification steps (`Manager.Ensure`)

1. Resolve engine and the artifact for the current (or configured) `os/arch`; otherwise `ErrUnsupportedPlatform` / `ErrEngineNotFound`.
2. **Cache directories.** The cache root and `archives`, `engines`, `tmp`, `locks` are created `0700` if absent. On unix each must be a real directory (not a symlink), owned by the effective uid, and not group- or world-writable; otherwise `Ensure` fails with `ErrUnsafeCache`. An existing `0755` directory owned by you is accepted and left alone. Only the cache root itself is checked, not its parents.
3. **Locking.** A per-digest lock: an in-process channel semaphore plus an advisory file lock on `<cache>/locks/<sha256>.lock` (`flock` on unix, `LockFileEx` on Windows), polled every 25 ms. Both waits honour the context. The lock file is never deleted and there is no stale-lock logic: the OS releases the lock when the holder exits or crashes, so a long download cannot be taken over mid-flight.
4. **Archive.** `<cache>/archives/<sha256>` is opened once (unix: `O_NOFOLLOW`; a symlink is `ErrUnsafeCache`), `fstat` must show a regular file (FIFO, device, directory: `ErrUnsafeCache`), the size must match the lock, and that file descriptor is hashed. On mismatch the archive and extracted tree are deleted and re-downloaded. The same descriptor (rewound) is then used for extraction (zip via `ReaderAt` and the size), so replacing the path between hash and extract cannot change what is extracted.
5. **Download.** To a `0600` temp file in `<cache>/tmp`, reading at most `size+1` bytes while hashing. Over the cap: `ErrTooLarge`. Digest mismatch: `*ChecksumError`. The temp file is fsynced, renamed into `archives/`, and the directory fsynced. Nothing enters the cache on failure.
6. **Existing extracted tree.** `<cache>/engines/<sha256>/` is trusted only if it holds a valid completion manifest for this archive digest and executable, contains no entry the manifest does not list, every entry matches (type, permission bits, size, symlink target), and the executable's SHA-256 matches the manifest. Otherwise it is deleted and re-extracted from the verified archive. Non-executable files are checked for existence and size only, not re-hashed.
7. **Extraction** into a staging directory. Files, then directories, are fsynced; a manifest (`.engine-manifest.json`: per file relative path, mode, size, sha256; symlink targets) is written last inside the stage; then the stage is renamed to `engines/<sha256>/` and `engines/` fsynced. `.engine-manifest.json` is a reserved name; an archive entry using it is refused.
8. Extraction refuses (`ErrUnsafeArchive`): absolute paths, `:` anywhere (drive letters, NTFS alternate data streams), backslashes, NUL, any `..` element, Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1-9`, `LPT1-9`, with or without extension, any case), components ending in a dot or space, entries whose parent path is a symlink, symlinks with absolute targets or targets that climb out of the root, hardlinks to anything but an earlier extracted regular file, devices/FIFOs/sockets, and **any repeated entry name after cleaning, whatever the entry types** (file, directory, symlink, hardlink). These name rules apply on every platform so an archive is accepted or refused identically everywhere. Caps on total extracted bytes (default 1 GiB; a header that understates its size cannot exceed it) and entry count (default 10000) give `ErrArchiveLimit`. Modes are normalised to files `0755`/`0644`, directories `0755`.
9. The returned path is the extracted executable. **The package never executes it.**

## Provisioning (`Manager.Provision`)

`Provision(ctx, name)` installs the runtime the engine requires and then the engine, and returns absolute paths: `Dir` (the engine's install directory), `Exe` (archive artifacts), `Entry` (file sets), `Interpreter` (the required runtime's executable, empty without `requires`; a native engine may require a toolchain, so it is the launcher only when `Entry` is set), `Runtimes` (name to install directory) and `Version`. Nothing is executed.

1. The engine and every required runtime are resolved for the platform before anything is downloaded. A file set without `requires` is refused.
2. The runtime is installed first, exactly as `Ensure` installs an archive. If that fails, no engine file is downloaded.
3. An archive engine is installed as by `Ensure`. `Ensure` itself ignores `requires` and returns `ErrFileSet` for a file set.
4. **File set key.** SHA-256 over the JSON encoding of the kind and the (`dest`, `sha256`, `unpack`) triples ordered by `dest`. The order in the lock, the URLs and `entry` do not change it. The install is `<cache>/engines/<key>/`, under a lock for the key.
5. **Files.** In `dest` order, each file is downloaded to `<cache>/archives/<file sha256>` under that digest's lock and checked as in steps 4 and 5 above: size and SHA-256 on the open descriptor, which is then the one installed from.
6. **Layout** in one staging directory: `none` writes the file at `dest` (mode `0644`); `wheel` unzips into `site/` (all wheels share it); `npm` untars into `node_modules/<dest>/`, and every member, hardlink targets included, must share the tarball's one top-level directory (`package/`, or the package basename for DefinitelyTyped `@types/*`), which is stripped; mixed roots, a bare top-level file, or an archive with no files beneath the root are `ErrUnsafeArchive`. Wheels and tarballs go through the extractor and entry rules of step 8; symlinks cannot leave `site/` or the package directory. Directories may be shared between files of a set; any other path that two files would write is `ErrUnsafeArchive`. The byte and entry caps cover the whole set.
7. **Completion.** The manifest is written and the stage renamed into place only after every file succeeded. Any failure removes the stage and leaves no install; downloads that verified stay in `archives/`.
8. **Reuse.** An existing install of a set is trusted only if it passes the checks of step 6 above **and every file's SHA-256 matches the manifest**. Otherwise it is deleted and rebuilt. In a set's manifest the `executable` field names the first `unpack: none` file in `dest` order, so engines that differ only in `entry` share one install.

Wheels are only unzipped: no `.data` directory handling, entry-point scripts, `RECORD` check or compilation. npm packages get no `bin` links, lifecycle scripts or dependency resolution; every dependency must be its own file in the set.

## Launching a script engine

`gatelo scan` runs an archive engine's own executable, whether or not it requires a runtime; an adapter can learn the runtime's install directory (for a toolchain). A file set is started as `[Interpreter, flags, Entry, arguments]` with the analysed root as working directory. The runtime's name selects the flags, so only these runtime names can run a file set:

| Runtime name | Flags | Effect |
|---|---|---|
| `python` | `-I -S -B` | ignores `PYTHON*` variables; no user site, working directory or script directory on `sys.path`; no `site` module (no `.pth`, `sitecustomize` or `site-packages`), so the entry script must add its install's `site/` itself; writes no bytecode into the verified install |
| `node` | `--no-addons --no-global-search-paths`, then an embedded bootstrap | no native addons; no `$HOME/.node_modules`, `$HOME/.node_libraries` or global library directory. Those flags do not stop the walk up through every ancestor `node_modules` (the cache is under the home directory, so `~/node_modules` would load), so the process is `[node, flags, bootstrap, install directory, entry, ...]`: the bootstrap, embedded in the binary and written read-only into the launch's per-run temporary directory (removed after the run), limits CommonJS resolution to `node_modules` directories at or below the install, throws when a required file's real path (links resolved) lies outside the install (dynamic `import()` and ES-module resolution are not covered), clears the global paths, and starts the entry with an argv as if launched directly. A bootstrap file that differs from the embedded bytes, or is not a regular file, fails the run and is never overwritten. The entry must be `.js` or `.cjs`; ES modules and `import()` use another resolver that is not confined |

The run fails before the engine starts if the runtime name is not listed, a path is not clean and absolute, the entry is outside the engine install or the interpreter outside the runtime install (by name and after resolving links), or either install lies inside the analysed root. No `PYTHON*` or `NODE_*` variable is in the engine environment.

### The Go runtime

The Go runtime is a toolchain, not an interpreter for a file set: staticcheck and gosec are their own executables, and `Provision` returns the runtime's install directory so the adapter can set `GOROOT` (`<install>/go`) and put `<install>/go/bin` on `PATH`. Gatelo itself starts only the engine; the engine runs the Go tool through its package loader. The environment is fixed and offline (`GOPROXY=off`, `GOTOOLCHAIN=local`, `GOWORK=off`, `GOFLAGS=-mod=vendor|readonly`; the full list and the module layout rules are in the README under Go projects). The runtime is checked and extracted like any other archive, and a reused install is trusted only on its completion manifest. The first line of the runtime's `VERSION` file names the toolchain; a module whose `go` directive is newer fails the run before the engine starts. Local `replace` directives, `go.work` workspaces and nested `go.mod` files are refused by the engine adapter, not by the lock.

## Threat notes

- Protects against: tampered or substituted download (digest pin), compromised CDN serving different bytes under the same URL, oversize/endless responses, zip-slip and symlink escapes, decompression bombs, replacement of the archive path between hashing and extraction, a symlinked or other-user/world-writable cache directory (unix), a tampered or half-written extracted tree, interrupted extraction after a crash, plain-HTTP and redirect downgrade, JSON key smuggling in the lock file.
- Does not protect against: a malicious pin committed to `engines.lock` (hence review on every bump), or a malicious engine whose digest is legitimately pinned.

## Not covered (known limits)

- **Signatures are not verified.** The `signature` field is parsed and ignored. Digest pinning is the only authenticity control.
- **Windows cache ownership/ACLs are not checked.** On Windows only "not a symlink/reparse point and is a directory" is verified; the unix owner and writable-bit checks have no equivalent. Place the cache in a per-user directory such as `%LOCALAPPDATA%`. The Windows `O_NOFOLLOW` equivalent is a Lstat/open/`SameFile` comparison, which narrows but does not close the race. The Windows code (locking, cache checks) is compile-checked only; it has not been run.
- **A same-uid attacker.** Another process running as you can rewrite the archive, the extracted files and the manifest consistently, or modify the archive in place through the open file between hash and extract. The permission checks keep other users out; they cannot stop your own uid.
- **Parents of the cache root** are not checked for symlinks or permissions.
- **Case-insensitive duplicates** (`A` vs `a`) in a single-archive engine or runtime are not detected; on a case-insensitive filesystem the second conflicts with the first and fails at extraction rather than at name-check time. File sets are checked: every file, wheel member and npm member, and every directory on the way to it, is compared under Unicode simple case folding across the whole set, and a name that differs from an earlier one only by case is refused with `ErrUnsafeArchive` on every platform. Unicode normalization (NFC vs NFD) is not compared.
- Non-executable files in an extracted **archive** (engine or runtime, so a whole interpreter distribution) are checked by existence, type, size and mode, not by hash, on each call. File-set installs are re-hashed in full.
- The manifest is the reference for a reused file set; it is not signed or derived again from the pinned files (see the same-uid attacker above).
- fsync durability depends on the filesystem and device honouring it; directory fsync is a no-op on Windows.
- **Mirrors / fallback URLs** and an offline or air-gapped cache seeding flow (the `gatelo/scanner` image is the intended air-gap path).
- **Roslyn analyzers:** `roslyn-analyzers` is extracted but never executed; `gatelo exec` hands the main DLL and `cs/Microsoft.CodeAnalysis.CSharp.NetAnalyzers.dll` to the compiler, and fails the run unless every loaded assembly of those names has the same SHA-256 as the provisioned one. The pin is the NuGet package for the .NET 10.0.202 SDK.
- **Script engines:** `gatelo scan` can launch a file-set engine through its runtime. Bandit (python runtime) and ESLint (node runtime) are pinned as script engines. The Go runtime is used by native engines.
- Sandboxing and network isolation of running engines (later phases). Execution itself is in `internal/scanner/runner`: environment allow-list, time limit, private output directory.
