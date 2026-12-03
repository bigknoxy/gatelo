# Spike: tree-sitter without losing static cross-compiled binaries

Host: macOS arm64, Go 1.26.2, Apple clang, no zig installed. Own module `spike/treesitter` (root module untouched).
`b_wasm/` is a nested module because its dependency requires Go 1.27.0 (built with `GOTOOLCHAIN=go1.27.0`, auto-downloaded by the go command).
Samples in `samples/` (sample.{go,py,cs}, and generated ~5,000-line `big.*` files made by repeating the sample function).

## Options
- A: `github.com/tree-sitter/go-tree-sitter` v0.25.0 (cgo) + official grammar modules (`a_cgo/`, `a_cgo_langs/`)
- B: `github.com/lewtec/wazero-tree-sitter` (grammars compiled with emscripten, run on `github.com/tetratelabs/wazero` v1.12.0) (`b_wasm/`)
- C: `github.com/odvcencio/gotreesitter` v0.59.0, pure Go runtime, grammar tables embedded as blobs (`c_gots/`)
- Also found, not built: `github.com/malivvan/tree-sitter` (wazero wrapper of the runtime only, last push 2025-01-25, ships no grammars, README defers to smacker grammars); `modernc-tree-sitter/ccgo-tree-sitter` and `lewtec/leaven-tree-sitter` are only referenced in lewtec's README, not evaluated.

## Commands run (abridged)
    go get <modules>                       # public modules only
    go run ./a_cgo ; go run ./a_cgo_langs ; go run ./c_gots
    CGO_ENABLED=0 go build ./a_cgo
    CGO_ENABLED=1 GOOS=linux|windows GOARCH=amd64|arm64 go build ./a_cgo        # default Apple clang
    docker run --rm --name gatelo-spike-cgo-static -v $PWD:/src -w /src golang:1.26.2-alpine sh -c \
      'apk add gcc musl-dev file; CGO_ENABLED=1 go build -ldflags "-linkmode external -extldflags -static" ./a_cgo; file; ldd'
    docker run --rm --platform linux/amd64 ... (same build, emulated amd64)
    CGO_ENABLED=0 GOOS=<os> GOARCH=<arch> go build ./c_gots   (4 targets)
    cd b_wasm; GOTOOLCHAIN=go1.27.0 CGO_ENABLED=0 GOOS=<os> GOARCH=<arch> go build .   (4 targets)
    docker run --rm --name gatelo-spike-purego-run -v $PWD:/src alpine:3 ./c_linux_arm64   (run linux pure-Go binary)

## Results (all measured)
Decision count rule: node kinds if/elif/for/for_in/foreach/while/expression_case/switch_section/communication_case/except/catch plus tokens `&&`,`||`,`and`,`or`. Tokens = leaf nodes.
All three options produced identical counts: go tokens=104 decisions=8; py 77/8; cs 148/10. Big files: go 21370/1744, py 22715/2360, cs 42580/3130, no parse errors.

| Metric | A cgo go-tree-sitter | B wazero (lewtec) | C gotreesitter (pure Go) |
|---|---|---|---|
| CGO_ENABLED=0 build | FAILS ("build constraints exclude all Go files" in grammar bindings) | works | works |
| darwin/arm64 native | works (CGO=1) | works | works |
| linux/amd64 from Mac | FAILS with default clang (runtime/cgo gcc_clearenv.c error); zig not installed, not tried | works | works (4s) |
| linux/arm64 from Mac | FAILS (same) | works | works |
| windows/amd64 from Mac | FAILS (`clang: unsupported option -mthreads`) | works | works |
| Fully static linux | YES in alpine arm64 native: `ELF 64-bit LSB executable, ARM aarch64 ... statically linked`; ldd: `Not a valid dynamic program`. Static amd64 NOT verified (go crashed under amd64 emulation in colima) | static (CGO=0), `file`: statically linked x86-64 | static, `file`: statically linked; ran OK in alpine:3 (arm64) |
| Size, 3 langs (go/py/cs), unstripped | 11,222,402 (darwin); 11,247,432 (alpine static) | n/a (all 7 linked) | n/a |
| Size, 3 langs, `-s -w` | 9,933,330 darwin; 9,877,232 alpine static | n/a | n/a |
| Size, all 7 langs, unstripped | not measured as a single binary (4-lang JS/TS/Java/Kotlin build: 10,379,538 darwin) | darwin 23,369,634; linux/amd64 23,536,858; linux/arm64 23,221,056; windows 23,768,576 | darwin 18,374,034; linux/amd64 18,918,619; linux/arm64 17,795,508; windows 19,124,224 |
| Size, all 7, `-s -w` | not measured | 20,882,050 (darwin) | 12,926,082 (darwin); 13,451,426 (linux/amd64) |
| Parse 5k-line, median of 5 (Go / Py / C#) | 8.2 / 9.8 / 21.6 ms (darwin); alpine static: 8.2 / 10.6 / 25.6 ms | 74.2 / 93.7 / 169.2 ms (includes copying tree into Go snapshot) | 2.7 / 4.5 / 8.8 ms |
| Runtime license | MIT | no LICENSE file in repo (GitHub reports none); wazero Apache-2.0 | MIT |
| Grammar licenses | MIT (go, py, c#, js, ts, java, kotlin all MIT per GitHub) | none stated in repo; upstream grammars MIT | repo MIT; grammar blobs derived from upstream MIT grammars (upstream not re-audited per blob) |
| Last release / push | go-tree-sitter v0.25.0 2025-02-02 (push 2025-11-16); grammars: go 2025-08, py 2025-09, c# 2026-11, js 2025-09, ts 2024-11, java 2024-12, kotlin 2025-01 | no tags; pseudo-version 2026-12-02; repo created 2026-09-26, 0 stars | v0.59.0 2026-12-01; 59 releases-ish cadence ~weekly; repo created 2026-02-20, 594 stars |
| Languages with grammar (of 7) | 7/7 (kotlin from tree-sitter-grammars/tree-sitter-kotlin v1.1.0; ts via LanguageTypescript). Parsed trivial snippet for js/ts/java/kotlin without error: yes | 7/7 registered (c_sharp, go, java, javascript, kotlin, python, typescript) but only go/py/cs run through the full test; others loaded only | 7/7 load; js/ts/java/kotlin only loaded and parsed `class A { }`, not exercised further |
| Go toolchain needed | 1.26.2 ok | requires Go >= 1.27.0 (go 1.26.2 with GOTOOLCHAIN=local refuses) | 1.26 ok |

Caveats: timings single machine, tree walk excluded, B timing includes its host-side snapshot. C parse faster than C-library A is a measured result, not explained; tree token/decision counts matched A exactly on all three big files, so it is not truncated output.

## Failed / not verified
- A: CGO_ENABLED=0 impossible. Mac-to-linux/windows cross builds fail with Apple clang; zig not installed so zig cc path not tried. Static linux/amd64 not verified (go compiler crashed in emulated amd64 container); only native arm64 alpine static verified. darwin cgo uses system clang.
- B: needs Go 1.27; no license; brand-new single-owner repo. Pure-Go build/cross-builds work but runtime is 8-20x slower than A on these inputs. Did not test running B binaries on linux/windows. malivvan wrapper not built.
- C: young project (Feb 2026), single maintainer, v0.x with frequent breaking-ish releases; kotlin/ts/java/js not validated on real code. Linux amd64 binary not executed (arm64 only). Memory use not measured.
- Not measured: RSS, cold-start time, cyclomatic correctness against a reference tool, Windows execution.

## Recommendation
Keep the scanner `CGO_ENABLED=0`: use C (gotreesitter) behind a small `Tokenizer`/`Complexity` interface, pin the exact version, vendor or checksum-verify it, and add a CI golden test per language (token and decision counts) so a runtime upgrade is gated. It was the fastest, smallest, MIT, cross-builds to all 4 targets with plain `go build`, and results matched the C runtime on the 3 languages tested.
Trade-offs: bus factor and maturity risk (mitigate by keeping option A behind the same interface as a fallback build tag for linux, where static cgo works in an alpine/musl builder). A is the reference-quality choice but forces per-target C toolchains (zig cc, or native/emulated builders; darwin and windows are the awkward ones) and loses the simple static cross-compile. B is viable only if Go 1.27 is acceptable and a license is obtained; it is slower and the least mature.
Also consider for complexity counting that tree-sitter is arguably overkill: confirm that grammars for all 7 languages beyond go/py/cs behave before committing.
