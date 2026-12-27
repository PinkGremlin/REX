# AGENTS.md

Guidance for AI coding agents working on REX. Read this before changing code.

## Project in one paragraph

REX is a fast, bounded, read-only static analysis engine for little-endian
Linux x86-64 ELF binaries. It is written in Blood with a native C unity build
and vendored Capstone, and exposes one engine through both the CLI
(`src/main.blood`) and a stdio MCP server (`src/mcp/server.blood`). Queries
return compact JSON with `schema_version`, machine-derived evidence, explicit
uncertainty/limits, stable ordering and bounded pagination. Static queries
must never execute the input.

## Read first

1. `README.md` — user-facing behavior, commands, architecture and limits.
2. `CONTRIBUTING.md` — repository conventions and review checklist.
3. `AGENTS.md` (this file) — agent-specific constraints and gotchas.
4. `CHANGELOG.md` — current feature set and compatibility notes.
5. If present locally, `PLAN.md` and `memory.md` are ignored/untracked working
   notes. Do not commit them.

## Build and verify

Run from the repository root:

```sh
blood check
blood lint
tools/build-static.sh
blood test --engine native
python3 bench/features.py --runs 15 --slow-runs 3
```

Important:

- `blood test --engine native` invokes `./build/rex` for CLI/MCP integration
  tests. Rebuild with `tools/build-static.sh` before running tests after any
  C or Blood change.
- `blood check` and `blood lint` must stay clean (**0 lint findings**).
- Native tests cover malformed inputs, CLI/MCP parity, CFG/decompiler/DWARF,
  caching, signatures and newer format/workflow features. Add tests for every
  behavior change, including malformed/truncated input and resource bounds.
- Benchmarks must stay within the hard gate: every task in
  `bench/features.py` must have a **median under 150 ms**, and fixture fast
  paths should remain sub-millisecond / within noise.
- **Never benchmark against REX's own binary (`build/rex`).** Use external
  binaries or generated external fixtures. `bench/features.py` uses an
  external generated C corpus for whole-binary tasks; `bench/run.py` compares
  against system binaries. Keep it that way.
- `bench/corpus.py` builds a temporary fixture corpus and writes ignored
  results under `bench/results/`. Do not commit benchmark output or caches.

Recommended final gate before considering work done:

```sh
blood check && blood lint
tools/build-static.sh
blood test --engine native
python3 bench/features.py --runs 15 --slow-runs 3
```

## Repository layout and ownership

| Path | Responsibility |
|---|---|
| `src/main.blood` | CLI argument parsing, output streaming, exit codes |
| `src/mcp/server.blood` | MCP stdio server, tool catalog, typed argument decoding, tool dispatch |
| `src/analysis/static.blood` | FFI wrappers for `rex_analysis_query` and native error-code mapping |
| `src/elf/image.blood`, `src/elf/catalog.blood` | Blood ELF image/mapping/catalog helpers; fast JSON paths |
| `src/native/analysis.c` | Unity include root for the static analysis engine |
| `src/native/analysis/00_compress.inc` | Built-in bounded DEFLATE/zlib inflate for compressed debug sections |
| `src/native/analysis/01_core.inc` | mmap cache, ELF open/reset, sections/phdrs, debug files, cleanup |
| `src/native/analysis/02_metadata.inc` | Summary/security/notes/symbols/relocations/versions |
| `src/native/analysis/04_functions.inc` | Function discovery, discovery cache, ET_REL symbol resolution |
| `src/native/analysis/04_graph_types.inc` | Shared graph/BSim cache layout and version constants |
| `src/native/analysis/05_cfg.inc` | CFG, jump tables, worklists and CFG block limits |
| `src/native/analysis/07_function_queries.inc` | Function/CFG/decompile query JSON emission |
| `src/native/analysis/08_refs_rtti_sig.inc` | CFG-aware refs, RTTI/vtables and FLIRT signatures |
| `src/native/analysis/10_debug_line.inc`, `11_dwarf.inc` | DWARF line/type/location/inline parsing and DWO/altlink handling |
| `src/native/analysis/12_decompiler.inc` | Heuristic structured decompiler |
| `src/native/analysis/13_dispatcher.inc` | Native query dispatcher (included last) |
| `src/native/analysis/14_libs.inc` | Shared-library/dependency resolution and import graph |
| `src/native/analysis/15_similar.inc` | MinHash/BSim similarity and databases |
| `src/native/analysis/16_graph.inc` | Paged reference graph cache and function cache |
| `src/native/analysis/17_ir.inc`, `18_indirect.inc` | IR/dataflow/SSA and indirect-call/vtable resolution |
| `src/native/analysis/19_formats.inc` | `ar`/thin archive parser and archive query |
| `src/native/analysis/20_features.inc` | BTF/CTF/Go/core/foreign readers, diff, patch, annotations, cache GC |
| `src/native/analysis/21_runtime.inc` | Explicit ptrace debug launcher and bounded concrete emulator |
| `src/native/elf.c`, `x86.c`, `symbols.c`, `strings.c` | C fast paths for headers/sections/disasm/catalog |
| `src/tests/elf_tests.blood` | Native Blood tests (unit + integration + CLI/MCP) |
| `bench/` | Benchmark/regression harnesses (`features.py`, `run.py`, `corpus.py`) |

The native analysis engine is a **unity build**: include order in
`src/native/analysis.c` matters. Many helpers are `static` and assume earlier
subsystems are already included. `13_dispatcher.inc` is intentionally last.
When adding a subsystem include, place it after its dependencies and before
`13_dispatcher.inc`; do not create a second translation unit with duplicate
static helpers.

## CLI and MCP parity

Every public feature must work through both interfaces using the same engine
and result model.

For a new query/command:

1. Implement the engine logic in `src/native/analysis/*.inc` (or the relevant
   existing native/Blood layer).
2. Add dispatch in `src/native/analysis/13_dispatcher.inc` if it is an
   analysis query.
3. Add CLI parsing in `src/main.blood` and print via `print_analysis` (or the
   existing answer path).
4. Add the MCP tool schema in `TOOLS_JSON`, a typed `std.Json` argument struct,
   the `known` tool-name allowlist, and the `call_tool` handler in
   `src/mcp/server.blood`.
5. For read-only plugin/query exposure, update the capability allowlist in
   both `src/main.blood` (`query`) and `src/mcp/server.blood`. Do **not**
   expose shell execution, arbitrary command forwarding, patch-apply, debug
   launch or other state-changing operations through the read-only `query`
   capability.
6. Add parity/bound/malformed tests in `src/tests/elf_tests.blood`. Existing
   tests invoke the CLI via `run_rex([...])` and exchange MCP JSON-RPC frames
   via `mcp_exchange` / `frame`.

Keep tool descriptions accurate and keep `src/mcp/server.blood`'s tool list,
argument structs and handler in sync. Existing tests check tool discovery and
structured results.

## Result and safety contract

- All JSON includes `schema_version`. Hex addresses/offsets are canonical
  lowercase `0x...` strings; JavaScript must not lose 64-bit precision.
- Keep file offsets, ELF virtual addresses, and runtime addresses distinct.
  Preserve `file_backed`, `zero_fill`, `unmapped`, `ambiguous` distinctions.
- Preserve provenance and inference labels. Never report “no references” when
  a scan budget/limit made the result incomplete; emit a clear stop reason or
  truncation/limit field.
- Bound every loop, list, allocation, decode and scan. Check arithmetic before
  slicing; use `rex_rd*` helpers; fail cleanly on malformed/truncated inputs.
- Paging cursors must be stable for an unchanged analysis result; reject or
  clearly handle stale/invalid cursors.
- Static commands are read-only and never execute input. The only explicit
  side-effectful/runtime surfaces are:
  - `debug` / MCP `debug_run`: launches a path the caller explicitly names
    under ptrace, with timeout/cleanup; no arbitrary process attach and no
    live memory writes.
  - `emu` / MCP `emulate_function`: bounded concrete interpretation only.
  - `patch preview/apply`: fixed-length copy-only edits; apply verifies an
    identity/token, rejects stale previews and existing output paths, writes a
    temporary file in the destination directory and publishes without
    overwriting; the source is never modified.
  - `annotate` / `unannotate` / `cache gc`: only write the local project/cache
    store, never the analyzed input.
- Error codes are negative `AN_ERR_*` values in
  `src/native/analysis/01_core.inc`, mapped to structured rejection objects in
  `src/analysis/static.blood`. If you add a native error code, add its Blood
  mapping and cover it with a test.

## Key implementation details and gotchas

### Native C / Blood boundary

- `src/analysis/static.blood` exposes:
  - `StaticAnalyzer.query(op, path, a, b, c, name, out)` →
    `rex_analysis_query` in `src/native/analysis/13_dispatcher.inc` (the C
    symbol is linked from the unity build).
  - `X86Decoder` methods in `src/native/x86.c` / `elf.c` / `strings.c` /
    `symbols.c` for fast disassembly, inspection, sections, symbols and
    strings.
- `rex_analysis_query` uses a single global `Analysis G`; one process handles
  one image at a time. `analysis_open()` resets image-specific caches. Do not
  add unsynchronized cross-thread access to `G`; the only current multi-
  threading is the bounded linear-sweep path that uses read-only map data and
  per-thread Capstone handles, merged deterministically.
- `analysis_open_mode(..., 0)` is used for raw/non-ELF-friendly paths such as
  `wstrings`, `search` and `ar`; normal ELF queries use `analysis_open`.
- `buf_*` helpers in `01_core.inc` are the JSON output contract for native
  queries. Use them instead of ad-hoc string building. Remember `buf_key`
  manages comma placement; reuse a fresh `int first = 1` for nested objects.
- Unity-build C is compiled with strict warnings; declare helpers before use
  and avoid new implicit declarations.

### ELF / formats

- `ET_REL` sections have no virtual addresses. `etrel_assign_section_addrs`
  assigns deterministic synthetic addresses starting at `0x10000000` (16-byte
  aligned, bounded below `0x70000000`). Keep `x86.c`, `elf.c` and
  `19_formats.inc`/`01_core.inc` in sync if you change this.
- Relocation-aware ET_REL debug sections are copied and relocated in
  `etrel_relocate_section_copy` before parsing `.debug_*` sections. Preserve
  section-relative values for non-alloc debug sections and synthetic addresses
  for allocated sections.
- `ET_CORE` relies on `PT_LOAD`/`PT_NOTE` and typed `CORE` notes
  (`NT_PRSTATUS`, `NT_PRPSINFO`, `NT_AUXV`, `NT_FILE`, `NT_X86_XSTATE`).
- Compressed debug: `.zdebug_*` (`ZLIB` + 8-byte big-endian size) and
  `SHF_COMPRESSED` zlib are handled by the built-in inflate in
  `00_compress.inc` (no static libz dependency). zstd is detected and reported
  unsupported; keep it bounded and never silently parse compressed bytes as
  plaintext.
- Split DWARF: `.debug_info` skeleton `DW_AT_dwo_name` drives `.dwo` loading;
  variant debug sections use `.dwo` suffixes; `.gnu_debugaltlink` is a
  fallback. `dbg_section`/`dbg_section_variant` in `01_core.inc` are the
  central lookup paths.
- `ar`/thin parsing lives in `19_formats.inc`; support GNU long names, BSD
  `#1/len` names, thin external paths and bounded malformed/truncated results.
- Foreign format adapters (`pe`, `macho`, `aarch64`, `raw`) are explicit,
  bounded and isolated from the x86-64 ELF fast paths. Do not make `inspect`
  auto-detect them.

### CFG, caches and limits

- `AN_MAX_CFG_BLOCKS = 4096` (light CFG discovery uses a smaller cap), and the
  CFG `WorkList`/block table must never grow past its cap. `cfg_split_at` and
  `wl_push` enforce bounds. When touching CFG block/list code, test with a
  large external binary/self-hosted build; previously a >4096-block WorkList
  overflow caused heap corruption.
- Caches are identity-validated (`dev`, `ino`, `size`, `mtime`, `ctime`) and
  schema/versioned. If you change a cached on-disk layout or fingerprint
  meaning, bump the relevant version (`GRAPH_CACHE_VERSION` in
  `04_graph_types.inc`, `FUNC_CACHE_VERSION` in `16_graph.inc`, BSim/signature
  formats where applicable) and update tests. Corrupt/stale caches must fall
  back to recomputation, not crash.
- Cache locations follow `REX_CACHE_DIR`, then `XDG_CACHE_HOME/rex`, then
  `~/.cache/rex`, with fallback under `/tmp`. Project annotations honor
  `REX_PROJECT_DIR`. Keep writes atomic (temp file + rename/link) and bounded.
- `refs` must stay CFG-aware: raw prefilter candidates are only a cheap
  pre-scan; do not reintroduce an unvalidated linear-only public xref path.
- Signature/BSim formats (`REXSIG3`, `REXSIGB1`, `REXBSIM1`) and graph cache
  pages have explicit bounds; preserve deterministic ordering and no
  cross-image address confusion.
- Dependency resolution checks RPATH/LD_LIBRARY_PATH/RUNPATH, `$ORIGIN`,
  `$LIB`, `$PLATFORM`, `/etc/ld.so.cache`, `ld.so.conf` and default paths;
  don't invoke the dynamic loader or execute libraries.

### Performance / benchmark policy

- Keep the demand-driven model: inspect/map/disasm must not initialize CFG,
  DWARF, graph indexing or decompilation. Fast paths (`inspect`, paged
  `funcs`/`func`, `cfg`, `callgraph`, `demangle`, fixture `line`/`dwarf`/
  `inline`, `decompile`, `decompile-all`, `callers`) must remain fast.
- The 150 ms gate applies to every task in
  `python3 bench/features.py --runs 15 --slow-runs 3`.
- Do not benchmark REX against itself. Do not add `build/rex` as a target to
  benchmark scripts or generated corpus reports. Use external binaries or
  generated external fixtures.
- Avoid unbounded whole-file copies; use the mmap cache and bounded pread /
  range reads. Record peak RSS/work counters when changing hot/large paths.
- `analyze --timeout-ms N` / `REX_TIMEOUT_MS` sets a deadline and reports
  `timed_out`/`timeout_ms`; preserve cancellation/progress semantics.
- `analyze --threads N` / `REX_THREADS` is bounded (1..8) and only activates
  above the workload threshold; keep deterministic merge order and per-thread
  Capstone handles.

### Blood language conventions

- Blood is strict: strings do not support `+`; use interpolation or
  `std.bytes.Bytes` + `into_str`. `let` bindings are used with mutable field
  access in existing code; follow surrounding style.
- Functions with mutating parameters require `mut` at the call site and in
  the signature (for example `put_ascii(mut image, ...)`). `std.test.TempDir`
  is not a `str`; use `dir.join("filename")?` for files and `dir.join(".")?`
  when a directory path string is needed.
- In tests, `run_rex(move args)` consumes its `Vec<str>` argument. Avoid
  moving an array literal in a loop; use separate calls or `.clone()` where
  the type matches. Keep tests using `TempDir` + `defer dir.close_quiet()`.
- Keep `src/tests/elf_tests.blood` tests deterministic and self-contained;
  external tools (`clang`, `clang++`, `objcopy`, `ar`, `go`, `python3`) are
  used conditionally/with `CHILD_TIMEOUT` in existing tests.

## Testing new features

At minimum, cover:

1. **Happy path**: CLI and MCP return the expected fields/semantics.
2. **Malformed/truncated input**: bad headers, bounds, truncation, bad
   cursors/filters; return structured rejection or partial/truncated result
   without crashes/hangs.
3. **Bounds**: pagination cursor/limit, output caps, timeout/step/block/byte
   limits, cache corruption/staleness fallback.
4. **Evidence/provenance**: source/confidence/limit/validation fields remain
   accurate; inferred results are labeled.
5. **Parity**: identical semantics through CLI and MCP where the feature is
   exposed through both.

Use `blood test --engine native` after building. Before finishing, run the full
gate commands above and inspect failures rather than only checking exit codes.
If a test is flaky or host/tool-dependent, make it conditional in the same
style as existing Go/clang/objcopy tests.

## Scope boundaries

- Primary supported target: little-endian Linux x86-64 ELF. Do not silently
  claim full support for other architectures/formats; foreign adapters are
  explicit (`foreign --format ...`).
- Do not add arbitrary process attach, live memory writes, shell/command
  forwarding, or implicit execution to static queries.
- Do not add a GUI, remote debugging, persistent multi-user project service,
  PE/Mach-O/AArch64 primary analysis, or unrelated format architectures as a
  side effect of a focused change.
- Preserve CLI/MCP JSON compatibility unless a schema change is intentional
  and documented (schema/version bump where appropriate; update README,
  CHANGELOG and tests).

## Local workflow / commit hygiene

- Keep `memory.md` updated as a local untracked diary after breakthroughs and
  verification results; never commit it.
- `PLAN.md`, `.vscode/`, `opencode.json`, `bench/results/`, `build/`,
  `benchmark/` and generated caches are ignored/local; do not commit them.
- Keep commits focused: code + tests in one change, docs/CHANGELOG in a
  separate docs commit when practical. Do not push, tag or release unless the
  user explicitly asks.
- Rebuild `build/rex` after edits before running integration tests or
  benchmarks. Do not leave generated binaries or result files staged.
- If a verification command cannot run in the current environment, record the
  exact command and reason in `memory.md`/your summary and run the remaining
  static checks (`blood check`, `blood lint`).

## Definition of done

A change is done only when:

- behavior is bounded, read-only unless explicitly a runtime/patch/annotation
  feature;
- CLI and MCP are consistent (or the change is explicitly one-interface-only
  and documented);
- malformed/limit/provenance tests exist and pass;
- `blood check`, `blood lint`, static build, and the full native test suite
  pass;
- benchmark gate remains green with no self-binary benchmark target;
- README/CHANGELOG are updated when user-visible behavior changes.
