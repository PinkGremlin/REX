# Changelog

All notable changes to REX are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Recursive stripped-binary function discovery from entry/init/PLT/symbol seeds:
  follows direct calls and executable immediate/RIP-relative targets, adds
  discovered functions (including entry-passed `main`) to the shared function
  index during `analyze`, and exposes explicit `funcs --discover` / MCP
  `list_functions(discover:true)`.
- `function_info` call-target cap (128) with `call_targets_truncated`, and
  stripped-static stack-canary code-pattern fallback in `summary`.
- DWARF4 `.debug_loc` and DWARF5 `.debug_loclists` location-list decoding with
  `locations` arrays in `dwarf` output, plus `inline` queries reconstructing
  inlined call frames, concrete parameters and in-scope variable locations.
- Exact masked FLIRT-style byte-pattern signatures (`REXSIG2`/`flirt-bytes`)
  with wildcarded relative displacements/addresses and function-length gating;
  signatures now reject byte-level mismatches instead of matching token hashes.
- Rust v0 demangling coverage for common path/type/impl/generic forms, Rust
  legacy/Itanium handling, and Go symbol normalization (middle-dot, `%xx`
  escapes and ABI suffixes); `summary` now reports Go build ID, version,
  buildinfo/module info and Go section sizes.
- External `.gnu_debuglink` debug-info loading with CRC32 verification,
  DWARF range-list decoding, inline call-site DIEs, and stack-local/return-cast
  recovery in heuristic pseudocode.
- Stripped-binary coverage analysis (`analyze`) with bounded linear
  executable-segment sweeps, `endbr64`/call-target discovery, Itanium C++ and
  legacy Rust demangling, RTTI/vtable recovery from symbols or relocations,
  and FLIRT-style normalized function signatures (`sig make`/`match`).
- Split the static engine into a unity build of subsystem `.inc` files under
  `src/native/analysis/` while preserving single-translation-unit inlining and
  fast-path latency.
- Static ELF analysis engine (`src/native/analysis.c`) with paginated
  `summary`, `segments`, `relocations`, `dynamic`, `notes`, `plt`, `bytes`,
  `search` and `wstrings` queries, exposed through both CLI and MCP with
  structured error mapping.
- Function discovery from symbols, `.eh_frame` FDEs, entry/init arrays and PLT
  stubs, plus `funcs`/`func`/`cfg`/`callgraph` and `refs` commands and matching
  MCP tools (`list_functions`, `function_info`, `function_cfg`, `callgraph`,
  `references`).
- Recursive-descent CFG builder with call/import/indirect-call classification
  and PIC-relative switch jump-table recovery, including case target mapping.
- Indexed references combining executable operand sweeps, containment function
  attribution, relocation (RELA/REL/RELR) data references and aligned absolute
  pointer values in allocated data sections.
- DWARF `.debug_line` address lookup (`line`) and `.debug_info` parsing
  (`dwarf`) for compilation units, structs/classes/unions/enums/typedefs,
  members, subprogram bounds, variables, declaration lines and simple location
  expressions (address/register/frame-relative), including DWARF 4/5 forms.
- Heuristic C-like decompiler (`decompile`) with per-line VA provenance,
  explicit labels/goto fallback, recovered switch statements, and DWARF-aware
  signatures, parameter names, struct member fields and global variables.
- UTF-16LE string pagination (`wstrings`) and raw substring/hex/symbol search
  on both ELF and arbitrary files.

### Changed

- Added native C fast paths for `inspect`, disassembly, sections, symbols,
  functions, imports and strings, with shared mmap caching and byte-for-byte
  parity tests against the Blood reference paths.
- Reworked the SIMD string scanner to skip short printable runs with bit
  operations and scan up to 4 MiB per page without per-row copies.
- Added one-page MCP prefetching, streaming native output, an allocation-free
  discovery/tool response path, and a C stdin line reader for the MCP loop.
- Reduced CLI startup work by avoiding argument-vector and response-buffer heap
  allocations on common inspect, disassembly and catalog queries.

- Added a page-local `funcs` fast path that radix-sorts compact `(address,
  symbol-ref)` keys and merges them with `.eh_frame_hdr`, PLT and seed streams;
  it preserves exact row parity with the complete function table on `perf` and
  `libLLVM.so`, including init-array and PLT sources.
- Removed quadratic duplicate checking from PLT stub collection and switched
  the fast function page sort to an 11-bit radix pass, bringing first-page
  `funcs` latency down to the 0.x ms range on `perf` and around 1 ms on
  `libLLVM.so`.

### Fixed

- Fixed an MCP server segfault when a raw query (`search`/`wstrings`) ran
  before an ELF query on the same path in a fresh server session. Raw queries
  left lazy header flags unset while marking them loaded, so the next ELF query
  dereferenced a null program-header table; transitioning from raw to ELF now
  resets lazy state and `load_phdrs` ignores unparsed images. Added a
  regression test.
- Fixed `bytes`/`read_bytes` emitting invalid JSON when the ASCII dump contained
  `"` or `\`, which made MCP clients reject or stall on responses covering such
  bytes. The ASCII field now escapes both characters; added a regression test.

### Performance

- Added `bench/features.py` for repeatable first-answer and whole-binary
  analysis benchmarks. Current pinned checks on `a456a4d` show no regression
  on `bench/run.py` traversals and sub-millisecond static first pages (`funcs`
  0.53 ms on `perf`, 0.86 ms on `libLLVM.so`; `func`/`cfg`/`callgraph` ~0.45 ms;
  `dwarf`/`line`/`inline` ~0.3 ms; `decompile` ~0.43 ms). Whole-binary
  `analyze`/`funcs --discover` are bounded at ~0.3-0.4 s on `build/rex`, and
  `refs` remains a whole-executable sweep (~7 ms on `ls`, ~189 ms on `perf`).
- Paired against `v0.1.0` on the same host: CLI first answers improved
  1.08-1.17x; full `libLLVM.so` MCP traversals improved up to 1.9x for strings,
  1.23x for symbols, 1.51x for imports and 1.13x for functions.
- New static first pages (pinned local runs): `funcs` 16 rows on `/usr/bin/perf`
  ~0.6 ms, `func`/`cfg` on a `perf` function ~0.6-0.65 ms, and first `funcs`
  page on `libLLVM.so` ~1.0 ms.

## [0.1.0] - 2026-12-27

First public pre-release of REX, a headless ELF reverse-engineering engine for
AI agents.

### Added

- ELF64 x86-64 header inspection, validation and `ET_EXEC`/`ET_DYN` support.
- Bounded `PT_LOAD` virtual-address mapping with file-backed, zero-fill,
  unmapped and ambiguous results.
- Paginated section, symbol, function, dynamic import and printable-ASCII
  string views with cursor continuation and exact-name symbol filtering.
- Reverse file-offset to virtual-address mapping.
- Bounded Intel-syntax disassembly with original bytes, file offsets,
  instruction provenance and explicit stop reasons.
- Direct operand cross-reference scanning for executable segments with
  RIP-relative, immediate/branch and absolute-memory classification.
- Self-contained stdio MCP server with `inspect`, `map_address`,
  `map_file_offset`, `disassemble`, `browse_elf` and `find_xrefs` tools.
- Compact JSON serialization, bounded output buffers and large-result
  streaming without duplicate text fallbacks.
- Native SIMD string and symbol scanners with parity tests against the Blood
  reference serializers.
- Reproducible static Linux x86-64 build using vendored Capstone 5.0.9
  headers, archive and license.
- Comparative GNU/LLVM benchmark harness and `perf` profiling driver.
- GitHub Actions build, test, artifact and tagged-release workflow.
- Contributing guide, code of conduct, security policy and private
  vulnerability reporting form.

### Security

- Enabled GitHub private vulnerability reporting for the repository.
- Added secret scanning and push protection configuration guidance.
- Documented the static glibc tradeoff and rebuild policy in `SECURITY.md`.

### Known limits

- Decompilation, runtime debugging, binary comparison and copy-only patching
  are not implemented yet.
- `find_xrefs` is a linear operand sweep and may report constants or lose
  alignment after embedded data.

[Unreleased]: https://github.com/PinkGremlin/REX/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/PinkGremlin/REX/releases/tag/v0.1.0
