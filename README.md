<h1 align="center">REX</h1>

<p align="center"><strong>Headless binary analysis for AI agents.</strong></p>

<p align="center">
  <a href="https://github.com/PinkGremlin/REX/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/PinkGremlin/REX/actions/workflows/ci.yml/badge.svg?branch=master"></a>
  <a href="https://github.com/anomalyco/blood"><img alt="Blood 0.0.23" src="https://img.shields.io/badge/Blood-0.0.23-5b4b8a?style=flat-square"></a>
  <img alt="Linux x86-64" src="https://img.shields.io/badge/platform-Linux%20x86--64-2f6f44?style=flat-square">
  <img alt="CLI and MCP" src="https://img.shields.io/badge/interface-CLI%20%2B%20MCP-0b5cad?style=flat-square">
  <a href="LICENSE"><img alt="Apache License 2.0" src="https://img.shields.io/badge/license-Apache%202.0-d22128?style=flat-square"></a>
  <img alt="Pre-1.0" src="https://img.shields.io/badge/status-pre--1.0-c46a00?style=flat-square">
</p>

REX gives people and coding agents a compact, read-only static analysis engine
for ELF, PE/COFF, .NET CLR, PDB, Mach-O and bytecode/container formats. ELF has
the deepest coverage across x86-64, x86-32, ARM/Thumb and AArch64; Windows
coverage includes deep PE metadata, COFF objects/import libraries, .NET CLR
metadata and CIL decoding, bounded standalone PDB symbols/types/source lines,
an MSVC C++ demangler and PE32/PE32+ code analysis. Thin x86-64 Mach-O deep
analysis covers segments/sections, symbols, dyld exports, bind/weak/lazy
imports, chained fixups, relocations, function starts and build/security
metadata and Objective-C 2.0 classes/methods/ivars/properties/protocols/
categories with chained-fixup pointer decoding. Java class files, DEX,
WebAssembly and .NET IL support bounded bytecode listing, disassembly, CFG
recovery and heuristic pseudocode through `bytecode`. Results are structured and bounded rather than dumping an entire
binary into context.

REX is written in [Blood](https://github.com/anomalyco/blood) with small native
C helpers for Capstone bindings and hot SIMD scanning paths. Static analysis
never executes the input.

## Contents

- [Highlights](#highlights)
- [Quick start](#quick-start)
- [MCP integration](#mcp-integration)
- [Commands](#commands)
- [Output contract](#output-contract)
- [Architecture](#architecture)
- [Performance](#performance)
- [Testing](#testing)
- [Security](#security)
- [Contributing](#contributing)
- [Changelog](#changelog)
- [License](#license)
- [Scope and limits](#scope-and-limits)

## Highlights

| Capability | What REX returns |
|---|---|
| ELF inspection | Type, architecture, entry point and header metadata |
| Address mapping | Virtual address ↔ file offset, with zero-fill, unmapped and ambiguous distinctions |
| Disassembly | Intel-syntax instructions with address, file offset, original bytes and operands |
| Sections and symbols | Paginated sections, symbols, defined functions and dynamic imports |
| Strings | Section-aware ASCII and UTF-16LE string segmentation in non-executable file-backed sections (whole-file for raw/non-object files) with file offset, VA, section, encoding, length, preview and boundary information |
| Static ELF model | Summary/security hardening, segments, relocations, dynamic tags, notes, PLT/GOT and raw byte reads |
| Search | Genuine ASCII/UTF-16LE substring search, symbol/import names, raw hex bytes, instruction-pattern search with wildcards and `->import` resolution, constant/immediate/displacement search and string-to-reference accounting |
| Functions and CFG | Multi-evidence discovery from symbols/FDEs/entry/init/ctor arrays/PLT plus relocations, bounded aligned data/vtable pointers, Go `.gopclntab` names, recursive stripped-binary call/immediate/`endbr64`/gap recovery (`analyze`/`funcs --discover`), 100% disjoint `.text` range coverage, per-source discovery diagnostics, cross-block jump-table recovery (4/8-byte plus byte/word relative-base and PIC base+index variants, bounded computed-goto propagation), unresolved jump evidence (`unresolved_jump_sites`), paged CFG, call graph with resolution confidence and reverse `callers` |
| References and index | CFG-validated `refs`/`xrefs` with call/branch/switch-table/data/code roles plus vtable-dispatch `virtual_call` hits, target-kind classification (`function`, `string`, `global`, `typeinfo`, `type_name`, `vtable`, `data`/`rodata`/`bss`, `import`, `library`), relocation/pointer data refs, paged persistent whole-program reference-graph cache (`index`/`graph`) across sessions with `virtual_call`/`vtable_reference`/`dependency_import` edges, per-function BSim fingerprints, cache-reusing `refs` provenance, and bounded dependency resolution (`deps`/`resolve`) with `/etc/ld.so.cache`, `$LIB`/`$PLATFORM`, shared-library symbol/version matching and diagnostics |
| Debug info and types | DWARF line/range/location lists, `.debug_info` units/types/subprograms/variables/fields, inline call-site frames with in-scope variable locations, external `.gnu_debuglink` files, and standalone PDB 7.0 streams/modules/sections/symbols/aggregate fields/enumerators/C13 source lines |
| Symbols and C++ data | Itanium C++, legacy Rust, Rust v0 and bounded MSVC C++ demangling, Go symbol normalization and build metadata, RTTI/vtable recovery (symbols or relocations), and exact masked FLIRT-style byte-pattern signatures |
| Windows static formats | PE32/PE32+ deep metadata (Rich header, resources/version/manifest, delay imports, load config/CFG, debug/RSDS, TLS, `.pdata` unwind, certificates, forwarded/ordinal exports), COFF objects/import libraries/archives, .NET CLR metadata and CIL, standalone PDB symbols/types/lines, and Windows API prototypes in the decompiler |
| Mach-O static analysis | Thin/fat headers, segments/sections, dylibs, symbols, GOT/PLT, function starts, build/source versions, header security flags, dyld export trie, bind/weak/lazy imports, chained-fixup imports, relocations, code signature/UUID, catalog views (`sections`/`symbols`/`imports`/`functions`) and paginated Objective-C 2.0 metadata (`objc`/`objc_info`: classes, superclasses, methods including relative lists, metaclass class methods, ivars, properties, protocols, categories, selector refs and chained-fixup pointer decoding) |
| Similarity and signatures | BSim-style structural + mnemonic MinHash similarity ranking (`similar`), persistent cross-binary BSim fingerprint DBs (`bsim build`/`bsim`, `similar --db`), and FLIRT-style signatures (`sig`) with 8192-byte full-length wildcard patterns, length ranges, CRC32/tail checks, arbitrary `??` patterns, and both REXSIG3 text and native REXSIGB1 binary databases |
| IR and dataflow | Compact per-function semantic IR (`ir`/`dataflow`) with register/flags defs/uses, implicit operands, SSA-style reaching definitions, live-out register/flag analysis, constant/origin/width/sign-extension/type propagation, memory access class (local/global/heap/aliased) and block-local memory SSA versions, stack-slot widths/types/address-taken state, struct field offsets, pointer-argument and return-width inference (used by the decompiler), value numbering, constant-fold/dead-def/unreachable accounting, resolved IAT/GOT/branch/import indirect call targets with import/library names and prototype arity, per-call `call_confidence`, `receiver_origins`/`vtable_slot` dispatch evidence, measurable `lift_coverage` (full/partial/unsupported mnemonics), and self-verification failures with per-row `semantic`/`lift`/`type`/`confidence`/`provenance` |
| Exception edges | `.eh_frame` LSDA call-site/landing-pad parsing (`eh_call_site`, `eh_landing_pad`, `eh_cleanup`) surfaced in CFG blocks/top-level `eh_edges`, graph edges, and marked synthetic decompiler fallback annotations |
| Pseudocode | Structured heuristic C-like decompilation (`if`/`else`, `while`/`break`/`continue`, `switch`, annotated shared-goto fallbacks) with bounded value/expression recovery (args, stack slots, fields, derefs, arithmetic, scalar SSE/floating point, division/bit ops, call args/results), readable deterministic naming policy, PE Win64 typedef/struct preambles and inferred field structs, call-temp folding into calls, argument-count trimming, forwarded parameter and variadic-format inference, materialized multi-write locals, direct epilogue returns and branch-join values, structured `variables` metadata (`arg_index`, `stack_offset`, type/size), use-based pointer/narrow/bool type inference, DWARF names/types, compiler ABI clear-run suppression, hidden extern globals and local-call prototypes, per-line VA provenance/confidence and self-verification failures that downgrade status, paged/resumable output, bulk `decompile_all`, string/immediate annotations and return casts. DecBench comparison and wrapper: [`DecBench.md`](DecBench.md), `bench/rex_decbench_wrapper.py`; readability metrics: [`bench/DECOMP_QUALITY.md`](bench/DECOMP_QUALITY.md) |
| Bytecode analysis | `bytecode` lists and decodes JVM class, DEX and WebAssembly methods/functions: instruction stream with offsets/bytes/operands and resolved constant-pool/member references, CFG blocks/edges/switch and exception-handler recovery, and bounded heuristic pseudocode, with the same JSON through CLI and MCP |
| Multi-architecture ELF / PE | ELF32/ELF64 x86, x86-64, ARM/Thumb and AArch64 disassembly, CFG/functions, IR/dataflow, refs/callers/graph and heuristic decompilation; generalized ET_REL relocations; PE32 i386 and PE32+ x86-64 section-backed code analysis |
| Agent interface | One binary serving both a CLI and a stdio MCP server |
| Fast build | Statically linked executable with vendored Capstone archive |

Every public analysis query is available through both the CLI and MCP, using the
same engine and result model.

## Quick start

Requirements:

- Linux x86-64
- [Blood v0.0.23](https://github.com/anomalyco/blood/releases/tag/v0.0.23)
- Clang 16 or newer
- Git

Capstone 5.0.9 headers and the x86 static archive are vendored in
`vendor/capstone/`; a system Capstone installation is not required.

```sh
blood check
blood lint
blood test --engine native
tools/build-static.sh
./build/rex --version
```

`tools/build-static.sh` produces a statically linked `build/rex`. The default
`blood build --release -o build/rex` produces a dynamically linked glibc
binary and still links Capstone statically from the vendored archive.

Static linking removes dynamic-loader startup work. The tradeoff is a larger
binary and the need to rebuild after glibc security updates.

## MCP integration

Start the local stdio server directly:

```sh
./build/rex mcp
```

Register it with OpenCode from the repository root:

```sh
opencode mcp add rex -- ./build/rex mcp
opencode mcp list
```

Or use a standard local-server configuration:

```json
{
  "mcpServers": {
    "rex": {
      "command": "/absolute/path/to/rex",
      "args": ["mcp"]
    }
  }
}
```

The server supports the `2025-11-25` initialize handshake and `2026-07-28`
discovery. Large results are sent once as `structuredContent` and streamed
directly to stdout; small results also include a text fallback. Protocol stdout
is reserved for MCP messages and diagnostics go to stderr.

| MCP tool | Purpose |
|---|---|
| `inspect`, `map_address`, `map_file_offset`, `disassemble` | Header inspection, VA/file-offset mapping and bounded disassembly for supported x86-64 images |
| `detect_format`, `pe_info`, `macho_info`, `objc_info`, `coff_info`, `clr_info`, `pdb_info`, `archive_members`, `zip_entries`, `apk_info`, `dex_info`, `java_class`, `wasm_info`, `bytecode` | Format detection, Windows/Mach-O/container metadata, Objective-C metadata, PDB/CLR/COFF analysis, archive/package catalogs and bytecode listing/disassembly/CFG/pseudocode |
| `browse_elf`, `find_xrefs` | Legacy catalog pages (sections, symbols, functions, imports, strings) and executable operand xrefs |
| `summary`, `segments`, `relocations`, `dynamic`, `notes`, `plt` | Format-native metadata model for ELF, PE and Mach-O (hardening, sections/segments, relocations, imports/exports/dylibs, notes/debug directory, resolved PLT stubs) |
| `list_functions`, `function_info`, `function_cfg`, `callgraph`, `callers` | Discovered functions (with substring/ignore_case filters), per-function summaries, paged recovered CFGs, bounded direct call graph and reverse direct call/tail-jump/import-slot call sites (target by VA or name) |
| `references` | Executable xrefs attributed to functions plus relocation/pointer `data_refs` |
| `read_bytes`, `search`, `wstrings`, `search_constants`, `search_instructions`, `find_string`, `find_function`, `lookup_symbol`, `caller_args` | Bounded byte reads, string/symbol/hex search, UTF-16LE string pages, constant/instruction intent search, one-call string→function joins, first-class code/import/data symbol lookup and call-site argument recovery |
| `line`, `dwarf`, `decompile`, `decompile_all`, `inline` | DWARF or PDB C13 source-line lookup, DWARF units/types/variables/ranges/locations, pageable heuristic C-like pseudocode (single function or function pages) and reconstructed inlined call frames |
| `analyze`, `vtables`, `demangle`, `signatures`, `similar_functions`, `bsim_build`, `build_index`, `reference_graph`, `ir_function`, `dataflow_function`, `dependencies`, `resolve_imports`, `diff_binaries`, `annotate`, `list_annotations`, `delete_annotation`, `patch_preview`, `patch_apply`, `emulate_function`, `debug_run`, `cache_gc`, `query`, `btf`, `ctf`, `go_symbols`, `core_dump`, `debug_info`, `inspect_foreign` | Coverage, RTTI/vtables, demangling/signatures, similarity/BSim, persistent graph cache, IR/dataflow, dependency resolution, diff/patch/annotation workflows, bounded emulation/debug launch, cache GC, capability-scoped queries and additional metadata readers |
| `coverage_gaps`, `list_store`, `read_artifact`, `read_decompilation`, `start_sweep`, `sweep_job_status`, `read_sweep_page`, `cancel_sweep` | Page through unexplored executable ranges with reasons, list/reload SHA-256-identified durable artifacts and cache files, and run resumable detached sweep jobs with progress, paged results and replayable `next_call` continuations |

Legacy `browse_elf` symbol/function/import views reflect ELF symbol tables and return
`no_symbol_table` when none exist; use `list_functions`/`analyze` for discovered
function boundaries in stripped binaries. `find_xrefs` is the original one-shot
linear sweep; prefer `references` for cursor pagination, function attribution and
relocation/pointer `data_refs`. `disassemble` remains capped at 128 instructions;
use `function_cfg` for whole-function instructions/CFG, `read_bytes` for raw data,
and `search` for server-side string/byte/symbol lookup.

## Commands

```sh
# Header
./build/rex inspect ./program --json
./build/rex detect ./program.exe
./build/rex pe ./program.exe
./build/rex macho ./program.o
./build/rex objc ./program.macho --limit 16
./build/rex coff ./program.obj
./build/rex clr ./managed.exe --limit 16
./build/rex pdb ./program.pdb --name main
./build/rex line ./program.pdb --va 0x1020
./build/rex apk ./application.apk --limit 32

# Address and file-offset mapping
./build/rex map ./program --va 0x401000 --json
./build/rex map ./program --offset 0x3e4 --json

# Bounded disassembly (Intel syntax)
./build/rex disasm ./program --va 0x401000 --count 32 --json

# Paginated catalog views
./build/rex sections ./program --limit 16
./build/rex symbols ./program --limit 16
./build/rex functions ./program --limit 16
./build/rex imports ./program --limit 16
./build/rex strings ./program --limit 16

# Continue a page with the returned cursor
./build/rex symbols ./program --limit 16 --cursor 0x300000000

# Exact symbol lookup
./build/rex functions ./program --name main

# CFG-validated references to an ELF virtual address (xrefs is an alias)
./build/rex xrefs ./program --va 0x310030 --limit 64
./build/rex refs ./program --va 0x310030 --limit 64

# Compact IR/dataflow view of a function (`dataflow` is an alias)
./build/rex ir ./program --va 0x401000 --limit 512
./build/rex dataflow ./program --va 0x401000 --limit 512

# Static ELF model
./build/rex summary ./program
./build/rex segments ./program
./build/rex relocs ./program --limit 32
./build/rex dynamic ./program
./build/rex notes ./program
./build/rex plt ./program --limit 32
./build/rex bytes ./program --va 0x401000 --length 32

# Search and wide strings
./build/rex search ./program --string usage
./build/rex search ./program --symbol main
./build/rex search ./program --bytes 4889e5
./build/rex wstrings ./program --limit 16
./build/rex search-constants ./program --value FNV_OFFSET --limit 8
./build/rex search-instructions ./program --pattern 'call ->CreateFileW'
./build/rex find-string ./program --substring usage --limit 8
./build/rex find-function ./program --substring puts --kind import --ignore-case
./build/rex caller-args ./program --name puts --limit 8

# Functions, CFG, call graph and references
./build/rex funcs ./program --limit 16
./build/rex funcs ./program --name handler --substring --ignore-case
./build/rex func ./program --va 0x401000
./build/rex cfg ./program --va 0x401000 --limit 128
./build/rex callgraph ./program --va 0x401000 --depth 2 --limit 64
./build/rex callers ./program --va 0x401000 --limit 32
./build/rex refs ./program --va 0x401000 --limit 32

# Debug information, types and heuristic pseudocode
./build/rex line ./program --va 0x401000
./build/rex dwarf ./program --name Point --limit 16
./build/rex inline ./program --va 0x401000
./build/rex decompile ./program --va 0x401000 --line-limit 512
./build/rex decompile ./program --va 0x401000 --line-start 512 --line-limit 512
./build/rex decompile-all ./program --limit 4 --line-limit 128

# JVM class, DEX and WebAssembly bytecode analysis
./build/rex bytecode ./A.class
./build/rex bytecode ./A.class --method add --line-limit 128
./build/rex bytecode ./classes.dex --index 0
./build/rex bytecode ./module.wasm --name add

# Stripped coverage, durable artifacts/jobs, RTTI/vtables, demangling, similarity, signatures and shared libraries
./build/rex analyze ./program
./build/rex coverage ./program --limit 64
./build/rex decompile ./program --va 0x401000 --save --label main-view
./build/rex read-decompilation decomp-...
./build/rex store --filter main-view
./build/rex sweep start ./program
./build/rex sweep status sweep-...
./build/rex sweep page sweep-... --cursor 0x0 --limit 64
./build/rex sweep cancel sweep-...
./build/rex vtables ./program --limit 32
./build/rex demangle _ZNSt6vectorIiSaIiEE9push_backEOi
./build/rex similar ./program --va 0x401000 --limit 16 --min-score 40
./build/rex sig make ./lib.so --out lib.sig
./build/rex sig match ./program --db lib.sig
./build/rex index ./program [--rebuild]
./build/rex graph ./program --va 0x401000
./build/rex graph ./program --kind vtable --limit 16
./build/rex deps ./program --limit 32
./build/rex resolve ./program --name printf
```

Use `--json` for explicit JSON output on commands that accept it; REX's JSON is
always compact. `--va` and `--offset` take `0x`-prefixed hexadecimal values.
Page limits are bounded; endpoints return `stop_reason` and an optional
`next_cursor`.

## Output contract

- Addresses, offsets, sizes and spans are hexadecimal strings (`"0x..."`) so
  JSON clients retain all 64 bits.
- List responses contain `items`, `stop_reason` and, when more records remain,
  `next_cursor`. Treat cursors as opaque values returned by REX.
- Compact output omits default values: `false` boolean flags, `name_encoding`
  when it is `"utf8"`, `length` on an untruncated string preview, and a separate
  symbol `va` when it duplicates `value`. Non-UTF-8 ELF names are hex-encoded
  and carry `"name_encoding":"hex"`.
- Defined symbols in allocated sections use `value` as their virtual address.
  Undefined dynamic imports keep their unresolved value and section `0`.
- Errors use structured `{ "code", "message" }` objects. In the CLI they are
  written to stderr; MCP tool failures set `isError` with the same JSON in the
  text content.
- `references` returns executable operand matches in `items` and data
  references in `data_refs` (`relative_relocation`, `symbol_relocation` and
  absolute `pointer` rows). `data_refs_truncated` and `data_scan_limited`
  report result/page or pointer-scan-budget limits.
- `dwarf` records carry a `kind` (`struct`, `union`, `class`, `enum`,
  `typedef`, `base`, `pointer`, `array`, `subprogram`, `variable`,
  `inlined_subroutine` and related tags), DIE `offset`, compilation-unit index,
  optional `low_pc`/`high_pc`/`ranges`, `decl_file`/`decl_line`,
  `location_kind`/`location` or `locations` lists, call-site metadata for
  inlined DIEs, and resolved `type` and `members` where available.
- `inline` returns `{va, function, found, frames}` where each frame includes
  inline DIE bounds/call site, parent, concrete parameters and variables with
  `in_scope` and the active `location_kind`/`location` (plus full `locations`).
- `signatures` (`sig`) uses the `flirt-bytes` database format: exact
  96-byte-prefix masked patterns with wildcards for relocation/control-flow
  displacements, function length gating and `??` wildcard display.
- A bounded result is not a claim that the entire binary was analyzed.
  `stop_reason` distinguishes `end`, `page_limit`, `scan_limit`, mapping
  limits, and undecodable input.

## Architecture

```text
src/main.blood              CLI parser and output
src/elf/image.blood         ELF validation, PT_LOAD mapping, query dispatch
src/elf/catalog.blood       Sections and Blood-page symbol/string scanners
src/analysis/disasm.blood   Bounded Capstone disassembly
src/analysis/xrefs.blood    Executable-segment cross-reference scanner
src/serialize.blood         Compact JSON serializers and escaping
src/mcp/server.blood        Stdio JSON-RPC MCP server and tool dispatch
src/native/rex_common.h     Shared SIMD, JSON, mapping-cache and UTF-8 helpers
src/native/x86.c            Capstone decode, disassembly and xref fast paths
src/native/strings.c        Section-aware ASCII/UTF-16LE string scanner and JSON row emitter
src/native/symbols.c        Symbol-table scanner and JSON row emitter
src/native/elf.c            Inspect/sections fast paths, native output and MCP I/O
src/native/analysis.c       Unity entry point for the static analysis engine
src/native/analysis/*.inc   Engine subsystems (core/ELF, architecture decode,
                            unwind/PLT, functions/CFG, queries, refs/RTTI/signatures,
                            search, debug line, DWARF, decompiler, IR/indirect,
                            bytecode JVM/DEX/WASM, dispatcher)
src/analysis/static.blood   StaticAnalyzer FFI wrapper and error mapping
src/tests/elf_tests.blood   Native Blood tests (unit + CLI/MCP integration)
tools/static-cc.sh          Clang wrapper that adds -static at link time
tools/build-static.sh       Reproducible static release build
vendor/capstone/            Pinned Capstone 5.0.9 x86 archive, headers, license
bench/run.py                Comparative benchmark harness
bench/profile.py            perf record/stat driver for MCP traversals
```

The Blood implementation is the reference path. The native C fast paths must
match its output byte-for-byte; parity tests cover strings, escaping, window
crossings, symbols, functions, imports, sections, disassembly, pagination and
name filters.

The first-class import-slot model lives in `src/native/analysis/03b_imports.inc`
and is lazily built and sorted by slot VA from PE IAT/delay imports, ELF
GOT/PLT/dynsym imports, and Mach-O dyld binds/GOT/stubs/undefined symbols.
Import rows carry library, ordinal/hint, slot and RVA metadata; slots are
addressable by `refs`/`find_xrefs` and `callers`. Unity-build internal lookup
helpers (not exported as a public ABI) are `ensure_imports_loaded()`,
`import_find_slot()`, `import_find_stub()`, `import_find_name_exact()`,
`import_find_name_substr()`, `imp_source_name()` and
`imp_emit_import_fields()`; they are shared by `find_function`,
`search_instructions`, `search_constants`, `caller_args`, `refs` and `callers`.

Bulk `strings`, symbol, section, inspect and disassembly queries use native
fast paths that keep file mappings cached, write compact JSON directly into
bounded buffers, and filter short printable runs with bit operations before
emitting rows. Traversal pages are prefetched while the client parses the
previous page, and large MCP responses stream the native buffer without an
extra allocation, UTF-8 validation pass, or copy. Bounded queries read only
the header, table or range needed; no whole-binary index is built for
`inspect`, `map`, `disasm` or a single page.

The static analysis engine is kept as a unity build split into subsystem files
under `src/native/analysis/`; `src/native/analysis.c` only includes them in
order. This keeps cross-subsystem helpers inlinable without cross-translation-
unit call overhead while avoiding a single 10k-line source file.

`analyze` populates the shared MCP function index with recursively discovered
call/immediate/endbr targets and reports `discovered_functions`,
`immediate_targets` and `discovery_limited`; one-shot CLI users can request the
same expanded inventory with `funcs --discover` or MCP `list_functions` with
`discover:true`. Discovered bounds are normalized so the sorted function table is
disjoint and covers every executable section continuously: verified alignment
padding (NOP/`int3`/zero bytes) between functions is absorbed into the preceding
function range, while any remaining non-padding gap is recursively scanned and
promoted to a `sources:["gap"]` function. Direct call targets from the linear
sweep seed discovery even when their callers are in cold/unreachable partitions,
static `.init_array`/`.fini_array` entries are collected for non-dynamic
executables, and byte/word-bounded jump tables (`movzx`/`and`) are recovered with
cross-block register/index propagation (preserving callee-saved bases over calls).
Constant immediates and internal IBT `endbr64` landing pads are rejected as
false function starts. `analyze` reports the same `discovered_functions` count
regardless of whether function queries expanded the table first. Cold
`func`/`cfg`/`decompile` queries on addresses without symbol/FDE coverage expand
the discovered table before resolving, so results no longer change after
`analyze`. `function_info` caps its `call_targets` list at 128 entries and
sets `call_targets_truncated` when more exist. `function_cfg` pages blocks
(default 128) using `cursor`/`limit` and emits `blocks_total`,
`blocks_offset`, `blocks_emitted`, `blocks_truncated` and `next_cursor`.
`decompile` returns default-bounded pages (up to 8,192 lines) with `line_start`,
`line_limit`, `lines_emitted`, `next_line` and `total_lines`; `decompile_all`
pages through functions and caps each function with `line_limit`. `callers`
reports direct call/tail-jump sites with caller attribution and cursor
pagination. `summary` detects stripped-static stack canaries by scanning
`fs:0x28` canary load/subtract instruction patterns when symbol-based detection
is unavailable.

The static analysis engine in `src/native/analysis/` is also demand-driven:
a `funcs` page merges sorted `.eh_frame_hdr`, PLT, seed and symbol starts with
a two-pass key radix sort and annotates only the returned page; it does not
materialize the complete function table. CFG/jump-table recovery, relocation
pagination, DWARF lookup and pseudocode lifting reuse the same mmap cache and
Capstone handle. The Blood layer in `src/analysis/static.blood` maps native
error codes to structured JSON errors and keeps CLI/MCP parity.

## Performance

Measured on the i5-12500H development host with OS page cache warm, pinned to a
performance core. Full MCP traversal includes process startup, JSON transfer
and client parsing; exact numbers are environment-dependent and are recorded
locally in `bench/results/report.md` (ignored by Git).

| Workload | REX | GNU binutils | LLVM |
|---|---:|---:|---:|
| `inspect` own binary | 0.28 ms | 2.67 ms (`readelf`) | 4.90 ms (`llvm-readelf`) |
| `inspect` `/usr/bin/perf` | 0.22 ms | 2.43 ms | 5.30 ms |
| 128-instruction entry disassembly | 0.43 ms | 3.77 ms (`objdump`) | 8.38 ms (`llvm-objdump`) |
| Full sections, `libLLVM.so` | 0.51 ms | 4.07 ms | 5.70 ms |
| Full symbols, `libLLVM.so` | 72.0 ms | 137.4 ms | 201.7 ms |
| Full imports, `libLLVM.so` | 1.25 ms | 10.5 ms (`nm`) | — |
| Full strings, `libLLVM.so` | 327 ms | 1,108 ms (`strings`) | 404 ms (`llvm-strings`) |
| First 16 symbols, `perf` | 0.28 ms | 15.2 ms full table | 47.7 ms full table |

These are the current pinned results from `python3 bench/run.py --runs 3` on
commit `5a65313` (medians, warm page cache). Full `libLLVM.so` traversals are
0.51 / 72.0 / 1.25 / 327 ms for sections / symbols / imports / strings; the
small variation from the previous run is benchmark noise on the shared host,
not an algorithmic regression.

New static-analysis first answers remain sub-millisecond in the local
`python3 bench/features.py --runs 15 --slow-runs 3` harness: `funcs` 16 rows
on `perf` ~0.43 ms and on `libLLVM.so` ~0.76 ms, `func` ~0.39 ms, `cfg`
~0.39 ms, `callgraph` ~0.41 ms, `analyze` on a small fixture ~0.23 ms, `line`
~0.24 ms, `dwarf` ~0.26 ms, `inline` ~0.28 ms, `decompile` ~0.43 ms, paged
`decompile` ~0.46 ms, resumed `decompile` ~0.45 ms, `decompile-all` ~0.53 ms,
paged `cfg` ~0.38 ms, `callers` on a fixture ~0.39 ms, `demangle` ~0.22 ms,
`refs /usr/bin/perf` ~62 ms, and warmed `analyze build/rex`/`funcs --discover`
~0.34-0.53 ms (cold single-core ~145-150 ms, still under the 150 ms gate).
Whole-binary operations are bounded and substantially faster after the
discovery/CFG cleanup: cold `analyze ./build/rex` ~147 ms and
`funcs --discover ./build/rex` ~147 ms (complete recovery of ~2.6k functions
and 100% of `.text`, including gap scanning and cross-block jump-table
resolution, down from ~655/658 ms before optimization). `refs` is a
CFG-aware function-range scan plus data-reference scan with raw-byte
prefiltering; `callers` is a linear executable sweep plus one-time discovery
on cold stripped queries. Use paged `function_cfg`/`decompile`,
`references`/`callers` with limits, or a fixture-sized target when latency
matters. `decompile` pages stay bounded by the 8,192-line page cap; `cfg`
stays bounded by the default 128-block page; `refs` stays within the 64 MiB
pointer-scan budget. Coverage checks on `build/rex` report 0 uncovered `.text`
bytes and 0 overlaps. Structured decompilation keeps fixture pages around
0.4 ms; on a cold stripped binary, the first query for an address outside
symbol/FDE coverage pays the one-time recursive discovery cost so boundaries
match the post-`analyze` state.

The new indexing path is bounded and memory-conscious: on `build/rex`,
`index` builds a ~2.6k-function / ~17k-edge cache in ~0.55 s with ~24 MiB peak
RSS (on `/usr/bin/perf`: 7,775 functions / 225,907 edges / 15 MiB file in
~1.5 s, ~48 MiB peak RSS, untruncated), subsequent `graph` queries run in ~3-4 ms / ~3.6 MiB RSS using the
mmap-backed cache, and CFG-aware `refs` runs in ~60 ms on `/usr/bin/perf`
(~11 MiB RSS) using raw target-byte prefilters plus CFG validation for only
candidate/indirect-jump functions; small fixtures stay around 1-2 ms. Warmed
`analyze`/`funcs --discover` reuse the validated function cache (~1 ms);
cold single-core discovery is ~140-150 ms on the self-hosted `build/rex`
fixture. `similar` and signature matching are bounded by function/CFG limits
and use compact fixed-size sketches/patterns. Current `bench/features.py`
results keep every task under the 150 ms gate (most under 1 ms, refs ~60 ms).
The 150 ms gate also keeps fixtures sub-millisecond and checks coverage/status
fields rather than skipping work.

The speedup comes from keeping results unchanged while removing repeated
whole-binary work: the linear executable sweep uses a detail-free decoder and
classifies direct calls from instruction bytes, recursive discovery keeps a
persistent seen set across gap rounds and records code-pointer candidates
during the first CFG pass, cross-block jump-table dataflow caches compact
per-instruction register transfers instead of re-disassembling blocks, and CFG
construction uses O(1) block/worklist indexes plus an incoming cmp-bound map
instead of scanning all blocks. PT_LOAD and executable-section range lookups
have inline cached fast paths, and discovery parses skip instruction text/byte
copies. Fast-path `funcs`/`func`/`cfg`/`callgraph`/`decompile` fixtures remain
sub-millisecond (see table above).

| Static `funcs` path | Before optimization | Current | Gain |
|---|---:|---:|---:|
| `funcs --limit 16`, `/usr/bin/perf` (engine time) | ~1.11 ms | ~0.29 ms | ~3.8x |
| `funcs --limit 16`, `libLLVM.so` (engine time) | ~2.0 ms | ~0.69 ms | ~2.9x |
| PLT stub collection, `perf` | ~200 µs | ~10-25 µs | ~8-20x |

The `funcs` fast path was verified for exact row parity with the complete
function-table path on `/usr/bin/perf` (7,771 rows) and `libLLVM.so.23.1`
(132,783 rows).

Earlier paired interleaved runs against the `v0.1.0` binary (commit `c5630cb`)
showed 1.08-1.17x faster CLI first answers, 1.9x faster `libLLVM.so` string
traversal, 1.23x faster `libLLVM.so` symbols, 1.51x faster imports, 1.13x
faster functions, and 1.05-1.39x faster `ls`/`perf` traversals. In the current
benchmark run REX is faster than GNU binutils and LLVM on the measured full
traversals, except that LLVM remains faster on raw `perf` strings (31.5 ms vs
70.3 ms) and GNU `readelf` is close on `perf` symbols (16.7 ms vs 15.6 ms).
Remaining differences come mostly from client JSON parsing and output
granularity.

Run the comparison harness and profiler yourself:

```sh
python3 bench/run.py --runs 3
python3 bench/features.py --runs 15 --slow-runs 3
python3 bench/fidelity.py --quick
python3 bench/decomp_quality.py --quick
blood build --release --symbols -o build/rex-profile
python3 bench/profile.py --target /usr/lib/libLLVM.so.23.1 --view strings --view symbols --limit 4096
```

`bench/fidelity.py` is the held-out decompiler fidelity and regression gate:
it builds a local multi-language/multi-optimisation ELF/PE corpus and measures
argument completeness, unresolved-call rate, type coverage, structural
quality, lift coverage/unsupported rate, verification failures, determinism,
format-query parity and decompile/emulation consistency. See
[`bench/EVALUATION.md`](bench/EVALUATION.md) for metric definitions and gate
thresholds.

`bench/profile.py` wraps `rex mcp` in `perf record` and `perf stat` and saves
symbol-level samples and hardware counters under `bench/results/`. On hosts
where stack sampling is restricted, it falls back to `cycles:u` symbol
sampling.

## Testing

The repository has no external test runner dependency; tests are native Blood
tests:

```sh
blood test --engine native
```

`src/tests/elf_tests.blood` and `src/tests/session_tests.blood` cover malformed and
truncated inputs, mapping boundaries, overlapping segments, disassembly stop
reasons, symbol-table origins, string window crossings, compact output parity,
xref operand kinds, static ELF queries, switch jump-table recovery and
pseudocode, DWARF line/type/variable/inline metadata, external `.gnu_debuglink`
lookup, type-aware decompilation and stack locals, multi-architecture ELF/PE32 and
JVM/DEX/Wasm bytecode analysis with CLI/MCP parity, Windows PE/COFF/CLR/IL/PDB
analysis and Mach-O deep metadata/catalog queries, static pointer data
references, UTF-16LE strings, Itanium/legacy Rust/Rust v0/Go/MSVC demangling,
RTTI/vtables (including stripped relocation recovery), exact masked signature
make/match, decompiler use-type/prototype/ABI-clear recovery, DWARF location lists and `inline` frame/variable reconstruction,
Go build metadata summaries, stripped coverage analysis, CFG-aware typed
references and switch-table detection, persistent reference-graph cache,
BSim-style function similarity, wildcard signature matching, shared-library
dependency and versioned-symbol resolution, coverage gap paging and partial
reason accounting, provenance/confidence blocks on every answer, SHA-256
durable decompilation artifacts, resumable background sweep jobs with
replayable `next_call` continuations, and CLI/MCP agreement on both
supported protocol revisions. The writerless-pipe test requires
`mkfifo`.

The GitHub Actions workflow in `.github/workflows/ci.yml` installs the pinned
Blood toolchain on Ubuntu, runs `blood check` and `blood lint`, builds the
static executable, runs the native tests, smoke-tests `inspect` and `strings`,
and uploads the binary artifact. Tags named `v*` attach the static binary to a
GitHub release.

## Security

Report vulnerabilities privately through GitHub's Private Vulnerability
Reporting:

https://github.com/PinkGremlin/REX/security/advisories/new

Do not include vulnerability details in a public issue or pull request. See
[SECURITY.md](SECURITY.md) for the full policy, scope and disclosure process.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) for setup, repository layout, review
checklist, benchmark expectations and the finish gates. Community
participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Keep
changes bounded, preserve evidence and uncertainty in results, and keep
CLI/MCP parity intact. Bug and feature forms are available through GitHub
Issues; security reports must use private vulnerability reporting.

## Changelog

Release notes and notable changes are tracked in
[CHANGELOG.md](CHANGELOG.md). Versioned release notes live under
`docs/releases/`.

## License

REX is licensed under the [Apache License, Version 2.0](LICENSE). Vendored
Capstone headers and archive are distributed under their BSD 3-Clause license;
see [vendor/capstone/LICENSE.TXT](vendor/capstone/LICENSE.TXT) and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).


### Format/debug and workflow expansion

- ELF variants: `ET_REL` objects with deterministic synthetic SHF_ALLOC section addresses (`0x10000000`), relocation-aware DWARF debug sections (`line`/`dwarf`/`decompile`/`disasm`/`map`/`bytes`), `ET_CORE` typed notes/segments (`summary` core fields, `notes` structured `NT_PRSTATUS`/`NT_PRPSINFO`/`NT_AUXV`/`NT_FILE`/`NT_X86_XSTATE`), and static `ar` / `thin` archives via `rex ar FILE` / MCP `archive_members` (GNU long names, BSD names, external thin members, ELF member metadata and pagination).
- Debug compression/split: built-in bounded DEFLATE/zlib inflate handles `.zdebug_*` and `SHF_COMPRESSED` zlib sections without libz; zstd is detected/reported as unsupported without unbounded work; `.gnu_debugaltlink` and split DWARF `.dwo` companions load fallback debug sections and `.debug_info.dwo` types/lines/signatures; `rex debuginfo FILE` / MCP `debug_info` reports build-id/debuglink/altlink provenance and opt-in build-id directory lookup via `REX_DEBUGINFOD_DIR`/`REX_DEBUGINFOD`.
- Additional readers: `rex btf FILE` / MCP `btf` (STRUCT/UNION/ENUM/ENUM64/FUNC_PROTO summaries with pagination/filter), `rex ctf FILE` / MCP `ctf` (bounded CTF header/strings metadata), `rex go FILE` / MCP `go_symbols` (bounded `.gopclntab` function entries), core-dump structured view `rex core FILE` / MCP `core_dump` (threads/regs, mappings, auxv, stack-scan backtrace with `unwind_status`), and explicit foreign adapters `rex foreign FILE --format {pe|macho|aarch64|raw}` / MCP `inspect_foreign` that do not alter x86-64 ELF fast paths. Rust v0 demangling and existing C++ RTTI/EH/C++/Go symbol handling remain available through `demangle`/`dwarf`/`eh` queries.
- Workflow tools: `rex diff A B` / MCP `diff_binaries` compares named functions with exact/changed/layout and non-unique reporting and paging; `rex patch preview` / `rex patch apply` and MCP `patch_preview`/`patch_apply` provide token-bound fixed-length byte/disasm/pseudocode diff previews and atomic copy-only output (no source mutation, no overwrite, stale-token rejection); `rex annotate`/`annotations`/`unannotate` and MCP equivalents store identity-keyed project annotations in `$REX_PROJECT_DIR` or the cache dir without touching inputs; `rex cache gc [DIR] [--max-age N]` / MCP `cache_gc` performs bounded stale/temp cache cleanup; `rex query OP FILE ...` and MCP `query` expose a capability-scoped read-only query interface.
- Runtime/emulation: `rex debug FILE [--va VA] [--steps N] [--timeout-ms N] [--arg X]` / MCP `debug_run` explicitly launches a test binary under ptrace (never attaches to arbitrary processes), resolves PIE load bias, stops at entry/static breakpoint, single-steps, reads registers/stack, and cleans up on timeout; `rex emu FILE --va VA [--max-steps N] [--arg VAL]` / MCP `emulate_function` performs bounded concrete x86-64 emulation of ELF and PE32+ functions with register/stack trace and explicit `step_limit`/`unsupported_instruction`/fault stops. On PE it uses the Win64 ABI (including stack arguments), populates a synthetic TEB/PEB and GS/FS bases, dispatches IAT/delay imports to bounded synthetic Win32/CRT stubs with recorded calls, assumptions and decoded string arguments, allows bounded stack/heap/copy-on-write image-section writes while faulting read-only image writes, and reports modified registers, bounded memory writes, assumptions, partial reasons, confidence and provenance. Mach-O and non-x86-64 targets return structured unsupported details.
- Scaling/operations: `analyze --timeout-ms N` (or `REX_TIMEOUT_MS`) exposes cancellation/timeout bounds and `timed_out`/`timeout_ms` progress metadata; `analyze --threads N` (or `REX_THREADS`) enables bounded deterministic multithreaded linear executable sweeps with per-thread Capstone handles only above the workload threshold; graph/function caches include schema/version/identity validation and corruption/staleness fallback; `bench/corpus.py` builds a reproducible PIE/non-PIE/stripped/C++/compressed/malformed corpus and records median/p95/RSS/work metadata in `bench/results/corpus.json`.

## Scope and limits

REX runs on Linux x86-64. Static queries never execute the input. Format
detection reports `engine_supported` for the core x86-64 engine, not for
every query or file variant.

| Input | Code analysis | Metadata CLI / MCP |
|---|---|---|
| Little-endian x86-64 ELF | Primary target: disassembly, CFGs, native decompilation, DWARF and ELF-specific views | `inspect` / `inspect`; `summary` / `summary` |
| Other little-endian ELF (x86-32, ARM/Thumb, AArch64) | Generic ELF32/64 parsing, disassembly, functions, CFGs, IR/dataflow, refs/callers/graph and heuristic decompilation (architecture-specific semantics remain heuristic) | `inspect` / `inspect`; `summary` / `summary` |
| x86-64 PE32+, PE32 i386 and little-endian thin x86-64 Mach-O | Section-backed mapping, disassembly, functions, CFGs, IR and heuristic decompilation; PE imports/exports/`.pdata`/TLS seeds, Mach-O symbols/stubs/function starts | `pe` / `pe_info`; `macho` / `macho_info`; generic `sections`/`symbols`/`imports`/`functions` |
| Other PE machines and other Mach-O slices | Metadata only | `pe` / `pe_info`; `macho` / `macho_info` |
| COFF objects, `.lib`/`.a`/thin archives, standalone PDB 7.0 | COFF symbols/sections/relocations and function recovery; PDB symbols/types/source lines | `coff` / `coff_info`; `ar` / `archive_members`; `pdb` / `pdb_info`; `line` PDB RVA lookup |
| .NET CLR PE assemblies | Metadata reader (types, fields, methods, P/Invoke, nested/interface info) plus bounded IL bytecode decoding/CFG/pseudocode | `clr` / `clr_info`; `bytecode` |
| APK, ZIP and JAR | Metadata and central-directory listing; no container extraction or APK-wide bytecode decompilation | `apk` / `apk_info`; `zip` / `zip_entries` |
| Standalone Java class, DEX and WebAssembly | Method/function listing, bounded instruction disassembly, CFG recovery (including handlers/switches) and heuristic pseudocode | `bytecode` / `bytecode`; `dex` / `dex_info`; `class` / `java_class`; `wasm` / `wasm_info` |

For PE and Mach-O, `inspect`, `map`, `disasm`, `funcs`, `cfg` and
`decompile` use image addresses, not runtime addresses or PE RVAs. Mapping
covers sections, not the full loader layout. `summary`, `segments`, `relocs`,
`dynamic`, `notes`, `line`, `inline`, `debuginfo`, `resolve`, `deps`, `go`,
`dwarf`, `btf`, `ctf`, `core` and the catalog views provide format-native
results for PE and Mach-O instead of rejecting the format: PE exposes
imports/delay imports/exports, base relocations, debug/PDB metadata, IAT slot
addresses and adjacent PDB line lookup; Mach-O exposes segments/sections,
dylibs, load commands, dyld bind/chained imports, export tries, relocations,
UUID/build/source versions and code-signature/encryption metadata. Standalone
PDB line/type queries use PE RVAs (`address_space:"rva"`), and PE `line` /
`debuginfo` optionally inspect an adjacent PDB with the stored filename or
matching stem. Mach-O catalog views, deep metadata and `objc` evaluate the
first fat slice; `objc` decodes Objective-C 2.0 classes/methods/ivars/
properties/protocols/categories/selectors with bounded output, relative method
lists and chained-fixup pointers inside `__objc_*` sections. PDB
local/scope/type-server tables and full source-level lifting for unsupported
architectures remain out of scope.
Pseudocode is heuristic: unresolved control flow, unsupported instructions and
truncated or malformed bytecode remain explicitly marked rather than guessed.

ZIP and APK use `next_cursor` to resume the central-directory listing. A
malformed directory or the 65,536-entry scan cap returns a partial page with
`stop_reason` set to `invalid_directory` or `scan_limit`. APK summaries
independently report `summary_partial` if their directory scan was incomplete.

Persistent function-discovery cache: after `analyze` (or discovery), the full
normalized function table and analysis counters are saved under the cache
directory (identity-validated like the graph cache) and reused by later CLI/MCP
sessions, so warmed `analyze`/`funcs --discover` queries are ~1 ms while cold
discovery stays bounded. `ir_function`/`ir` (CLI alias `dataflow`, MCP
`dataflow_function`) exposes per-instruction register/flags defs/uses, SSA
definition ids, reaching definitions (`reaching_defs`), live-out registers and
flags, constant/origin/width/sign-extension facts, stack-slot widths and struct
field offsets, alias classes (`stack:*`, `global:*`, escaped), pointer-argument
inference (also used by the decompiler), return-width inference (used for
fallback decompiler signatures and return casts), and resolved constant
indirect-call targets plus PE IAT/delay and ELF/Mach-O import slots with
import/library names and prototype arity. Every row also carries a semantic
class, full/partial/unsupported lift status with confidence and assumptions,
inferred type, memory access/class and `mem_in`/`mem_out` versions, program
value number, constant-fold/dead-def/unreachable flags, segment/implicit
operand hints and address-taken stack markers. Top-level `lift_coverage`
reports measurable unsupported mnemonics, `analysis_passes` reports
reachability/call resolution/value-numbering/count metrics, and `verification`
lists structural failures (unreachable blocks, uninitialized stack reads,
unsupported lifts). Decompile JSON carries the same metrics, per-line
`provenance`/`confidence`, verification failures (which automatically downgrade
status and confidence), and the deterministic `naming_policy`. CFG/dataflow
lifting runs a deterministic worklist merge over CFG edges; constant/stack
propagation resolves simple indirect calls and pointer parameters, and join
blocks conservatively widen conflicting constants/origins.

Indirect-call resolution and switch hardening: `callgraph`, `index`/`graph`
and `refs` resolve indirect calls with explicit confidence levels
(`exact`, `vtable`, `heuristic`, `unknown`). Constant function pointers and
indexed function-pointer tables (including PIE RELATIVE-relocation tables)
produce resolved call edges; `heuristic` marks multi-target table calls.
Virtual dispatch through a receiver-pointer argument recognized by the IR
vptr chain is resolved from DWARF receiver class type to its `_ZTV` vtable and
slot (`virtual_call`, `vtable`, `vtable_slot`), and `refs` on a vtable method
returns the resolved call site with its vtable/slot provenance. Unresolved
indirect calls remain explicit with `confidence:"unknown"`, `unresolved:true`
and `reason:"unresolved_indirect"`. `graph` adds `virtual_call` and
`vtable_reference` edges (cache format version 3). Jump-table recovery now
accepts 1/2/4/8-byte entries with signed/unsigned extension for relative-base
byte/word tables and PIC base+index add variants (bounded 256 cases, 8 rounds);
unresolved indirect jumps carry evidence entries in `unresolved_jump_sites`
(`site`, `block`, `mnemonic`, `operands`, `reason`) and decompile marks
`/* unresolved_jump */`.

Exception/unwind edges: CFG parsing loads the function's FDE and parses its
`.eh_frame` LSDA callsite table (LPStart/TType/callsite encodings, cleanup and
action chains) when present. Call-site ranges are mapped to the actual call
instruction and exposed as `eh_call_site` edges to the landing pad, with the
landing pad classified as `eh_landing_pad` (handler action) or `eh_cleanup`
(action 0). `cfg` emits these alongside canonical direct-branch edges plus a
top-level `eh_edges` array (range, call site, landing pad, action, type index,
cleanup/role); `decompile` adds marked `synthetic:true` fallback comment lines
with call-site provenance; `index`/`graph` persists `eh_call_site`,
`eh_landing_pad` and `eh_cleanup` roles. Canonical direct branch edges and
function-boundary recovery are unchanged.

`refs`/`references` (and the `xrefs`/`find_xrefs` CLI/MCP aliases) are
CFG-aware: references are validated against recovered function instruction
boundaries, classified by role (`call`, `tail_call`, `jump`,
`conditional_jump`, `switch_table`, `code_reference`, `data_reference`) and
target kind (`function`, `code`, `string`, `global`, `typeinfo`, `type_name`,
`vtable`, `rodata`, `data`, `bss`), and avoid linear-sweep desynchronization
across padding/data. References found outside recovered functions are marked
`validated:false`; relocation and aligned absolute-pointer data references are
reported separately within a 64 MiB scan budget. A function table that does
not cover the executable image enough (ignoring unresolved seeds) triggers
bounded discovery before scanning.

`index`/`build_index` builds and persists a paged whole-program reference graph
(functions, strings, globals, RTTI/type names, vtables, resolved imports, typed
edges from CFG instructions, switch tables, relocations, data pointers, vtable
methods, virtual calls, exception edges and dependency-import edges) under
`$REX_CACHE_DIR`, `$XDG_CACHE_HOME/rex` or `~/.cache/rex`, validated against
file identity (dev/inode/size/mtime/ctime) and mmap-loaded for low-memory
queries. Cache format version 6 stores nodes, edges, outgoing indexes, names and
function fingerprints in bounded pages (65,536 nodes / 131,072 edges / 2 MiB
names / 4,096 fingerprints per page), raising effective limits to 4M nodes,
8M edges, 128 MiB names and 1M fingerprints with `paged:true`, `pages`,
`fingerprints`, `imports` and `truncated:false` on supported binaries. `graph`/
`reference_graph` returns incident incoming/outgoing edges or paginated node
listings by kind. `refs`/`references` reuses a valid identity-matched index
cache when present, reporting `cache_hit`, `cache_source` (`graph_cache` or
`cfg_scan`), `cache_path`, `cache_version` and `cache_pages` while preserving
cached validation flags and decoding instruction mnemonics/operands; an absent,
stale or corrupt cache falls back transparently to the CFG scan.
`similar` ranks functions by a compact 24-lane MinHash sketch over normalized
instruction/bigram tokens plus CFG shape statistics within a bounded scan
budget. Function fingerprints are persisted in the index cache and in standalone
`REXBSIM1` databases built by `bsim build FILE --out DB`; `similar FILE --va VA
--db DB` (CLI alias `bsim FILE --va VA --db DB`) ranks foreign-image matches
deterministically with `image`/`source_addr` labels instead of current-image
addresses. FLIRT-style signatures store 8,192-byte full-function wildcard
patterns in compact per-entry allocations under a 16 MiB database budget, with
length ranges, CRC32 over masked bytes, tail patterns, arbitrary `??` patterns
and `*` length wildcard; `sig make` writes REXSIG3 text or `--binary` REXSIGB1
binary databases and `sig match` auto-detects both.
`deps` resolves direct and transitive `DT_NEEDED` libraries through
RPATH/RUNPATH/`$ORIGIN`/`$LIB`/`$PLATFORM`/`LD_LIBRARY_PATH`,
`/etc/ld.so.cache`, `/etc/ld.so.conf` / `/etc/ld.so.conf.d`, and standard
directories (bounded to 64 libraries), and `resolve` matches undefined dynamic
imports (including GNU version requirements from `.gnu.version_r`) against each
dependency's `.dynsym` and `.gnu.version_d` exports with exact/unversioned
fallback reporting plus `version_mismatch`/`version_available` diagnostics.
Dependency parsing falls back to DT_SYMTAB/DT_STRTAB plus DT_HASH/GNU_HASH when
section headers are absent; local file identity is used for cache validation
rather than a daemon or global database. `index`/`graph` integrates resolved
dependency symbols as `import` nodes (for example `dep_func@VERS_1.0
[libdep.so]`) linked from PLT stubs by `dependency_import` edges.

The decompiler is a heuristic lifter: it computes dominators/postdominators
and natural loops to emit structured `if`/`else`, `while`/`break`/`continue` and
coupled `switch`/`case` constructs, with compact single-line branches, negated
conditions simplified, and remaining shared/irreducible `goto` targets
annotated with their leading instruction or call (`/* target: call ... */`).
Statement lines carry per-statement VA provenance; DWARF return casts,
parameter/field/global names, inferred `void*` parameter hints, stack-local
declarations, string-literal/printable-immediate annotations are preserved and
unsupported instructions stay visible as `asm(...)`. Functions larger than a
page continue via `line_start`/`next_line` or `decompile_all` pages; CFG block
pages use `cursor`/`next_cursor`. It is not a compiler-valid decompiler and
does not recover full source types, all variable scopes or fully serialize
multi-entry/shared CFG regions without fallback gotos.
DWARF coverage includes line tables, compilation units, types, members,
subprogram bounds/ranges, parameters, variables, DWARF4 `.debug_loc` and
DWARF5 `.debug_loclists` location lists, inline call sites with an `inline`
query that resolves in-scope inlined parameters/variables, and external
`.gnu_debuglink` debug files; uncommon location-expression opcodes still fall
back to hex text. Signature matching uses exact masked FLIRT-style byte
patterns (96-byte prefix plus total function length, wildcarding relative
displacements and addresses). Demangling covers common Itanium C++, legacy
Rust, a Rust v0 subset, and Go symbol escapes/middle-dot/ABI suffixes; summary
exposes Go build ID/version/buildinfo/pclntab/type/func metadata, while full
Go type/pclntab tables are not parsed.

Not included in v0.2.0: live process attach, process-memory writes and broad
runtime instrumentation (deferred to v0.3.0), zstd-compressed DWARF decoding
(reported explicitly as unsupported), full PDB local/scope/type-server tables,
exhaustive multi-slice fat-binary analysis,
Swift runtime metadata and compiler-exact C recovery. Objective-C 2.0 metadata
is exposed through `objc`/`objc_info` (first fat slice, bounded pages);
Mach-O pointer fields are decoded through chained fixups for `__objc_*`
sections. Signature patterns cover up to 8,192 bytes; uncommon DWARF
location-expression opcodes fall back to hex text. PDB source-line lookup uses
RVA addresses.
