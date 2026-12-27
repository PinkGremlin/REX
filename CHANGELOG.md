# Changelog

All notable changes to REX are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- General CFG structuring and goto elimination: Cooper–Harvey–Kennedy
  idom/ipdom and loop-local post-dominators, `while (cond)`, `do { … }
  while (cond)` and counted `for` recovery, guard-clause flattening,
  empty-branch inversion/collapse, else-if chain flattening, break/continue
  recognition, shared-return coalescing, trampoline/exit-chain collapsing and
  optimized verification reachability (filters false `unreachable_block`
  reports when jump tables make all blocks reachable). Irreducible or
  unresolved indirect flow retains commented gotos. New
  `decomp_struct_tests.blood` covers nested/do/break loops, guards, else-if,
  switches and irreducible fallback; existing loop assertions updated for
  structured forms.
- Decompiler clarity and presentation overhaul: deterministic naming policy
  (symbol/demangled → prototype/API parameter → type-derived → stable `vN`)
  eliminating raw register fallbacks and most address-bearing temporaries;
  PE Win64 typedef/struct preambles (`RECT`, `PAINTSTRUCT`, `MSG`,
  `WNDCLASSEXW`, handles and scalar Windows types) and conservative inferred
  field structs for pointer-argument offset patterns; readable local/temp
  declarations and initialization folding, fixed direct-call forwarded
  argument recovery, array-index rendering, cleaner condition formatting and
  compare-state propagation across fallthrough blocks, prototype/tail-call
  cleanup, and per-line provenance/confidence. Generic diamond/loop/early-
  return/shared-tail structuring, merge selection, deterministic output and
  expanded structural self-verification (duplicate/dangling labels,
  impossible width-truncated comparisons, arity mismatches, uninitialized
  pseudo reads, dropped side effects) automatically downgrade status.
- Non-x86 semantic IR/decompiler parity (`23b_arch_ir_passes.inc`): ARM,
  Thumb, AArch64, x86-32, PE32 and COFF expose per-row semantic/lift/type/
  confidence fields, flags/implicit operand masks, memory/alias classes,
  value numbering, dead-def/unreachable/uninitialized accounting, call/import
  resolution and arity, verification failures, `lift_coverage` and
  `analysis_passes`, with bounded caps and deterministic paging.
- Decompiler readability quality harness (`bench/decomp_quality.py`,
  `bench/DECOMP_QUALITY.md`, `decomp_quality_harness_tests.blood`): generates
  local ELF/PE fixtures, measures argument/type/declaration/compile-check
  fidelity, goto/unreachable/duplication rates, machine-identifier leakage,
  unsupported/unlifted and verification rates, determinism and latency, with
  category breakdowns and regression gates.
- Held-out decompiler fidelity evaluation (`bench/fidelity.py`,
  `bench/EVALUATION.md`): generates local ELF/PE fixtures across available
  compilers/languages/optimisations, measures argument completeness,
  unresolved-call rate, type coverage, structural quality (gotos/unstructured
  edges/duplicates), lift coverage and unsupported rate, verification
  failures, determinism, format-query success and decompile/emulation
  consistency; supports `--quick`, `--runs`, JSON/markdown output, per-gate
  thresholds and nonzero exit on regression gates. New conditional
  `eval_harness_tests.blood` covers quick-mode metrics and forced gate failure.
- Semantic IR and lifting quality layer: x86-64 instruction lift
  classification with per-row full/partial/unsupported status, confidence,
  assumptions and aggregate `lift_coverage` (including unsupported mnemonic
  list), semantic effect classes with explicit segment-relative and
  local/global/heap/aliased memory classifications, block-local memory-SSA
  versions, value types/propagation, value numbering with duplicate keys,
  constant-fold markers, dead-definition flags, call target resolution through
  IAT/GOT/branch/import slots with import/library names and prototype arity
  propagation, reachability/unreachable-block accounting, uninitialized
  stack-read detection and a self-verification failure list. Decompile JSON now
  includes `lift_coverage`, `analysis_passes`, `verification`, `naming_policy`
  and per-line `provenance`/`confidence`; verifier failures automatically add
  partial reasons and lower confidence. CFG block indexes are rebuilt after
  sorting in `cfg`/decompile/arch paths so IR reachability/dataflow see valid
  block maps.
- Format-uniform PE and Mach-O queries: `summary`, `segments`, `relocs`,
  `dynamic`, `notes`, `line`, `inline`, `debuginfo`, `resolve`, `deps`, `go`,
  `dwarf`, `btf`, `ctf` and `core` now return format-native structured results
  for PE32/PE32+ and Mach-O (thin/fat, 32/64) instead of rejecting the format.
  PE coverage includes header/security/hardening summary, section segments,
  paginated base relocations, imports/delay imports/exports/TLS callbacks/bound
  imports, Rich/resources/version/manifest/debug/PDB/security notes, IAT slot
  addresses in `resolve`/`deps`, adjacent PDB line lookup and structured
  no-data reasons for absent DWARF/BTF/CTF/Go/core metadata. Mach-O coverage
  includes load-command/segment/section/dylib metadata, paginated
  `LC_DYSYMTAB` relocations, dyld bind/chained-fixup imports with slot
  addresses, export-trie totals, UUID/build/source/code-signature/encryption
  notes, dylib dependency metadata and structured line/inline/debuginfo views.
  The dispatcher's blanket PE/Mach-O `unsupported_format` gate is removed;
  ELF query paths and schemas are unchanged, and `emu` continues through the
  existing emulator dispatcher.
- MCP `browse_elf` and CLI catalog views now fall back to format-native
  `image-sections`/`image-symbols`/`image-imports`/`image-functions` pages for
  PE and Mach-O while preserving ELF cursor/limit/name semantics. Added native
  regression coverage for PE/Mach-O uniform queries, pagination/filtering,
  adjacent PDB lines, Go/BTF/CTF section parsing, fat Mach-O slices and CLI/MCP
  parity.
- Intent search queries through CLI and MCP:
  - `search_constants` / CLI `search-constants`: scans decoded executable
    instructions for immediates and memory displacements matching hex,
    decimal or named constants (FNV offset/prime, CRC32 polynomial/common
    magic), reporting VA, section, function/name, instruction context,
    operand index/kind/width and matched value with pagination.
  - `search_instructions` / CLI `search-instructions`: mnemonic/operand
    wildcard (`?`/`*`) search with `->NAME` import-resolution patterns (for
    example `call ->CreateFileW`) across PE IAT/imports, ELF PLT/GOT and
    Mach-O binds/stubs, returning instruction bytes/text and resolved import
    name/library/slot.
  - `find_string` / CLI `find-string`: one-call string-to-function join that
    finds genuine ASCII and UTF-16LE strings matching a substring in
    non-executable file-backed sections, expands them at NUL/nonprintable
    boundaries, and reports VA/file offset/section/encoding/length/preview
    plus RIP-relative/immediate/absolute code references and data pointers
    with containing function name/address.
  - `caller_args` / CLI `caller-args`: resolves function/import call sites
    (including indirect calls through import slots) and recovers argument
    values for SysV x64 and MS x64 registers from preceding instructions and
    bounded basic-block predecessor dataflow as constants, decoded string
    pointers, stack locals or unknown, with per-arg and per-site
    confidence/partial markers.
- First-class import-slot model (`src/native/analysis/03b_imports.inc`,
  lazily built and sorted by slot VA) covering PE IAT/delay imports, ELF
  GOT/PLT/dynsym imports and Mach-O dyld binds/GOT/stubs/undefined symbols.
  `find_function` (alias `lookup_symbol`) searches code, import and data
  entities with exact-first then substring matching, `ignore_case`, kind
  filter and pagination, exposing import library, ordinal/hint, slot/RVA/stub
  metadata and noting that import slots are addressable by refs/callers.
  `refs`/`find_xrefs` and `callers` now resolve IAT/GOT/bind slot targets
  (by VA or name) to call/indirect references through the slot or PLT stub;
  `callers` also accepts function/import names.
- Function listing filters: `list_functions`/`funcs` accept substring and
  ignore-case options (`--substring`, `--ignore-case`) while preserving the
  unfiltered fast path.
- Genuine string segmentation: native `strings` now scans only
  non-executable file-backed sections when executable sections exist
  (whole-file for raw/non-object inputs), segments at NUL/nonprintable
  boundaries, detects ASCII and UTF-16LE with an `encoding` field, and emits
  VA/file offset/section/length/preview; `search --string` matches both
  encodings genuinely using the same section filtering. `wstrings` and raw
  behavior are preserved.
- Structured invalid-input diagnostics now include optional `hint` and
  `accepted` fields (odd-length/invalid hex bytes, bad search/signature/
  foreign modes, unknown query operation and unknown MCP tool) while keeping
  existing error codes stable.
- Graph cache format version 6 classifies import-slot nodes/call-through
  references and preserves dependency-resolved import display names; README
  documents the internal import lookup helpers.
- Added native CLI/MCP parity tests for intent search, string segmentation and
  encoding, import slots in refs/callers/caller args, substring function
  filters, pagination and malformed-input hints.

### Fixed

- `go` and MCP `go_symbols` now advance past the second page, including when filtering by name.

### Added (prior unreleased)

- Coverage honesty and provenance: `analyze` now reports a `coverage` block
  with executable/covered/unexplored byte totals, unexplored ranges with
  reasons (zero/alignment padding vs unexplored code), `discovery_status`,
  `partial`/`partial_reasons`, `provenance`, `observed`/`inferred` and
  `confidence`; new `coverage`/`gaps` and MCP `coverage_gaps` page through
  unexplored ranges with continuation calls. Every native answer now carries
  consistent provenance/confidence/partial fields when the emitter has not
  supplied richer values.
- Durable local artifacts and background sweep jobs: `decompile --save`
  stores a SHA-256-identified artifact returned as `artifact_id`/`binary_id`;
  `read-artifact` and `read-decompilation` reload it without re-opening the
  binary; `store`/MCP `list_store` lists artifacts, jobs and cache files.
  `sweep start|status|page|cancel` (MCP `start_sweep`, `sweep_job_status`,
  `read_sweep_page`, `cancel_sweep`) run a detached, bounded, resumable
  whole-binary sweep with progress, paged function results and `next_call`
  continuations. Paged answers now include replayable `next_call` arguments.
- PE32+ x86-64 concrete emulation (`emu` / MCP `emulate_function`): Win64
  Microsoft x64 argument setup (rcx/rdx/r8/r9 plus stack slots and shadow
  space) while preserving SysV ELF behavior; synthetic TEB/PEB and GS/FS bases
  with stack bounds, ImageBaseAddress, ProcessParameters and BeingDebugged;
  lazy PE IAT/delay-import stub dispatch with import/library/decoded-string
  call trace; bounded writable stack, heap and copy-on-write image sections
  with read-only image faults; synthetic Win32/CRT API return assumptions and
  unknown-import deterministic defaults; explicit modified registers, bounded
  memory writes, assumptions, partial reasons, confidence and provenance;
  step/time/call-depth limits; structured unsupported results for Mach-O and
  non-x86-64 images.
- Windows PE x86-64 decompiler Tier-1 coverage: expanded Win32 GUI/GDI/Kernel32
  prototype tables with Windows return/parameter types, Win64 stack-argument
  recovery, typed Win64 signatures/parameter names, PE IAT and delay-import
  call resolution (including indirect/register/thunk patterns), UTF-16LE wide
  string reconstruction with VA annotations, Windows stack-struct recovery
  (`RECT`, `PAINTSTRUCT`, `POINT`, `MSG`, `WNDCLASSEXW`) with typed fields and
  locals, improved shared-return/diamond structuring, and honest decompile
  uncertainty metadata (`status`, `partial`, `partial_reasons`, `inferred`,
  `observed`, `confidence`). Existing ELF/DWARF decompilation and JSON fields
  remain compatible.
- Mach-O Objective-C 2.0 metadata query (`rex objc` / MCP `objc_info`):
  paginated classes with superclass resolution, instance and metaclass class
  methods (including relative method lists), ivars with resolved offsets/types,
  properties, protocol references, top-level protocols/categories and bounded
  deduplicated selector references. Handles both raw pointers and
  `LC_DYLD_CHAINED_FIXUPS` pointer decoding for `__objc_*` sections, with
  bounded fixup tables, validators and pagination (`cursor`/`limit`).

## [0.2.0] - 2026-12-27

### Added

- Windows static reverse-engineering suite: deep PE32/PE32+ metadata (Rich header, resource tree/version/translations/manifest, delay imports, load config/GuardFlags, debug directories RSDS/NB10, TLS callbacks, x64 `.pdata` unwind, certificate summary, forwarded/ordinal exports and overlay); COFF `.obj` objects, `.lib`/import libraries, archives and relocation-aware code analysis; .NET CLR metadata (COR20, streams, assembly identity/SHA1 token, assembly refs, module/MVID, P/Invoke ImplMap, paginated types with fields/methods/signatures/parameters/nesting) and CIL/IL opcode decoding through `bytecode`; standalone PDB 7.0 MSF reader with modules/sections/CodeView symbols/TPI aggregate types/field-list members/enumerators and C13 module source lines, plus PDB RVA line lookup through `line`; bounded native MSVC C++ demangling wired into `demangle` and symbol metadata; Windows API prototypes and PE IAT/thunk call resolution in the decompiler.
- Mach-O depth: build/source versions, header security flags, bounded dyld export-trie walking, dyld bind/weak/lazy opcode decoding with dylib/segment addresses, chained-fixup import summaries, LC_FUNCTION_STARTS, LC_DYSYMTAB relocations, encryption metadata, and generic `sections`/`symbols`/`imports`/`functions` catalog support for thin/fat first slices.
- Decompiler loop-carried register recovery with bounded promoted-register declarations/assignments and improved stack local discovery for LEA/indexed slots; liveness ignores nop operands and callee-saved prologue pushes/pops; undefined return registers no longer synthesize bogus `rax` returns.
- Regression coverage expanded to 61 native tests, including Windows PE/COFF/CLR/PDB fixtures, PDB line lookup, Mach-O deep metadata/catalog/Objective-C queries and CLI/MCP parity.

- Multi-architecture ELF and PE code analysis in v0.2.0: generic ELF32/ELF64 parsing (x86, x86-64, ARM, AArch64), Thumb/AArch64/x86-32 Capstone decoding, ARM mapping symbols, `.ARM.exidx` seeds, generalized ET_REL relocations for ELF32/64, CFG/refs/callgraph/graph/similarity support, architecture-aware IR/dataflow, and a bounded heuristic decompiler for ARM, Thumb, AArch64 and x86-32. PE32 i386 images now support section mapping, disassembly, function/CFG recovery, IR and decompilation alongside PE32+.
- Unified bytecode static analysis for Java class files, DEX and WebAssembly via `rex bytecode` and MCP `bytecode`: paginated method/function inventory with descriptors/signatures, bounded instruction decoding with operands/resolved constant-pool references, CFG blocks/successor edges/exception handlers, switch payload recovery, and bounded heuristic pseudocode. Malformed/truncated and oversize inputs fail with structured errors and explicit limits.
- Extended architecture/PE32/ELF32 regression coverage (60 native tests) covering cross-arch callers/refs/callgraph/callgraph relocations, IR, decompilation and JVM/DEX/Wasm bytecode listing/lifting plus CLI/MCP parity.

### Added

- Decompiler use-based type and ABI cleanup: bounded CFG origin/type dataflow
  with frame-slot aliasing, small libc prototype and format-string conversion
  inference, direct-callee summaries (depth<=2, bounded size/budget), pointer
  comparison propagation, spill-width narrowing, compiler `-fzero-call-used-regs`
  epilogue suppression with void-return detection, hidden extern globals,
  local function designators/prototypes, call-temp folding into calls, returned
  argument-count trimming, and forwarded parameter inference. Decompile JSON
  `variables` now reports inferred pointer/bool/narrow types for parameters and
  all recovered frame slots (when no DWARF subprogram names exist); regression
  coverage includes use types, tail-call declarations and ABI clear runs.
- Format detection and bounded metadata readers for PE32/PE32+, thin/fat
  Mach-O, APK/ZIP/JAR, DEX, Java class and WebAssembly, with matching CLI
  and MCP queries. The metadata readers do not lift bytecode. ZIP/APK directory
  pages distinguish malformed input and scan limits from a complete listing.
- The x86-64 engine supports PE32+ and little-endian thin Mach-O for
  section-backed mapping, disassembly, function discovery, CFGs, IR and
  heuristic decompilation. PE uses Win64 integer argument registers;
  Mach-O preserves valid address-zero function symbols. ELF-only metadata
  commands reject those images explicitly.

- Multi-evidence function discovery: relocation targets (REL/RELA data pointers), bounded aligned data/vtable pointer scans, Go `.gopclntab` function seeds with names, reloc-aware init/ctor arrays, broader prologue/tail-target validation, and `analyze` diagnostics for each evidence source (`call`/`gap`/`reloc`/`data`/`vtable`/`gopclntab` functions, seed counts, scanned data bytes, `function_bytes`, scan limits). Function cache format bumped to v2.
- Decompiler expression/value recovery: per-function deduplicated expression arena (bounded 8,192 nodes), per-block compact value state, constant/argument/stack-slot/field/deref/arithmetic/call expression folding, call argument inference, call-temp return folding, materialized multi-write/escaped stack locals, prologue/epilogue elision, DWARF field/type casts, depth/width-aware expression rendering, and stripped-signature argument count/width inference. `rex` MCP decompile output now uses fewer register/stack temporaries and folds simple functions to `return a + b;`/`return p->x + ...;`.
- DecBench integration: `bench/rex_decbench_wrapper.py` converts `rex mcp` JSON decompilation into DecBench-compatible `.c` + `results.json` (and optionally packages via the eval kit); `DecBench.md`/`DecBench.svg` document measured speed/memory/accuracy comparison against Ghidra 12.2/12.1 and ZWord 0.2.6 on the DecBench sample-set (x86-64 ELF scope for REX).
- P3 format/debug expansion: ET_REL synthetic section addresses with relocation-aware ELF/DWARF parsing (`line`, `dwarf`, `decompile`, `disasm`, `map`, `bytes`); ET_CORE typed notes with structured PRSTATUS/PRPSINFO/AUXV/FILE/XSTATE decoding; static/thin archive member scanning (`rex ar`/`archive_members`); built-in bounded DEFLATE/zlib support for `.zdebug_*` and SHF_COMPRESSED zlib sections with explicit zstd-unsupported reporting; `.gnu_debugaltlink`/DWO split DWARF loading; `btf`/`ctf`/`go` readers; `debuginfo` provenance with opt-in build-id lookup; explicit foreign PE/Mach-O/AArch64/raw adapters.
- P4 workflow expansion: structured core-dump view with bounded stack-scan backtrace; explicit ptrace launch debugger (`debug`/`debug_run`) with PIE load-bias mapping, breakpoints, stepping, registers/stack and timeout cleanup; binary function diff (`diff`/`diff_binaries`); token-bound copy-only patch preview/apply with byte/disasm/pseudocode diff and stale/overwrite rejection; bounded concrete x86-64 emulator (`emu`/`emulate_function`); identity-keyed local annotations (`annotate`/`annotations`/`unannotate`); capability-scoped read-only `query` interface; bounded cache GC.
- P5 scaling/operations: `analyze --timeout-ms`/`REX_TIMEOUT_MS` cancellation with `timed_out`/`timeout_ms` progress metadata; `analyze --threads`/`REX_THREADS` bounded deterministic multithreaded linear sweeps with per-thread Capstone handles above threshold; stale/temp cache GC; revised corpus harness `bench/corpus.py`; fixed CFG block/WorkList cap overflow for very large functions.
- Paged whole-program index cache (format version 5): nodes/edges/out-index/names/function fingerprints stored in bounded pages (65,536 nodes, 131,072 edges, 2 MiB names, 4,096 fingerprints per page; effective limits raised to 4M nodes, 8M edges, 128 MiB names, 1M fingerprints and 2 GiB cache), with `index` reporting `paged:true`, `pages`, `fingerprints`, `imports` and `truncated:false`. `refs`/`references` now reuse a valid identity-matched cache and report `cache_hit`, `cache_source`, `cache_path`, `cache_version` and `cache_pages`, falling back to CFG scan on missing/stale/corrupt caches while preserving validation and switch/virtual provenance.
- Cross-binary BSim fingerprint databases: function fingerprints persist in the index cache and standalone `REXBSIM1` databases built with `bsim build FILE --out DB`; `similar --db DB` and `bsim FILE --va VA --db DB` rank foreign-image matches deterministically with `image`/`source_addr` labels (no cross-image `addr` confusion), and MCP exposes `bsim_build` plus optional `db` on `similar_functions`.
- Native FLIRT signature completion: REXSIG3 text and REXSIGB1 binary (`sig make --binary`, auto-detected by `sig match`) databases, full-length wildcard patterns up to 8,192 bytes in compact per-entry allocation under a 16 MiB database budget, min-max function-length ranges, masked-byte CRC32 checks, tail-pattern checks, arbitrary `??` wildcard patterns and bounded entry/byte truncation.
- Dependency resolution completion: parses `/etc/ld.so.cache` (`glibc-ld.so.cache1.1`), expands `$LIB`/`$PLATFORM` dynamic path tokens and improves default search paths; `resolve` adds `version_mismatch`/`version_available` and `unresolved_versioned_symbol` diagnostics; `index`/`graph` add resolved `import` nodes and `dependency_import` edges connecting PLT stubs to dependency symbols/versions/libraries.
- Indirect-call resolution confidence and virtual dispatch: `callgraph`/`cfg`/`graph` mark calls with `confidence` (`exact`, `vtable`, `heuristic`, `unknown`); constant pointer calls resolve `exact`, indexed function-pointer tables (including PIE relative relocations) resolve as `heuristic` multi-target edges, and virtual calls through a recovered receiver type resolve from DWARF class to vtable slot (`virtual_call`, `vtable`, `vtable_slot`). `refs` returns vtable-method `virtual_call` hits with vtable/slot provenance, `graph` persists `virtual_call` and `vtable_reference` edges (cache version 3), IR rows expose `call_confidence`, `vtable_slot` and `receiver_origins`, and unresolved indirect calls are explicitly marked `confidence:"unknown"`, `unresolved:true`, `reason:"unresolved_indirect"`.
- CFG/switch hardening: jump-table recovery supports 1/2/4/8-byte entries with sign/zero extension and relative-base/PIC base+index variants (byte and word tables, table-base and code-base add patterns); unresolved indirect jumps are reported with bounded evidence in `unresolved_jump_sites` (`site`, `block`, `mnemonic`, `operands`, `reason`, truncation flag) and marked `/* unresolved_jump */` in pseudocode.
- Expanded x86-64 IR/dataflow (`ir`/CLI `dataflow`/MCP `ir_function`+`dataflow_function`): register and flag defs/uses, SSA-style definition ids and reaching-definition (`reaching_defs`) chains, live-out register/flag liveness, width and sign/zero-extension tracking, constant/copy/origin propagation across CFG joins and rbp stack slots, stack-slot widths, pointer-argument struct field offsets, alias classes (`stack`/`global`/escaped), return-width inference used for fallback decompiler signatures/return casts, and resolved constant indirect-call targets integrated into `callgraph`/graph edges (`resolved_indirect_call`).
- Exception/unwind analysis: `.eh_frame` LSDA callsite-table and action-chain parsing exposes `eh_call_site`, `eh_landing_pad` and `eh_cleanup` edges in CFG blocks and top-level `eh_edges` (call site, range, landing pad, action, type index, cleanup/role), persists them in the reference graph cache (cache format version 2), and adds marked `synthetic:true` decompiler fallback annotations with instruction provenance without changing canonical direct-branch edges.
- Compact x86-64 IR/dataflow (`ir`/MCP `ir_function`): register defs/uses, constant/copy/origin propagation across CFG and rbp stack slots, pointer-argument inference now used by the decompiler, and resolved constant indirect-call targets integrated into `callgraph`/graph edges (`resolved_indirect_call`).
- Persistent identity-validated function-discovery cache across CLI/MCP sessions (mmap-backed, atomic write, used by `analyze`/`funcs --discover`/cold expansion); warmed analyze/discover queries hit ~1 ms while preserving cold coverage/statistics.
- Dependency resolver sectionless fallback using DT_SYMTAB/DT_STRTAB with DT_HASH/GNU_HASH symbol counts, plus `/etc/ld.so.conf` and `/etc/ld.so.conf.d` search paths.
- CFG-aware typed references: `refs`/`references` and the CLI/MCP `xrefs`/`find_xrefs` aliases validate candidates against recovered CFG instruction boundaries, distinguish call/tail-call/jump/conditional-jump/switch-table/code/data roles, classify target kinds (function, string, global, typeinfo, type_name, vtable, data/rodata/bss), expose `validated` and switch `table`/`table_entry`/`case_index`, and fall back to marked unvalidated gap scans when no function CFG exists. CFG jump-table recovery now also handles LLVM/GCC's `add base, loaded_offset` pattern.
- Persistent whole-program reference graph: `index`/`build_index` builds a compact mmap-backed cache (dev/inode/size/mtime/ctime validated, bounded 262,144 nodes / 1,048,576 edges / 8 MiB names) with function, string, global, type/RTTI, vtable and data nodes and typed edges from CFG references, switch tables, relocations, data pointers and vtable methods; `graph`/`reference_graph` queries incoming/outgoing edges or paginated nodes by kind across sessions and reuses the cache in ~3-4 ms.
- Shared-library dependency and symbol/version resolution: `deps` resolves direct and transitive `DT_NEEDED` libraries through RPATH/RUNPATH/`$ORIGIN`/`LD_LIBRARY_PATH`/system paths and parses `.dynsym`, `.gnu.version` and `.gnu.version_d`; `resolve` matches dynamic imports (including `.gnu.version_r` requirements) to defining libraries, exported symbol values/sizes/types and exact/unversioned version matches.
- BSim-style function similarity (`similar`/`similar_functions`) using a compact 24-lane MinHash sketch of normalized instruction/bigram tokens plus CFG shape statistics (bounded scan budget and score threshold), and expanded FLIRT-style signatures to 256-byte patterns with arbitrary `??` wildcard byte patterns (contiguous or space-separated, `*` length wildcard) in signature databases.
- Structured decompiler control-flow recovery: dominators/postdominators and
  natural-loop detection now emit `if`/`else`, `while`/`break`/`continue`,
  coupled `switch`/`case` bodies, compact single-line conditional branches and
  simplified negated conditions instead of a label/goto per block. Remaining
  shared/irreducible gotos are annotated with target hints such as
  `/* target: call sub_48ff80() */` so dispatcher handlers remain traceable.
- Decompile line slicing and pagination (`line_start`, `line_limit`, `next_line`,
  `lines_emitted`, `total_lines`) plus bulk `decompile-all`/MCP `decompile_all`
  function pages, CFG block pagination (`cursor`/`limit`, `blocks_total`,
  `blocks_offset`, `blocks_emitted`, `blocks_truncated`, `next_cursor`,
  default 128 blocks), and first-class reverse `callers` direct call/tail-jump
  queries with caller attribution and cursor pagination.
- Decompiler now annotates RIP-relative/string literals and printable immediate
  constants, infers `void*` parameter hints from dereferences, handles common
  `vmov*` AVX moves, `vzeroupper` and `shrx`, and keeps explicit `asm()`
  fallbacks for unsupported instructions.
- Structured decompilation emits an in-memory line buffer, so line paging and
  `decompile_all` serialize pages from the same structured body; on the large
  stripped dispatcher function labels dropped from ~916 to ~153 and explicit
  gotos from ~744 to ~268 while preserving structured `if`/`while`/`switch`
  control flow and target hints for every remaining goto.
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

- CET PLT stubs retain the `endbr64` entry address even when the jump uses a
  BND prefix. Decompilation keeps stack-guard checks as guard metadata rather
  than source branches, recovers live values at simple two-predecessor joins,
  splits shared return blocks per path, groups switch cases that share a
  target, and marks unlifted atomic and repeated string operations rather
  than replacing them with ordinary writes.
- Decompiler scalar floating-point support: `movss`/`movsd`, scalar SSE
  arithmetic and conversions, `comi`/`ucomi` comparisons, xmm argument/return
  inference, and `double`/`float` declarations. Added integer `div`/`idiv`
  quotient/remainder recovery, `btc`/`btr`/`bts` bit updates, and recovered
  switch index expressions from two-step jump-table loads.
- Object-file ET_REL code addresses now resolve `.rela.text`/`.rel.text`
  PC-relative targets (direct calls, branches, RIP references) and
  `.rela.rodata` jump-table entries through the synthetic section layout.
  Fixed `xor reg,reg` zeroing from being counted as an argument read in
  decompiler signature inference.
- Decompiler return-path and value-join recovery: predecessors of epilogue
  return blocks emit direct returns (no shared label/goto), two-path joins
  include call results and pure arithmetic (including mixed 32/64-bit values),
  and branch-direct joins emit an explicit `else` assignment. `decompile` JSON
  also exposes structured `variables` (`name`, `type`, `kind`, `arg_index`,
  `stack_offset`, `size`) for parameters and materialized stack locals; the
  DecBench wrapper maps them to native backend variable metadata
  (`convert_variables`).
- SysV ABI instrumentation cleanup: stack-protector guard branches whose
  failure path is the fallthrough block are suppressed without losing normal
  return values, and variadic `xmm0..xmm7` save blocks are recognized and
  omitted from lifted control flow and signature inference.

- Kept the 150 ms benchmark gate after P2 indexing/signature/dependency work (final `bench/features.py --runs 15 --slow-runs 3`: callgraph perf 0.41 ms, refs perf 62.07 ms, fixture fast paths 0.22-0.53 ms, warmed analyze build/rex 0.34 ms; `/usr/bin/perf` index 102,883 nodes / 226,527 edges / 7,775 fingerprints / 9 pages / 17 MiB cache / ~54 MiB RSS / 1.82 s, untruncated).
- Kept the 150 ms benchmark gate after indirect/vtable resolution and switch hardening: final `bench/features.py --runs 15 --slow-runs 3` callgraph perf ~0.40-0.48 ms, refs perf ~65-66 ms, fixture fast paths ~0.23-0.51 ms, warmed analyze build/rex ~0.3-0.5 ms; cold single-core ~144-150 ms. `/usr/bin/perf` graph index remains untruncated (102,883 nodes / 225,907 edges, ~53 MiB RSS, ~1.8 s) and uses bounded table/vtable resolution.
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

### Changed

- Normalized discovered function bounds: sorted function entries are disjoint
  and clamped to the next recovered start, CFG traversal treats direct call
  starts as function boundaries and stops tail jumps into other functions, and
  internal code pointers inside known FDEs are no longer promoted to functions.
  Cold `func`/`cfg`/`decompile` queries on stripped non-FDE addresses expand
  discovered functions before resolving, removing order-dependent results
  before/after `analyze` (on `build/rex`: 220 overlaps -> 0 and absurd spans
  removed).

### Fixed

- Fixed symbol version resolution for `VERDEF` entries to read the `Verdaux` name offset correctly, and added regression coverage for shared-library versioned imports.
- Fixed CLI/MCP `xrefs`/`find_xrefs` routing to the CFG-aware reference engine while preserving the legacy result model.
- Closed executable coverage gaps and recovered cold code:
  - Jump-table detection now infers bounds from `movzx`/`movsx`/`and` masks
    without an explicit `cmp`, probes contiguous relative/absolute tables,
    tracks table bases and index bounds across blocks and calls (preserving
    callee-saved registers), and resolves recovered tables iteratively.
  - Discovery seeds every direct call target from the linear sweep, collects
    static `.init_array`/`.fini_array` pointers even for non-dynamic
    executables, and recursively scans remaining non-padding executable gaps
    as `sources:["gap"]` functions.
  - Constant immediates and internal IBT `endbr64` landing pads are rejected as
    false function starts, verified alignment padding is absorbed into the
    preceding function range, and `analyze.discovered_functions` is
    deterministic after cold function queries.
  - On `build/rex` this yields 0 uncovered `.text` bytes, 0 overlaps, 0 missing
    direct-call targets, and 33/33 `"usage: rex"` references attributed to
    `sub_43afc0`; the stripped dispatcher is fully recovered
    (`0x43afc0..0x446300`, 2,053 blocks, 9,562 instructions, 3 jump tables,
    no unresolved jumps, 10,621 decompiled lines).
- Fixed order-dependent cold function resolution: querying a mid-function
  address in a stripped non-FDE region no longer synthesizes a fake function at
  that exact address with `sources:["address"]`; it resolves to the recovered
  containing function with normalized bounds.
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

- Kept the 150 ms benchmark gate after adding LSDA/CFG exception analysis and expanded IR dataflow (final `bench/features.py --runs 15 --slow-runs 3`: all fixture fast paths 0.24-0.54 ms, `cfg`/`callgraph` perf 0.42/0.46 ms, `refs /usr/bin/perf` 64.45 ms, warmed `analyze build/rex` 0.39 ms / `funcs --discover` 0.55 ms, cold single-core ~147-149 ms); graph cache version bumped to force EH-edge regeneration.
- Met the 150 ms benchmark gate on the self-hosted host: `refs /usr/bin/perf` dropped from ~213 ms to ~60-66 ms via raw target-byte prefilters and CFG validation only for candidate/indirect-jump functions; cold `analyze build/rex`/`funcs --discover` dropped to ~140-150 ms by skipping redundant FDE-function CFG re-parsing while preserving cold-tail/PLT/source semantics, lazy materializing jump-table ops only when unresolved dataflow is needed, and reusing the validated discovery cache on warm runs (~0.3-0.5 ms). All fixture fast paths remain sub-millisecond.
- Added bounded, memory-conscious indexing and analysis paths: persistent graph cache uses mmap and fixed 32-byte edge records (~24 MiB peak RSS to build `build/rex`, ~3.6 MiB RSS for `graph` queries; uncapped `/usr/bin/perf` cache 225,907 edges / 15 MiB, ~48 MiB build RSS); CFG-aware `refs` parses only candidate/indirect-jump functions and stays ~213 ms on `/usr/bin/perf`; similarity sketches are 24 lanes (~few hundred bytes per active function) and signature DB entries are capped at 16,384 with 256-byte patterns.
- Cut whole-binary analysis cost while preserving coverage and fast paths:
  detail-free linear call sweep, persistent discovery dedup across gap rounds,
  compact cached jump-table transfer ops (`RJtOp`) avoiding block
  re-disassembly during cross-block dataflow, O(1) block/worklist hash indexes
  and an incoming cmp-bound map replacing quadratic predecessor scans,
  lightweight discovery CFG parsing (no instruction text/byte copies), inline
  cached PT_LOAD/executable-range lookups, and enum-based register
  canonicalization. On `build/rex`, `analyze` dropped from ~655 ms to ~212 ms
  (~3.1x) and `funcs --discover` from ~658 ms to ~216 ms; analyzed MCP
  dispatcher pages dropped from ~15.5 ms to ~4.9 ms for `function_cfg` and
  from ~43.7 ms to ~20.6 ms for a 512-line `decompile` page. Fixture fast
  paths remain sub-millisecond (`inspect` 0.22 ms, `funcs` 0.46 ms on `perf`,
  `func` 0.44 ms, `cfg` 0.43 ms, `callgraph` 0.44 ms, `decompile` 0.38 ms,
  paged `cfg` 0.40 ms, `callers` 0.43 ms, `analyze` fixture 0.52 ms).
- Added `bench/features.py` for repeatable first-answer and whole-binary
  analysis benchmarks, including paged CFG/decompile, resumed decompile,
  `decompile_all` and `callers`. Current pinned checks on `5a65313` show
  sub-millisecond first pages (`funcs` 0.49-0.57 ms on `perf`, 0.83-0.92 ms on
  `libLLVM.so`; `func`/`cfg`/`callgraph` ~0.43-0.48 ms; `dwarf`/`line`/`inline`
  ~0.25-0.29 ms; `decompile` 0.43 ms, page 0.45 ms, resume 0.44 ms;
  `decompile-all` 0.60 ms; paged `cfg` 0.38-0.39 ms; fixture `callers`
  0.40-0.43 ms) and no regression on `bench/run.py` traversals (`inspect`
  0.22-0.28 ms, 128-insn disasm 0.43 ms, full `libLLVM.so`
  sections/symbols/imports/strings 0.51/72/1.25/327 ms). Whole-binary
  `analyze`/`funcs --discover` are bounded at ~345-358 ms on `build/rex`;
  `refs` remains a whole-executable sweep (~7 ms on `ls`, ~189 ms on `perf`)
  and `callers` ~104 ms on `build/rex` after analysis. Per-page `function_cfg`
  on a large stripped function is ~7 ms and structured `decompile` is
  ~10-15 ms (full body structuring before slicing) in an analyzed MCP session;
  cold non-FDE resolution pays one-time discovery.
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

[Unreleased]: https://github.com/PinkGremlin/REX/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/PinkGremlin/REX/releases/tag/v0.2.0
[0.1.0]: https://github.com/PinkGremlin/REX/releases/tag/v0.1.0
