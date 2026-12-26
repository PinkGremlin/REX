# Changelog

All notable changes to REX are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
