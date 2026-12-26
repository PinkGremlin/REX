# Contributing to REX

Thanks for helping improve REX. Keep changes focused on evidence the engine
can actually observe, keep output bounded, and preserve the parity between the
CLI and MCP interfaces.

By participating, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
Contributions are accepted under the [Apache License 2.0](LICENSE).

## Development setup

Requirements:

- Linux x86-64
- Blood v0.0.23
- Clang 16 or newer (the static build needs the system static C library)
- Git

Capstone 5.0.9 x86 headers and static archive are vendored under
`vendor/capstone/`. No system Capstone installation is required.

Install Blood from the upstream release, then check it is on `PATH`:

```sh
blood --version
```

From a fresh checkout:

```sh
blood check
blood lint
tools/build-static.sh
blood test --engine native
```

`tools/build-static.sh` builds `build/rex` as a statically linked executable.
`blood build --release -o build/rex` builds the default dynamically linked
glibc executable and links Capstone from the vendored archive.

The native writerless-pipe test uses `mkfifo`. The benchmark scripts use
Python 3 and optional `perf`.

## Repository layout

| Path | Responsibility |
|---|---|
| `src/main.blood` | CLI parsing and output |
| `src/elf/image.blood` | ELF validation, address mapping, query dispatch |
| `src/elf/catalog.blood` | Sections, symbols, strings, reference page scanners |
| `src/analysis/disasm.blood` | Bounded Capstone disassembly |
| `src/analysis/xrefs.blood` | Executable-segment cross-reference scanning |
| `src/serialize.blood` | Compact JSON serializers |
| `src/mcp/server.blood` | stdio MCP transport and tool dispatch |
| `src/native/x86.c` | Capstone binding |
| `src/native/strings.c` | SIMD string scanner and JSON emitter |
| `src/native/symbols.c` | Symbol scanner and JSON emitter |
| `src/tests/elf_tests.blood` | Blood unit and CLI/MCP integration tests |
| `bench/` | Comparative benchmarks and perf drivers |
| `tools/` | Static linking and build helpers |
| `vendor/capstone/` | Pinned Capstone headers, static archive, license |

## Making a change

1. Open a small, focused change. Put shared behavior in the engine, not in the
   CLI or MCP layer.
2. Keep request, output, and scan limits bounded. Validate untrusted ELF
   fields with checked arithmetic before slicing or allocating.
3. Preserve provenance and uncertainty: distinguish file bytes from zero-fill,
   symbol-table origins, inference markers, and incomplete scans.
4. Add or update native tests in `src/tests/elf_tests.blood`. Fast C paths must
   stay in parity with the Blood reference page serializers.
5. Run the finish gates before asking for review:

   ```sh
   blood check
   blood lint
   tools/build-static.sh
   blood test --engine native
   ```

6. For parser, decoder, scanner, or MCP changes, run the relevant benchmark
   and profile check:

   ```sh
   python3 bench/run.py --runs 3
   python3 bench/profile.py --target /usr/lib/libLLVM.so.23.1 --view strings --limit 4096
   ```

   Do not claim a speedup from a run that skipped coverage or returned
   incomplete results.

## Style

- Match the surrounding Blood and C style; avoid unrelated refactors.
- Comments should explain invariants, hazards, or non-obvious tradeoffs, not
  restate the next line.
- Keep JSON field names, error codes, and cursor semantics stable. Treat wire
  schema changes as reviewed changes and update `README.md` with the tests.
- Prefer the vendored static Capstone archive; do not silently add a runtime
  shared-library dependency.

## Commits and pull requests

- Keep commits focused; explain the reason for the change in the message.
- Include tests or a clear justification when a change is docs-only.
- Do not commit `build/`, `bench/results/`, `package.lock`, `opencode.json`,
  `.vscode/`, or local plan files; they are intentionally ignored.
- Add user-visible changes under `[Unreleased]` in `CHANGELOG.md`.
- Describe the commands you ran in the pull request, including whether the
  static build and native tests passed.

## Security

Do not report vulnerabilities in public issues or pull requests. Follow
[SECURITY.md](SECURITY.md) and use GitHub private vulnerability reporting.
