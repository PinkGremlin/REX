# REX Evaluation Methodology

`bench/fidelity.py` is a held-out fidelity evaluation harness for REX's static
decompiler and IR pipeline. It is deliberately separate from the latency gate
in `bench/features.py`: the fidelity harness answers "did analysis quality
regress on unseen binaries?", while `bench/features.py` answers "did query
latency regress?".

## Held-out corpus

The harness generates a small fixture source set in a temporary directory and
compiles it with locally available toolchains only. Missing tools or failed
builds are skipped gracefully and listed in the JSON/Markdown output.

| Axis | Coverage |
|---|---|
| Compilers | `clang`, `gcc`, `clang++`, `g++`, `rustc`, `go`, `x86_64-w64-mingw32-gcc` |
| Languages | C, C++, Rust, Go |
| Formats | little-endian x86-64 ELF, Windows PE32+ |
| Optimization levels | C at `-O0/-O1/-O2/-Os`, C++ at `-O0/-O2`, Rust at `-O0/-O2`, PE at `-O0/-O2`, Go default |
| Function shapes | arithmetic, branches, switch, loops, recursion/iteration, direct calls, indirect call, struct pointer access, C++ virtual dispatch |

The corpus is built from generated sources, never from `build/rex` or another
REX artifact. `--quick` builds only the tiny clang/gcc `-O1` C fixture for fast
smoke tests. All generated files live under the system temp directory and are
removed on exit; no generated corpus is committed.

## Metrics

Metrics are structural/behavioral rather than line-count comparisons:

- **target_found_rate / decompile_success_rate**: fixture target functions
  located by symbol/export/Go metadata and successfully decompiled.
- **argument_completeness**: target functions whose recovered parameter count
  covers the known fixture arity. Go's synthetic `~rN` return slot is ignored.
- **unresolved_call_rate**: `calls_unresolved / calls_total` from decompiler
  `analysis_passes`; the fixture intentionally includes one unresolved indirect
  call, so the gate allows a bounded rate.
- **type_coverage**: `typed_rows / instructions_total` from IR/dataflow metrics.
- **goto_rate**: emitted lines containing `goto` divided by emitted code lines.
- **unstructured_rate**: functions with unstructured edges or the
  `unstructured_control_flow` partial reason divided by decompiled functions.
- **duplication_rate**: repeated normalized emitted lines divided by code lines.
- **lift_coverage**: instruction-weighted `coverage_permille / 1000`.
- **unsupported_rate**: `instructions_unsupported / instructions_total`.
- **verification_failure_rate**: functions with `verification.failed` divided by
  decompiled functions.
- **determinism_rate**: repeated identical REX queries whose raw stdout matches
  byte-for-byte (`--runs`, clamped to 1..5).
- **format_query_success_rate / format_uniform_rate**: success of the common
  `inspect`, `summary`, `funcs --discover`, `decompile-all`, `dataflow` and
  `emulate` queries across all cases and across each format (ELF/PE) separately.
- **crosscheck_consistency**: simple ABI-compatible pure functions where bounded
  emulation completes with the expected return value and decompilation emits a
  usable return path. Go functions are excluded from emulation cross-checks
  because Go uses its own internal calling convention; switch/loop fixtures are
  excluded because they may use control flow the bounded emulator does not
  implement.

Thresholds live in `DEFAULT_THRESHOLDS` in `bench/fidelity.py`. A failing gate
makes the process exit non-zero (1); missing tools are skipped rather than
treated as failures, and a missing `build/rex` or zero built cases exits 2.
Individual gates can be overridden with `--threshold NAME=VALUE` for local
experiments.

## Usage

```sh
# fast smoke run (tiny generated clang/gcc C fixture)
python3 bench/fidelity.py --quick

# full held-out corpus with deterministic output files
python3 bench/fidelity.py --runs 2 --json /tmp/rex-fidelity.json \
  --markdown /tmp/rex-fidelity.md

# latency regression gate (unchanged)
python3 bench/features.py --runs 15 --slow-runs 3
```

The JSON summary has a stable schema (`schema_version: 1`), sorted case/tool
metadata, aggregate metrics/counts, per-format query success and gate results.
It contains no timestamps, absolute paths or wall-clock timings so repeated
runs on the same host/toolchains produce identical output. Runtime is bounded by
per-query/per-build timeouts and `--budget-seconds` (default 120 s).

## Limitations

- Fixtures are intentionally tiny and target structural fidelity; they do not
  measure semantic equivalence of arbitrary compiler output or source-level
  type reconstruction.
- Verification failures are reported as-is; the current baseline includes
  known heuristic findings (for example folded call side-effect checks and
  compiler-generated unreachable switch blocks), so the regression gate is a
  bounded upper rate rather than a zero-failure requirement.
- Cross-checks cover simple pure ABI-compatible functions only. Indirect calls,
  function-pointer arguments and Go ABI calls are not emulation-checked.
- Compiler availability and versions vary by host; skipped cases are explicit
  and aggregate thresholds account for the available corpus.
