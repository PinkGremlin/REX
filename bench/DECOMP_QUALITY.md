# REX Decompilation Quality Evaluation

`bench/decomp_quality.py` is a pseudo-C clarity/readability regression suite
specifically for `rex decompile` and `rex decompile-all`. It complements:

- `bench/features.py`, which gates query latency;
- `bench/fidelity.py`, which gates structural/semantic decompiler fidelity on a
  held-out multi-language corpus.

This harness answers: **"did the emitted pseudo-C become less readable, less
complete, or less structurally sound?"** It never uses `build/rex` or any REX
artifact as a corpus target. Fixtures are generated from small C/C++ sources
and compiled with locally available toolchains; all temporary files live under
the system temp directory and are removed on exit.

## Corpus and categories

The generated fixture has 13 known target functions covering arithmetic,
branches, switch, loops, nested loops, recursion/iteration, direct calls,
indirect calls, struct pointer access, stack locals and goto/irreducible flow.

| Axis | Coverage |
|---|---|
| Compilers / tools | `clang`, `gcc`, `clang++`, `g++`, `x86_64-w64-mingw32-gcc` |
| Languages | C, C++ |
| Formats | little-endian ELF (x86-64, x86-32, ARM, AArch64), PE32+ |
| Optimizations | C at `-O0/-O1/-O2/-Os`, C++ at `-O0/-O2`, PE at `-O0/-O2`, cross-arch objects at `-O1` |
| Commands measured | per-target `rex decompile --va`, plus `rex decompile-all` pages |

`--quick` builds only the tiny clang/gcc `-O1` x86-64 C executables for fast
smoke checks (about 1 second on the reference host). The full mode adds C/C++
optimization levels, PE via MinGW, and clang cross-architecture ELF object
fixtures. Missing tools or failed builds are skipped gracefully and listed in
the report; if no fixture can be built, the harness exits 2.

## Metrics

All ratios are bounded to `[0, 1]` and computed over target function
decompilations unless noted. Counts (including raw identifier and declaration
counts) are also emitted in JSON.

### Coverage and completeness

- **target_found_rate**: known fixture targets located via symbols/exports.
- **pseudocode_success_rate**: located targets that return valid decompile JSON
  with a parsed schema; `decompile_all_success_rate` and
  `decompile_all_item_success_rate` cover the bulk `decompile-all` page.
- **argument_completeness / argument_exact_rate**: recovered parameter count
  covers / equals the known fixture arity (`~rN` Go-style slots are ignored).
- **unresolved_call_rate**: `calls_unresolved / calls_total` from
  `analysis_passes`.
- **type_coverage**: `typed_rows / instructions_total`.
- **unsupported_rate**: `instructions_unsupported / instructions_total`.
- **unlifted_line_rate**: emitted lines matching `/* unsupported:` divided by
  code lines, capturing semantic gaps that survive into the pseudo-C text.

### Control-flow and readability

- **goto_rate / label_rate / goto_label_rate**: lines containing `goto`,
  emitted `L_<hex>:` labels, and their union, divided by code lines.
- **unreachable_label_rate**: labels defined in emitted lines that are not
  referenced by any `goto` target, divided by label lines (0 when no labels).
- **duplication_rate**: duplicate normalized non-empty lines (count minus one)
  divided by code lines.
- **block_duplication_rate**: duplicate adjacent statement-line windows divided
  by all windows.
- **machine_identifier_rate**: lines containing any machine-style identifier
  (`tmp_0x...`, `reg_...`, address-containing identifiers, or `local_<digits>`)
  divided by code lines. Separate rates and counts are reported for each class:
  `tmp_identifier_rate/count`, `raw_reg_identifier_rate/count`,
  `address_identifier_rate/count`, and `cryptic_local_identifier_rate/count`.
- **prototype_presence_rate**: decompiled functions with a parseable function
  prototype/signature.
- **declaration_presence_rate**: decompiled functions with a valid prototype,
  structured variable metadata, or declaration lines.
- **declaration_syntax_valid_rate / duplicate_declaration_rate**: declaration
  lines that parse as valid C-like declarations and functions with repeated
  declarations of the same name.

### Provenance, trust and structure

- **line_provenance_coverage / line_confidence_coverage /
  line_provenance_confidence_coverage**: emitted lines carrying valid
  provenance (`lifted|synthetic|heuristic|inferred|unlifted`) and/or a numeric
  confidence in `[0, 1]`; `mean_line_confidence` is also reported.
- **verification_failure_rate**: functions with `verification.failed` or
  non-empty verification failures.
- **structural_check_rate**: functions whose emitted fragment has balanced
  braces/parentheses/brackets, no invalid declaration-like lines, and no
  duplicate declarations.
- **compile_check_rate**: among feasible fragments, those accepted by
  `clang -fsyntax-only` (or `gcc` if clang is unavailable). The fragment is
  formed from the signature plus emitted body wrapped in `{ ... }` with a
  fixed typedef preamble. Fragments containing machine statements, unsupported
  markers, computed gotos, truncated bodies or non-builtin signature types are
  marked infeasible instead of failing; `compile_feasible_rate` reports the
  feasible fraction. `--no-compile-check` disables the compiler invocation.
- **determinism_rate**: repeated identical decompile and `decompile-all` calls
  whose raw stdout matches byte-for-byte (`--runs` clamped to 1..5).
- **latency_per_decompile_ms**: per-target subprocess latency gate. By default
  the report is deterministic and shows a coarse latency bucket (for example
  `<=10ms`); `--timing` additionally emits exact median/mean/p95/max values.
  The latency gate compares the measured median against the threshold.

### Category breakdown

JSON `breakdown` groups the same metrics/counts by `arch`, `format`, `compiler`
and `optimization`; Markdown renders one table per axis. This makes
architecture- or compiler-specific readability regressions visible even when
the aggregate gate passes.

## Thresholds and baseline

Thresholds live in `DEFAULT_THRESHOLDS` in `bench/decomp_quality.py`, and a
failing gate exits 1. Baseline on the reference host (clang 23.1.5,
gcc 16.2.1, 17 full cases / 221 target decompilations; quick: 2 cases / 26
decompilations) is:

| Metric | Full baseline | Quick baseline | Gate |
|---|---:|---:|---|
| target_found_rate | 1.0000 | 1.0000 | >= 0.95 |
| pseudocode_success_rate | 1.0000 | 1.0000 | >= 0.95 |
| decompile_all_success_rate | 1.0000 | 1.0000 | >= 0.98 |
| decompile_all_item_success_rate | 1.0000 | 1.0000 | >= 0.98 |
| argument_completeness | 0.9774 | 1.0000 | >= 0.90 |
| unresolved_call_rate | 0.1667 | 0.2000 | <= 0.35 |
| type_coverage | 1.0000 | 1.0000 | >= 0.85 |
| goto_label_rate | 0.0461 | 0.0526 | <= 0.15 |
| unreachable_label_rate | 0.0000 | 0.0000 | <= 0.20 |
| duplication_rate | 0.0793 | 0.0564 | <= 0.15 |
| block_duplication_rate | 0.0135 | 0.0000 | <= 0.10 |
| machine_identifier_rate | 0.4213 | 0.4962 | <= 0.55 |
| cryptic_local_identifier_rate | 0.1166 | 0.0000 | <= 0.20 |
| prototype_presence_rate | 1.0000 | 1.0000 | >= 0.95 |
| declaration_presence_rate | 1.0000 | 1.0000 | >= 0.90 |
| declaration_syntax_valid_rate | 0.9971 | 1.0000 | >= 0.95 |
| duplicate_declaration_rate | 0.0000 | 0.0000 | <= 0.05 |
| unsupported_rate | 0.0006 | 0.0000 | <= 0.03 |
| unlifted_line_rate | 0.1241 | 0.0000 | <= 0.20 |
| line_provenance_coverage | 1.0000 | 1.0000 | >= 1.00 |
| line_confidence_coverage | 1.0000 | 1.0000 | >= 1.00 |
| line_provenance_confidence_coverage | 1.0000 | 1.0000 | >= 1.00 |
| verification_failure_rate | 0.1991 | 0.1538 | <= 0.30 |
| determinism_rate | 1.0000 | 1.0000 | >= 1.00 |
| structural_check_rate | 0.9412 | 1.0000 | >= 0.90 |
| compile_check_rate | 0.9266 | 1.0000 | >= 0.85 |
| latency_per_decompile_ms | <=10ms (median 1.92 ms with `--timing`) | <=10ms | <= 250 |

Baseline counts worth watching: 221/221 targets found and decompiled, 238/238
deterministic repeats matched, 177 fragments compile-feasible and 164 passed,
and 299 unlifted lines. The current structural/compile gaps come from existing
decompiler output on some cross-architecture and PE functions (for example
unbalanced branches or machine statements); the gates intentionally bound
these rates rather than requiring zero failures.

Interpretation guidance:

- A drop in **pseudocode_success_rate**, **argument_completeness** or
  **prototype/declaration_rate** indicates lost structural recovery.
- Rising **unresolved_call_rate**, **unsupported_rate** or
  **unlifted_line_rate** indicates lifting/semantic regressions.
- Rising **goto_label_rate**, **unreachable_label_rate**,
  **duplication_rate** or **structural_check_rate** failure indicates weaker
  control-flow structuring.
- Rising **machine_identifier_rate** (especially `tmp_0x`, `reg_*`,
  `address_identifier_rate` or `cryptic_local_identifier_rate`) indicates more
  raw-register/address naming leaking into pseudo-C.
- Any **line provenance/confidence coverage** below 1.0 or **determinism_rate**
  below 1.0 is a hard contract regression.
- Use the **category breakdown** to locate which architecture/format/compiler
  or optimization level caused a change before tuning thresholds.

## Usage

```sh
# fast smoke run (clang/gcc -O1 C, deterministic output)
python3 bench/decomp_quality.py --quick

# full held-out readability corpus with reports
python3 bench/decomp_quality.py --runs 2 \
  --json /tmp/rex-decomp-quality.json \
  --markdown /tmp/rex-decomp-quality.md

# include exact host-dependent latency measurements
python3 bench/decomp_quality.py --quick --timing --json /tmp/dq.json

# experiment with one gate
python3 bench/decomp_quality.py --quick \
  --threshold machine_identifier_rate=0.60

# latency regression gate (unchanged)
python3 bench/features.py --runs 15 --slow-runs 3
```

Exit codes: 0 = all gates passed; 1 = at least one regression gate failed;
2 = missing `build/rex`, no usable compiler/toolchain, or invalid arguments;
3 = overall `--budget-seconds` exceeded. Per-query, build and compile-check
timeouts plus `--budget-seconds` (default 180 s) bound runtime.

The default JSON/Markdown output is deterministic: sorted cases, skipped
entries, breakdown groups and gates; no timestamps, absolute paths or
wall-clock values. Exact latency fields are omitted unless `--timing` is
passed, and are the only host-dependent fields in the report.

## Limitations

- Fixtures are tiny and target readability heuristics; they do not replace
  DecBench semantic/byte-equivalence scoring or `bench/fidelity.py`.
- The optional compile check is a syntax-only check of isolated pseudo-C
  fragments with a synthetic typedef preamble, not a semantic verification or
  link test; infeasible fragments (machine statements, unknown signature
  types, computed gotos, truncation) are explicitly skipped.
- Structural/compile-check failures can reflect real decompiler readability
  bugs; thresholds are baseline-relative upper/lower bounds, not a zero-defect
  claim.
- Cross-architecture cases are optional and depend on clang's target headers
  being usable without a sysroot; missing toolchains are skipped rather than
  failed.
- Latency is host-dependent; the default deterministic bucket is intended for
  report stability, while `--timing` gives local measurements.
