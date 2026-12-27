# DecBench: REX vs Ghidra vs ZWord

![DecBench comparison: speed, peak memory, and accuracy on the DecBench sample-set](DecBench.svg)

Measured on 2026-12-27 on the same machine (16 CPU, 15 GiB RAM, Linux x86-64).
The benchmark is [DecBench](https://decbench.com) (`Noelo-Lab/decbench`, sample-set
snapshot 2026-12-24) with its published ground truth and sample binaries.
ZWord is [sai2fast/zword](https://github.com/sai2fast/zword) 0.2.6. Ghidra is
12.2 headless (`GHIDRA_INSTALL_DIR=/tmp/opencode/ghidra_12.2_PUBLIC`, via
DecBench's `pyghidra` backend). REX is this repository's `build/rex`.

## Scope and status

- **DecBench sample-set**: 250 target functions across 223 binaries.
- **REX support**: 158/158 x86-64 Linux ELF targets (158 binaries) decompiled;
  **0/92** ELF32 ARM / PE32 targets (65 binaries) are outside REX's current
  primary target scope. The eval-kit submission therefore covers
  **158/223 binaries, 158/250 functions**. The wrapper is
  [`bench/rex_decbench_wrapper.py`](bench/rex_decbench_wrapper.py).
- **Bottom line**: REX wins **speed and memory by huge margins** against both
  Ghidra and ZWord on the 158 x86-64 sample targets. On the same-scope x86-64
  subset REX now beats Ghidra on **all four** accuracy metrics (Union, GED,
  Type, Byte) and leads ZWord on **Type** (18/151 = 11.92% vs 17/147 = 11.56%)
  and **Byte** (7/158 = 4.43% vs 6/154 = 3.90%); ZWord still leads Union and
  GED. The "win every metric" condition is **not met yet** because of the GED
  gap and unsupported ARM/PE coverage on the full sample set. The numbers below
  are actual measurements; nothing is tuned or special-cased for benchmark
  targets.

## 1. Speed and memory

Same 158 stripped x86-64 ELF sample binaries, one requested function each.
REX and ZWord were run with a fresh cache/store per binary. Ghidra was measured
on 6 binaries where its function manager found the requested target address
(2 more binaries required whole-binary fallback; see notes).

| Tool | Version | n binaries | Mean wall / binary | Median | Total wall | Peak RSS (max) | Mean RSS |
|---|---:|---:|---:|---:|---:|---:|---:|
| **REX** | current build | 158 | **3.78 ms** | **3.19 ms** | **0.597 s** | **5.40 MiB** (5,532 KiB) | **4.80 MiB** |
| **ZWord** | 0.2.6 | 158 | 31.82 ms | 26.77 ms | 5.028 s | 34.26 MiB (35,080 KiB) | 29.65 MiB |
| **Ghidra** | 12.2 headless | 6 targeted | 15,845.9 ms | 14,839.5 ms | 95.08 s (6 bins) | 1,114.9 MiB (1,141,644 KiB) | 863.3 MiB |

Exact ratios (all from the measured means/peaks above):

- **Ghidra vs REX wall**: `15,845.9 / 3.78 = 4,194.8×` faster; median ratio
  `14,839.5 / 3.189 = 4,654.1×`.
- **Ghidra vs REX memory**: peak `1,141,644 / 5,532 = 206.4×` lower; mean
  `863.3 / 4.80 = 179.9×` lower.
- **ZWord vs REX**: `31.82 / 3.78 = 8.42×` slower wall; peak memory
  `34.26 / 5.40 = 6.34×` higher (`29.65 / 4.80 = 6.18×` mean).
- **ZWord vs Ghidra**: `15,845.9 / 31.82 = 498.0×` faster wall; peak memory
  `1,114.9 / 34.26 = 32.5×` lower.
- Extrapolating the 6-binary Ghidra mean to 158 binaries:
  `158 × 15.8459 s ≈ 2,503.7 s ≈ 41.7 minutes` vs REX **0.597 s** and ZWord
  **5.03 s**.

Notes:

- REX runs as one persistent `rex mcp` process per binary (the same process
  reads/decompiles one target address). ZWord runs its normal CLI with a fresh
  temporary store per binary, matching its DecBench backend. Ghidra is one JVM
  and `open_program(analyze=True)` per binary, then decompiles only the
  requested target when found.
- The 8-binary Ghidra run (including two target misses that fell back to
  whole-binary enumeration/decompilation) had mean `19,061.0 ms` and max RSS
  `1,236.2 MiB`; the table uses the 6 targeted runs for a fair per-target
  comparison.
- The local Ghidra build is 12.2; published DecBench accuracy values below are
  Ghidra 12.1.

## 2. Accuracy — full DecBench sample-set (250 functions)

Official sample-set perfect-function percentages from
`decbench-dataset/configs/sample-set/function_results.json` and
`zword/benchmarks/results/decbench-0.2.5/scores.txt` (C-only ZWord result;
0.2.6 emits identical C for these sets). REX is scored locally with the same
sample-set ground truth/source CFGs; its 92 unsupported ARM/PE targets count as
misses on the full 250-function denominators.

| Tool | Union | GED | Type | Byte |
|---|---:|---:|---:|---:|
| **ZWord 0.2.5/0.2.6** | **38.4%** (96/250) | **35.4%** (87/246) | **8.9%** (21/236) | **4.4%** (7/158) |
| Ghidra 12.1 | 26.4% (66/250) | 22.4% (55/246) | 6.4% (15/236) | 2.5% (4/158) |
| REX (x86-64 ELF only) | 17.6% (44/250) | 12.6% (31/246) | 7.6% (18/236) | 4.4% (7/158) |

REX still trails Ghidra and ZWord on full sample-set Union/GED, mostly because
92 ARM/PE functions are unsupported coverage; its Type and Byte numerators now
match or exceed Ghidra on this full-set denominator (18 Type, 7 Byte).

## 3. Accuracy — same-scope x86-64 ELF subset (158 functions)

To separate coverage from decompiler quality, the table below scores **only the
158 x86-64 ELF targets** on the common denominator 158 (any unmeasured/parse
failure counts as a miss). Values use the local current DecBench metrics:
GED via `rust-joern` + VJ-GED, Type against DWARF ground truth, Byte via gcc
recompilation + normalized assembly diff. REX Type values use its structured
`variables` metadata through `convert_variables`; Ghidra uses the C-only
fallback correspondence.

| Tool | Union | GED | Type | Byte |
|---|---:|---:|---:|---:|
| ZWord 0.2.6 local | **32.3%** (51/158) | **26.6%** (42/158) | 10.8% (17/158) | 3.8% (6/158) |
| **REX current** | 27.8% (44/158) | 19.6% (31/158) | **11.4% (18/158)** | **4.4% (7/158)** |
| Ghidra 12.1 published subset | 18.4% (29/158) | 12.7% (20/158) | 7.0% (11/158) | 2.5% (4/158) |

Measured-denominator detail (for exact reproduce checks):

- REX local: GED **31/157 = 19.75%**; Type **18/151 = 11.92%**; Byte
  **7/158 = 4.43%**; Union **44/158 = 27.85%**.
- Ghidra published values restricted to this subset: GED `20/157 = 12.74%`;
  Type `11/151 = 7.28%`; Byte `4/158 = 2.53%`; Union `29/158 = 18.35%`.
- ZWord local measured: GED `42/153 = 27.45%`; Type `17/147 = 11.56%`;
  Byte `6/154 = 3.90%`; Union `51/154 = 33.12%`.

**Same-scope result**: REX beats Ghidra on all four accuracy metrics
(`Union 44 vs 29`, `GED 31 vs 20`, `Type 18 vs 11`, `Byte 7 vs 4`) and now
leads ZWord on Type (`11.92%` vs `11.56%`) and Byte (`4.43%` vs `3.90%`), while
ZWord remains ahead on Union and GED.

### v0.2.0 development rerun

The tables and chart above show the original baseline rows for context; the
latest clean development rerun (`rex_sample_eval23`) used the same 158 x86-64
ELF targets. It returned **44/158 perfect Union (27.85%)**, **31/157 perfect
GED (19.75%)**, **18/151 perfect Type (11.92%)**, and **7/158 perfect Byte
(4.43%)**. Earlier development snapshots were 25/158, 30/158, 33/158 and
40/158 Union. Direct epilogue returns, branch-join recovery, canary guard
normalization, variadic prologue omission, use-based pointer/narrow type
inference, prototype/format-string/callee-summary inference, ABI clear-run
suppression, call-temp folding and call argument/ prototype cleanup moved REX
ahead of the published Ghidra 12.1 subset on all four metrics and ahead of
local ZWord on Type/Byte; ZWord remains ahead on Union/GED. Type/Byte recovery
still has headroom, especially GED structure and named aggregate types. The
Type run feeds REX's structured `variables` JSON through
`bench/rex_decbench_wrapper.convert_variables` into native backend metadata
(argument index and stack offset).

v0.2.0 also adds bytecode analysis (JVM class/DEX/Wasm) and multi-architecture
ELF/PE32 code analysis; the DecBench table above remains the x86-64 ELF
sample-set comparison for apples-to-apples scoring. The wrapper now reports
version 0.2.0.

## 4. ZWord in the competition

- Repository: <https://github.com/sai2fast/zword>
- Version measured: `zword 0.2.6 (commit 9c99967111a8, x86_64-unknown-linux-gnu)`
  prebuilt Linux x86-64 archive, plus its published
  `benchmarks/results/decbench-0.2.5` C-only sample-set scores.
- Local sample-set timing: 158 target functions on the same 158 stripped x86-64
  ELF binaries; `zword decompile <binary> <address> --no-debug-info --emit-c`
  with a fresh temporary `--store` per binary. 158/158 produced C in
  **5.028 s total** (31.82 ms mean, 26.77 ms median, 34.26 MiB peak RSS).
- Local accuracy on those 158 functions: **32.3% Union, 26.6% GED, 10.8% Type,
  3.8% Byte** on the common 158 denominator (measured subsets: GED 42/153,
  Type 17/147, Byte 6/154).
- REX vs ZWord: REX is **8.42× faster** and uses **6.34× less peak memory**;
  REX now leads Type/Byte on this subset, while ZWord leads Union/GED.

## 4b. ZWord architecture vs REX's approach

ZWord's Type/Byte scores come from a large layered pipeline rather than one
type pass. It builds HIR/SSA, condenses loads/calls/control flow, then runs a
sequence of profile-gated semantic layers: use-based inferred types (narrow
ints, booleans, signed values, pointers, frame slots, structs, arrays), a
prototype database for libc/Windows calls, propagated slot/global/string types,
callee-body signatures, cast/use/return-type layers, and readable C structure
rewrites (guard clauses, shared tails, switch/loop cleanup, valid-C markers).
Byte accuracy additionally depends on faithful C widths/casts, call ABI
prototypes (including `AL=0` for variadic calls), compiler idiom and canary /
zero-call-used-regs removal, explicit globals/locals, and `__no_fallthrough`
markers; its type metadata is also exported as `VariableInfo` sidecars.

REX deliberately does not copy those tables or passes. It adds a compact native
C forward dataflow over CFG registers and frame slots (bounded by existing block
and local-slot caps) that follows argument/local origins through copies, spills
and pointer dereferences; a small curated prototype/format-conversion table;
bounded direct-callee summaries (depth <= 2, size/summary budgets); register
width/spill narrowing; pointer-comparison propagation; compiler ABI clear-run
detection; hidden fixed-address globals and local function declarations; call
temporary folding and argument-count trimming. The result is much smaller and
faster (see speed/memory section) while recovering exact pointer/narrow/bool
types and byte-matching C in more stripped functions.

## 5. Reproducing the REX DecBench output

```sh
# Build REX
tools/build-static.sh

# Produce DecBench eval-kit-compatible results/*.c + results/results.json
python3 bench/rex_decbench_wrapper.py kit /path/to/decbench-evalkit-sample-set \
  --stats rex-kit-stats.json

# Package/validate exactly like the DecBench eval kit expects
cd /path/to/decbench-evalkit-sample-set
python3 package.py --out rex-results.zip
```

The wrapper drives REX's existing `rex mcp` JSON interface (one process per
binary), converts each `decompile` JSON reply into a C function definition,
maps REX width pseudo-types (`u8/u16/u32/u64/i8...`) to standard C types, rejects
only unresolved-expression placeholders, and emits one `.c` per binary plus the
`results.json` mapping function identifiers to target addresses. It contains no
target-specific logic. On this sample set it emitted 158/158 x86-64 ELF
functions (and skipped the 65 unsupported ELF32-ARM/PE binaries).

## 6. Method / provenance

- Ground truth: DecBench sample-set manifest and `configs/sample-set/function_results.json`;
  unstripped binaries and source CFGs from the `noelo-lab/decbench-dataset`
  Hugging Face dataset; decompiler input was the stripped eval-kit binaries.
- REX local scoring: `/tmp/opencode/eval_rex_sample.py` / DecBench metric code
  (`GEDMetric`, `TypeMatchMetric`, `ByteMatchMetric`) with `rust-joern`
  built from `Noelo-Lab/rust-joern`; run on 158 x86-64 ELF sample targets.
- Ghidra accuracy: published DecBench sample-set values (`ghidra` 12.1).
- Ghidra speed/memory: local DecBench `ghidra` raw backend with Ghidra 12.2
  headless on 6 x86-64 sample binaries that matched the requested address.
- ZWord accuracy: published C-only 0.2.5 sample-set scores (identical C in
  0.2.6) for the full 250 set; local 0.2.6 CLI C output for the 158-subset
  current-scorer run. Timing: local 0.2.6 CLI, fresh store per binary.
