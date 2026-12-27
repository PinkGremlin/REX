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
  Ghidra and ZWord on the 158 x86-64 sample targets, and on the x86-64 subset
  REX currently edges Ghidra on control-flow accuracy (GED). **ZWord leads
  accuracy** (and Ghidra still leads REX on Union/Type/Byte on this subset), so
  the "win every metric" condition is **not met yet**. The numbers below are the
  actual measurements; nothing is tuned or special-cased for benchmark targets.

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
| REX (x86-64 ELF only) | 9.6% (24/250) | 8.9% (22/246) | 0.8% (2/236) | 1.9% (3/158) |

REX does not yet beat Ghidra or ZWord on overall sample-set accuracy; the gap is
mostly coverage (92 unsupported ARM/PE functions) and type/byte recovery.

## 3. Accuracy — same-scope x86-64 ELF subset (158 functions)

To separate coverage from decompiler quality, the table below scores **only the
158 x86-64 ELF targets** on the common denominator 158 (any unmeasured/parse
failure counts as a miss). Values use the local current DecBench metrics:
GED via `rust-joern` + VJ-GED, Type against DWARF ground truth, Byte via gcc
recompilation + normalized assembly diff. REX/Ghidra Type values use the
C-only/fallback correspondence (no native variable sidecar for REX).

| Tool | Union | GED | Type | Byte |
|---|---:|---:|---:|---:|
| **ZWord 0.2.6 local** | **32.3%** (51/158) | **26.6%** (42/158) | **10.8%** (17/158) | **3.8%** (6/158) |
| Ghidra 12.1 published subset | 18.4% (29/158) | 12.7% (20/158) | 7.0% (11/158) | 2.5% (4/158) |
| REX | 15.2% (24/158) | 13.9% (22/158) | 1.3% (2/158) | 1.9% (3/158) |

Measured-denominator detail (for exact reproduce checks):

- REX local: GED **22/157 = 14.01%**; Type `2/151 = 1.32%`; Byte `3/158 = 1.90%`;
  Union `24/158 = 15.19%`.
- Ghidra published values restricted to this subset: GED `20/157 = 12.74%`;
  Type `11/151 = 7.28%`; Byte `4/158 = 2.53%`; Union `29/158 = 18.35%`.
- ZWord local measured: GED `42/153 = 27.45%`; Type `17/147 = 11.56%`;
  Byte `6/154 = 3.90%`; Union `51/154 = 33.12%`.

**Same-scope result**: REX beats Ghidra on GED (`14.01%` vs `12.74%`) and is
within 3.2 points on Union, but ZWord is ahead on every accuracy metric and
REX's Type/Byte recovery is still early-stage.

### v0.2.0 development rerun

The tables and chart above are the original baseline. The latest clean
development rerun used the same 158 x86-64 ELF targets. It returned 33/158
perfect Union (20.89%), 31/157 perfect GED (19.75%), 3/151 perfect Type, and
3/158 perfect Byte. Earlier development snapshots were 25/158 and 30/158
Union. Direct epilogue returns, branch-join recovery, canary guard
normalization, and variadic prologue omission moved REX ahead of the
published Ghidra 12.1 subset on Union (29/158, 18.35%) and GED (20/157,
12.74%); ZWord remains ahead on all accuracy metrics. Type/Byte recovery is
still early, and REX does not yet beat Ghidra on Type or Byte. The latest Type
run feeds REX's structured `variables` JSON through
`bench/rex_decbench_wrapper.convert_variables` into native backend metadata
(argument index and stack offset); the earlier Type values came from parsing
C declarations only.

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
  3.8% Byte** on the common 158 denominator.
- REX vs ZWord: REX is **8.42× faster** and uses **6.34× less peak memory**;
  ZWord is currently stronger on accuracy.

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
