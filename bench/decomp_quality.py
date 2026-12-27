#!/usr/bin/env python3
"""Pseudo-C clarity and quality evaluation harness for REX.

This harness is the readability/clarity companion to ``bench/fidelity.py``.
It builds tiny local ELF/PE fixtures from C/C++ sources with locally available
compilers, decompiles a known set of functions with ``rex decompile`` and
samples ``rex decompile-all``, and measures readability-oriented properties of
the emitted pseudo-C instead of only structural fidelity.

All temporary artifacts live under the system temp directory and are removed on
exit.  The default report contains no timestamps, absolute paths or wall-clock
timings, so repeated runs on the same host/toolchain produce byte-identical
JSON/Markdown.  Exact latency measurements are available with ``--timing``
(those numeric fields are inherently host-dependent).
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
REX = ROOT / "build" / "rex"
SCHEMA_VERSION = 1
DEFAULT_QUERY_TIMEOUT = 10.0
DEFAULT_BUILD_TIMEOUT = 45.0
DEFAULT_COMPILE_TIMEOUT = 5.0
DEFAULT_BUDGET_SECONDS = 180.0

# Regression gates.  Values are (operator, threshold).  Latency is evaluated
# against the measured median but is reported as a deterministic bucket unless
# --timing is passed.
DEFAULT_THRESHOLDS = {
    "target_found_rate": ("min", 0.95),
    "pseudocode_success_rate": ("min", 0.95),
    "decompile_all_success_rate": ("min", 0.98),
    "decompile_all_item_success_rate": ("min", 0.98),
    "argument_completeness": ("min", 0.90),
    "unresolved_call_rate": ("max", 0.35),
    "type_coverage": ("min", 0.85),
    "goto_label_rate": ("max", 0.15),
    "unreachable_label_rate": ("max", 0.20),
    "duplication_rate": ("max", 0.15),
    "block_duplication_rate": ("max", 0.10),
    "machine_identifier_rate": ("max", 0.55),
    "cryptic_local_identifier_rate": ("max", 0.20),
    "prototype_presence_rate": ("min", 0.95),
    "declaration_presence_rate": ("min", 0.90),
    "declaration_syntax_valid_rate": ("min", 0.95),
    "duplicate_declaration_rate": ("max", 0.05),
    "unsupported_rate": ("max", 0.03),
    "unlifted_line_rate": ("max", 0.20),
    "line_provenance_coverage": ("min", 1.0),
    "line_confidence_coverage": ("min", 1.0),
    "line_provenance_confidence_coverage": ("min", 1.0),
    "verification_failure_rate": ("max", 0.30),
    "determinism_rate": ("min", 1.0),
    "structural_check_rate": ("min", 0.90),
    "compile_check_rate": ("min", 0.85),
    "latency_per_decompile_ms": ("max", 250.0),
}

# Fixture targets.  Every target has a known C-ABI arity so parameter
# completeness can be scored against ground truth.
COMMON_TARGETS = [
    {"base": "add", "arity": 2},
    {"base": "sub", "arity": 2},
    {"base": "mul", "arity": 2},
    {"base": "classify", "arity": 1},
    {"base": "switch", "arity": 1},
    {"base": "loop", "arity": 1},
    {"base": "fib", "arity": 1},
    {"base": "calls", "arity": 2},
    {"base": "nested", "arity": 1},
    {"base": "goto_flow", "arity": 1},
    {"base": "stack", "arity": 1},
]
C_EXTRA_TARGETS = [
    {"base": "apply", "arity": 3},
    {"base": "struct", "arity": 1},
]

C_FUNCTIONS = r"""
typedef struct RPair { int x; long y; } RPair;
typedef int (*rx_binop)(int, int);

__attribute__((noinline)) int rx_add(int a, int b) { return a + b; }
__attribute__((noinline)) int rx_sub(int a, int b) { return a - b; }
__attribute__((noinline)) int rx_mul(int a, int b) { return a * b; }
__attribute__((noinline)) int rx_classify(int x) {
    if (x < 0) return -1;
    if (x == 0) return 0;
    if (x > 10) return 2;
    return 1;
}
__attribute__((noinline)) int rx_switch(int x) {
    switch (x & 7) {
    case 0: return 11;
    case 1: return 22;
    case 2: return 33;
    case 3: return 44;
    case 4: return 55;
    case 5: return 66;
    default: return 99;
    }
}
__attribute__((noinline)) int rx_loop(int n) {
    int s = 0;
    for (int i = 0; i < n; i++) {
        if (i % 3 == 0) continue;
        s += i;
    }
    return s;
}
__attribute__((noinline)) int rx_fib(int n) {
    int a = 0, b = 1;
    for (int i = 0; i < n; i++) {
        int t = a + b;
        a = b;
        b = t;
    }
    return a;
}
__attribute__((noinline)) int rx_calls(int a, int b) {
    return rx_add(a, b) + rx_mul(a, b);
}
__attribute__((noinline)) int rx_nested(int n) {
    int s = 0;
    for (int i = 0; i < n; i++) {
        if ((i & 1) == 0) {
            for (int j = 0; j < i; j++) s += j;
        } else {
            s -= i;
        }
    }
    return s;
}
__attribute__((noinline)) int rx_goto_flow(int x) {
    int s = 0;
    if (x & 1) goto odd;
    for (int i = 0; i < x; i++) {
        s += i;
        if (s > 64) goto done;
    }
odd:
    s += 7;
done:
    return s;
}
__attribute__((noinline)) int rx_stack(int n) {
    volatile int buf[4];
    buf[0] = n;
    buf[1] = n + 1;
    buf[2] = n + 2;
    buf[3] = n + 3;
    return buf[0] + buf[1] * 2 + buf[2] * 3 + buf[3] * 4;
}
__attribute__((noinline)) int rx_apply(rx_binop f, int a, int b) {
    return f(a, b);
}
__attribute__((noinline)) int rx_struct(const RPair *p) {
    return p->x + (int)p->y;
}
"""

C_MAIN = r"""
int main(void) {
    RPair p = {3, 4};
    int s = rx_add(3, 4) + rx_sub(10, 3) + rx_mul(6, 7)
          + rx_classify(12) + rx_switch(2) + rx_loop(6)
          + rx_fib(8) + rx_calls(3, 4) + rx_nested(5)
          + rx_goto_flow(9) + rx_stack(3)
          + rx_apply(rx_add, 1, 2) + rx_struct(&p);
    return s & 0x7f;
}
"""

CXX_MAIN = r"""
struct Base { virtual int value(int x) const { return x + 1; } virtual ~Base() {} };
struct Derived : Base { int value(int x) const override { return x + 2; } };
int main() {
    RPair p = {3, 4};
    Derived d;
    Base *b = &d;
    int s = rx_add(3, 4) + rx_sub(10, 3) + rx_mul(6, 7)
          + rx_classify(12) + rx_switch(2) + rx_loop(6)
          + rx_fib(8) + rx_calls(3, 4) + rx_nested(5)
          + rx_goto_flow(9) + rx_stack(3)
          + rx_apply(rx_add, 1, 2) + rx_struct(&p) + b->value(3);
    return s & 0x7f;
}
"""

# Identifier / syntax regexes used by the readability analyzer.
TMP_ID_RE = re.compile(r"\btmp_0x[0-9a-fA-F]+\b")
RAW_REG_RE = re.compile(r"\breg_[A-Za-z0-9_]+\b")
ADDR_ID_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*_0x[0-9a-fA-F]+\b")
LOCAL_ID_RE = re.compile(r"\blocal_[0-9]+\b")
LABEL_DEF_RE = re.compile(r"^\s*(L_[0-9a-fA-F]+):")
GOTO_TARGET_RE = re.compile(r"\bgoto\s+([A-Za-z_][A-Za-z0-9_]*)\s*;")
SIGNATURE_RE = re.compile(r"^\s*(.+?)\b([A-Za-z_][A-Za-z0-9_]*)\s*\((.*)\)\s*$")

BUILTIN_TYPES = {
    "void", "bool", "char", "short", "int", "long", "float", "double",
    "signed", "unsigned", "const", "volatile", "static", "register",
    "struct", "enum", "union", "size_t", "ssize_t",
    "u8", "u16", "u32", "u64", "u128", "i8", "i16", "i32", "i64", "i128",
    "f32", "f64", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
    "int8_t", "int16_t", "int32_t", "int64_t",
    "__int8", "__int16", "__int32", "__int64",
}
TYPE_TOKEN = (
    r"(?:u(?:8|16|32|64|128)|i(?:8|16|32|64|128)|f(?:32|64)|"
    r"bool|char|short|int|long|float|double|void|size_t|ssize_t|"
    r"uint\w*|int\w*|[A-Z][A-Za-z0-9_]*)"
)
DECL_RE = re.compile(
    rf"^(?:(?:const|volatile|static|register|unsigned|signed)\s+)*"
    rf"{TYPE_TOKEN}\s+(?:\*+\s*)*[A-Za-z_][A-Za-z0-9_]*"
    rf"(?:\s*\[[^\]]*\])?\s*;$"
)
DECL_LIKE_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_*\s]*\s+[A-Za-z_][A-Za-z0-9_]*"
    r"(?:\s*\[[^\]]*\])?\s*;$"
)
CONTROL_PREFIX_RE = re.compile(
    r"^(?:return|break|continue|goto|else|case|default|if|while|for|switch|do)\b"
)
MACHINE_STMT_RE = re.compile(
    r"^\s*(?:push|pop|mov|lea|jmp|call|ret|nop|xor|cmp|test|shl|shr|sar|sal|"
    r"imul|idiv|mul|div|add|sub|and|or|inc|dec|neg|not|syscall|int)\s"
)
PROVENANCE_VALUES = {"lifted", "synthetic", "heuristic", "inferred", "unlifted"}
LATENCY_BUCKETS = (10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0)

PREAMBLE = (
    "typedef unsigned char u8;\n"
    "typedef unsigned short u16;\n"
    "typedef unsigned int u32;\n"
    "typedef unsigned long long u64;\n"
    "typedef signed char i8;\n"
    "typedef signed short i16;\n"
    "typedef signed int i32;\n"
    "typedef signed long long i64;\n"
    "typedef float f32;\n"
    "typedef double f64;\n"
    "typedef _Bool bool;\n"
)


class BudgetExceeded(RuntimeError):
    pass


def run_command(argv, timeout, env=None):
    t0 = time.perf_counter()
    try:
        p = subprocess.run(
            [str(x) for x in argv],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return p.returncode, p.stdout, p.stderr, False, elapsed_ms
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        out = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return 124, out, err, True, elapsed_ms


class Harness:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.rex = pathlib.Path(args.rex).resolve() if args.rex else REX
        self.deadline = time.monotonic() + float(args.budget_seconds)
        self.env = dict(os.environ)
        self.env["LC_ALL"] = "C"
        self.env["TZ"] = "UTC"
        self.query_timeout = float(args.timeout)
        self.root: pathlib.Path | None = None
        self.compile_counter = 0
        self.compile_tool = shutil.which("clang") or shutil.which("gcc")

    def check_budget(self) -> None:
        if time.monotonic() > self.deadline:
            raise BudgetExceeded("evaluation budget exceeded")

    def run_cmd(self, argv, timeout: float):
        self.check_budget()
        return run_command(argv, timeout, env=self.env)

    def sanitize(self, text: str) -> str:
        if not text:
            return ""
        if self.root is not None:
            text = text.replace(str(self.root), "<tmp>")
        text = text.replace(str(self.rex), "<rex>")
        return text

    def rex_json(self, args):
        self.check_budget()
        rc, out, err, timed_out, elapsed_ms = self.run_cmd(
            [self.rex, *map(str, args)], self.query_timeout
        )
        if rc != 0:
            msg = (err or out).strip()
            line = msg.splitlines()[0][:160] if msg else ""
            return None, {
                "ok": False, "returncode": rc, "timed_out": timed_out,
                "error": self.sanitize(line), "elapsed_ms": elapsed_ms,
            }
        try:
            obj = json.loads(out)
        except ValueError:
            return None, {"ok": False, "returncode": rc, "timed_out": False,
                          "error": "invalid_json", "elapsed_ms": elapsed_ms}
        if not isinstance(obj, dict):
            return None, {"ok": False, "returncode": rc, "timed_out": False,
                          "error": "non_object_json", "elapsed_ms": elapsed_ms}
        return obj, {"ok": True, "raw": out, "elapsed_ms": elapsed_ms}

    def rex_raw(self, args):
        self.check_budget()
        rc, out, err, timed_out, elapsed_ms = self.run_cmd(
            [self.rex, *map(str, args)], self.query_timeout
        )
        return rc, out, err, timed_out, elapsed_ms

    def compile_check(self, signature: str, lines: list[str]):
        if not self.compile_tool:
            return {"feasible": True, "checked": False, "passed": None,
                    "error": "missing_compiler"}
        if self.root is None:
            return {"feasible": False, "checked": False, "passed": None,
                    "error": "no_temp_root"}
        self.check_budget()
        self.compile_counter += 1
        src = self.root / f"check_{self.compile_counter}.c"
        src.write_text(PREAMBLE + signature + " {\n" + "\n".join(lines) + "\n}\n")
        rc, out, err, timed_out, _ = self.run_cmd(
            [self.compile_tool, "-fsyntax-only", "-std=gnu89", "-w", src],
            DEFAULT_COMPILE_TIMEOUT,
        )
        return {
            "feasible": True,
            "checked": True,
            "passed": (rc == 0 and not timed_out),
            "error": "" if rc == 0 and not timed_out else (
                "compile_timeout" if timed_out else "syntax_error"
            ),
        }


def ratio(num: float, den: float) -> float:
    return round(float(num) / float(den), 6) if den else 0.0


def as_int(value, default=0) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return int(value)
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return default


def as_float(value, default=0.0) -> float:
    if isinstance(value, bool):
        return float(value)
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def latency_bucket(value: float) -> str:
    for limit in LATENCY_BUCKETS:
        if value <= limit:
            return f"<={limit:g}ms"
    return f">{LATENCY_BUCKETS[-1]:g}ms"


def latency_stats(samples: list[float]) -> dict:
    if not samples:
        return {"samples": 0, "bucket": "none"}
    ordered = sorted(samples)
    median = statistics.median(ordered)
    p95_index = min(len(ordered) - 1, max(0, int(round(0.95 * (len(ordered) - 1)))))
    return {
        "samples": len(ordered),
        "median_ms": median,
        "mean_ms": sum(ordered) / len(ordered),
        "p95_ms": ordered[p95_index],
        "max_ms": ordered[-1],
        "bucket": latency_bucket(median),
    }


def expected_targets() -> list[dict]:
    return [dict(t) for t in COMMON_TARGETS + C_EXTRA_TARGETS]


def target_name(base: str) -> str:
    return "rx_" + base


def case_specs(quick: bool):
    """Return (active-spec, skipped) lists in deterministic order."""
    specs = []
    if quick:
        for compiler, tool in (("clang", "clang"), ("gcc", "gcc")):
            specs.append({
                "id": f"c_{compiler}_O1", "language": "c",
                "compiler": compiler, "tool": tool,
                "optimization": "O1", "format": "ELF", "arch": "x86_64",
                "source": "c", "kind": "exe", "opt_flag": "-O1",
            })
    else:
        for compiler, tool in (("clang", "clang"), ("gcc", "gcc")):
            for opt in ("O0", "O1", "O2", "Os"):
                specs.append({
                    "id": f"c_{compiler}_{opt}", "language": "c",
                    "compiler": compiler, "tool": tool,
                    "optimization": opt, "format": "ELF", "arch": "x86_64",
                    "source": "c", "kind": "exe", "opt_flag": f"-{opt}",
                })
        for compiler, tool in (("clang++", "clang++"), ("g++", "g++")):
            for opt in ("O0", "O2"):
                specs.append({
                    "id": f"cxx_{compiler.replace('+', 'p')}_{opt}",
                    "language": "c++", "compiler": compiler, "tool": tool,
                    "optimization": opt, "format": "ELF", "arch": "x86_64",
                    "source": "cxx", "kind": "exe", "opt_flag": f"-{opt}",
                })
        for opt in ("O0", "O2"):
            specs.append({
                "id": f"pe_mingw_{opt}", "language": "c",
                "compiler": "mingw", "tool": "x86_64-w64-mingw32-gcc",
                "optimization": opt, "format": "PE", "arch": "x86_64",
                "source": "c", "kind": "pe", "opt_flag": f"-{opt}",
            })
        cross = [
            ("arm", ["--target=armv7-linux-gnueabihf"]),
            ("aarch64", ["--target=aarch64-linux-gnu"]),
            ("x86_32", ["--target=i386-linux-gnu"]),
        ]
        for arch, target_flags in cross:
            specs.append({
                "id": f"c_clang_{arch}_O1", "language": "c",
                "compiler": "clang", "tool": "clang",
                "optimization": "O1", "format": "ELF", "arch": arch,
                "source": "c", "kind": "object", "opt_flag": "-O1",
                "target_flags": target_flags,
            })
    skipped = []
    active = []
    for spec in specs:
        if shutil.which(spec["tool"]) is None:
            skipped.append({"id": spec["id"], "reason": f"missing_tool:{spec['tool']}"})
        else:
            active.append(spec)
    return active, skipped


def tool_versions(active_specs, harness: Harness):
    seen = {}
    for spec in active_specs:
        tool = spec["tool"]
        if tool in seen:
            continue
        rc, out, err, _, _ = harness.run_cmd([tool, "--version"], 5.0)
        line = (out or err).strip().splitlines()
        seen[tool] = line[0] if line else ""
    if harness.compile_tool:
        name = pathlib.Path(harness.compile_tool).name
        rc, out, err, _, _ = harness.run_cmd([harness.compile_tool, "--version"], 5.0)
        line = (out or err).strip().splitlines()
        seen["syntax_checker:" + name] = line[0] if line else ""
    return dict(sorted(seen.items()))


def build_corpus(root: pathlib.Path, specs, harness: Harness):
    src_dir = root / "src"
    bin_dir = root / "bin"
    src_dir.mkdir(parents=True)
    bin_dir.mkdir(parents=True)
    files = {
        "c": src_dir / "fixture.c",
        "cxx": src_dir / "fixture.cc",
        "obj": src_dir / "fixture_obj.c",
    }
    files["c"].write_text(C_FUNCTIONS + C_MAIN)
    files["cxx"].write_text("extern \"C\" {\n" + C_FUNCTIONS + "\n}\n" + CXX_MAIN)
    files["obj"].write_text(C_FUNCTIONS)
    cases = []
    skipped = []
    for spec in specs:
        harness.check_budget()
        out_name = spec["id"] + (".exe" if spec["kind"] == "pe" else "")
        out = bin_dir / out_name
        if spec["kind"] == "object":
            src = files["obj"]
            argv = [spec["tool"], *spec.get("target_flags", []),
                    spec["opt_flag"], "-g", "-c", src, "-o", out]
        else:
            src = files[spec["source"]]
            argv = [spec["tool"], spec["opt_flag"], "-g"]
            if spec["kind"] == "pe":
                argv.append("-Wl,--export-all-symbols")
            argv += ["-o", out, src]
        rc, stdout, stderr, timed_out, _ = harness.run_cmd(
            argv, float(harness.args.build_timeout)
        )
        if rc != 0 or not out.exists():
            skipped.append({
                "id": spec["id"],
                "reason": "build_timeout" if timed_out else f"build_failed:{rc}",
            })
            continue
        case = dict(spec)
        case["path"] = out
        cases.append(case)
    return cases, skipped


def locate_targets(case: dict, harness: Harness):
    path = case["path"]
    found = {}
    failures = []
    if case["format"] == "PE":
        obj, meta = harness.rex_json(["pe", path, "--limit", "4096"])
        if obj is None:
            failures.append("pe:exports")
            return found, failures
        for item in obj.get("export_items", []) or []:
            name = item.get("name")
            addr = item.get("va")
            if isinstance(name, str) and isinstance(addr, str):
                found[name] = addr
    for spec in expected_targets():
        name = target_name(spec["base"])
        if name in found:
            continue
        obj, meta = harness.rex_json(["funcs", path, "--name", name, "--limit", "1"])
        if obj is None:
            failures.append(f"funcs:{name}")
            continue
        items = obj.get("items", []) or []
        if items:
            addr = items[0].get("addr")
            if isinstance(addr, str):
                found[name] = addr
                continue
        sub, _ = harness.rex_json(
            ["funcs", path, "--substring", name, "--limit", "16"]
        )
        if sub is not None:
            for item in sub.get("items", []) or []:
                if item.get("name") == name and isinstance(item.get("addr"), str):
                    found[name] = item["addr"]
                    break
    return found, failures


def strip_comments_and_strings(line: str) -> str:
    line = re.sub(r"/\*.*?\*/", " ", line)
    line = re.sub(r"//.*", " ", line)
    line = re.sub(r'"(?:\\.|[^"\\])*"', '""', line)
    line = re.sub(r"'(?:\\.|[^'\\])*'", "''", line)
    return line


def structural_check(texts: list[str]) -> dict:
    brace = paren = bracket = 0
    min_brace = min_paren = min_bracket = 0
    declaration_lines = 0
    invalid_declaration_lines = 0
    duplicate_declarations = 0
    seen_decls = set()
    for raw in texts:
        code = strip_comments_and_strings(raw).strip()
        if not code:
            continue
        for ch in code:
            if ch == "{":
                brace += 1
            elif ch == "}":
                brace -= 1
                min_brace = min(min_brace, brace)
            elif ch == "(":
                paren += 1
            elif ch == ")":
                paren -= 1
                min_paren = min(min_paren, paren)
            elif ch == "[":
                bracket += 1
            elif ch == "]":
                bracket -= 1
                min_bracket = min(min_bracket, bracket)
        if code.endswith(";") and "=" not in code and "(" not in code:
            if not CONTROL_PREFIX_RE.match(code) and not LABEL_DEF_RE.match(code):
                if DECL_RE.match(code):
                    declaration_lines += 1
                    m = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s*;$", code)
                    if m:
                        name = m.group(1)
                        if name in seen_decls:
                            duplicate_declarations += 1
                        seen_decls.add(name)
                elif DECL_LIKE_RE.match(code):
                    invalid_declaration_lines += 1
    balanced = (
        brace == 0 and paren == 0 and bracket == 0
        and min_brace >= 0 and min_paren >= 0 and min_bracket >= 0
    )
    valid_decl_rate = (
        ratio(declaration_lines, declaration_lines + invalid_declaration_lines)
        if (declaration_lines + invalid_declaration_lines) else 1.0
    )
    return {
        "balanced": balanced,
        "declaration_lines": declaration_lines,
        "invalid_declaration_lines": invalid_declaration_lines,
        "duplicate_declarations": duplicate_declarations,
        "declaration_syntax_valid": invalid_declaration_lines == 0,
        "structural_ok": (
            balanced and invalid_declaration_lines == 0
            and duplicate_declarations == 0
        ),
        "valid_declaration_rate": valid_decl_rate,
    }


def signature_info(signature: str):
    if not isinstance(signature, str):
        return {"present": False, "valid": False, "feasible": False, "params": 0}
    sig = signature.strip()
    if not sig:
        return {"present": False, "valid": False, "feasible": False, "params": 0}
    m = SIGNATURE_RE.match(sig)
    if not m:
        return {"present": True, "valid": False, "feasible": False, "params": 0}
    ret = m.group(1).strip()
    params_text = m.group(3).strip()
    params = []
    if params_text and params_text != "void":
        depth = 0
        cur = []
        for ch in params_text:
            if ch in "([":
                depth += 1
            elif ch in ")]":
                depth = max(0, depth - 1)
            if ch == "," and depth == 0:
                params.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
        if cur:
            params.append("".join(cur).strip())
    valid = bool(ret) and not ret.startswith(("if", "return"))
    feasible = valid and "..." not in params_text and "(*" not in params_text
    if feasible:
        tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", sig)
        for tok in tokens:
            if tok in BUILTIN_TYPES or tok == m.group(2):
                continue
            # Parameter names are identifiers that follow a type token; allow
            # them only when they are the final token of a parameter segment.
            if any(re.search(rf"\b{re.escape(tok)}\s*$", p) for p in params):
                continue
            feasible = False
            break
    return {
        "present": True,
        "valid": valid,
        "feasible": feasible,
        "params": len(params),
        "signature": sig,
    }


def analyze_decompile_object(obj: dict, expected_arity: int,
                             is_target: bool = True,
                             harness: Harness | None = None) -> dict:
    lines = obj.get("lines") if isinstance(obj.get("lines"), list) else []
    texts = []
    rows = []
    provenance_counts = {}
    prov_ok = 0
    conf_ok = 0
    both_ok = 0
    conf_sum = 0.0
    conf_n = 0
    goto_lines = 0
    label_lines = 0
    labels_defined = []
    goto_targets = set()
    machine_lines = 0
    tmp_lines = 0
    raw_reg_lines = 0
    addr_lines = 0
    local_lines = 0
    tmp_count = raw_reg_count = addr_count = local_count = 0
    for row in lines:
        if not isinstance(row, dict):
            continue
        text = row.get("text")
        if not isinstance(text, str):
            continue
        stripped = text.strip()
        if not stripped:
            continue
        texts.append(stripped)
        rows.append(row)
        prov = row.get("provenance")
        conf = row.get("confidence")
        p_good = isinstance(prov, str) and prov in PROVENANCE_VALUES
        c_good = (not isinstance(conf, bool)) and isinstance(conf, (int, float)) and 0.0 <= float(conf) <= 1.0
        if p_good:
            prov_ok += 1
            provenance_counts[prov] = provenance_counts.get(prov, 0) + 1
        if c_good:
            conf_ok += 1
            conf_sum += float(conf)
            conf_n += 1
        if p_good and c_good:
            both_ok += 1
        if re.search(r"\bgoto\b", stripped):
            goto_lines += 1
        lm = LABEL_DEF_RE.match(stripped)
        if lm:
            label_lines += 1
            labels_defined.append(lm.group(1))
        gm = GOTO_TARGET_RE.search(stripped)
        if gm:
            goto_targets.add(gm.group(1))
        tmp_count += len(TMP_ID_RE.findall(stripped))
        raw_reg_count += len(RAW_REG_RE.findall(stripped))
        addr_count += len(ADDR_ID_RE.findall(stripped))
        local_count += len(LOCAL_ID_RE.findall(stripped))
        if TMP_ID_RE.search(stripped):
            tmp_lines += 1
        if RAW_REG_RE.search(stripped):
            raw_reg_lines += 1
        if ADDR_ID_RE.search(stripped):
            addr_lines += 1
        if LOCAL_ID_RE.search(stripped):
            local_lines += 1
        if (TMP_ID_RE.search(stripped) or RAW_REG_RE.search(stripped)
                or ADDR_ID_RE.search(stripped) or LOCAL_ID_RE.search(stripped)):
            machine_lines += 1

    code_lines = len(texts)
    norm_counts = {}
    for text in texts:
        norm = re.sub(r"\s+", " ", text)
        if len(norm) < 3:
            continue
        norm_counts[norm] = norm_counts.get(norm, 0) + 1
    duplicate_lines = sum(c - 1 for c in norm_counts.values() if c > 1)
    stmt_lines = []
    for text in texts:
        norm = re.sub(r"\s+", " ", text).strip()
        if len(norm) < 3:
            continue
        if norm in ("{", "}", "} else {", "else {", "do {"):
            continue
        stmt_lines.append(norm)
    windows = [tuple(stmt_lines[i:i + 2]) for i in range(max(0, len(stmt_lines) - 1))]
    duplicate_windows = len(windows) - len(set(windows)) if windows else 0
    unreachable_labels = sum(1 for name in labels_defined if name not in goto_targets)

    structural = structural_check(texts)
    sig = signature_info(obj.get("signature", ""))
    variables = obj.get("variables") if isinstance(obj.get("variables"), list) else []
    params = 0
    has_variables = False
    for var in variables:
        if not isinstance(var, dict):
            continue
        has_variables = True
        if var.get("kind") != "param":
            continue
        name = var.get("name", "")
        if isinstance(name, str) and name.startswith("~"):
            continue
        params += 1
    if params == 0 and sig["params"]:
        params = sig["params"]

    confidence = obj.get("confidence") if isinstance(obj.get("confidence"), dict) else {}
    verification = obj.get("verification") if isinstance(obj.get("verification"), dict) else {}
    failures = verification.get("failures") if isinstance(verification.get("failures"), list) else []
    verification_failed = bool(verification.get("failed")) or bool(failures)
    lift = obj.get("lift_coverage") if isinstance(obj.get("lift_coverage"), dict) else {}
    passes = obj.get("analysis_passes") if isinstance(obj.get("analysis_passes"), dict) else {}
    unsupported_lines = sum(1 for t in texts if t.startswith("/* unsupported:"))
    declaration_present = bool(sig["valid"] or has_variables or structural["declaration_lines"] > 0)
    has_local_var = any(
        isinstance(v, dict) and v.get("kind") == "local" for v in variables
    )

    # Optional compile-check of a self-contained pseudo-C fragment.  Fragments
    # with machine-instruction statements, unsupported comments, computed
    # gotos, truncated bodies or non-builtin signature types are marked
    # infeasible rather than counted as failures.
    feasible = sig["feasible"] and not obj.get("truncated") and not any(
        MACHINE_STMT_RE.match(strip_comments_and_strings(t).strip())
        or t.startswith("/* unsupported:")
        or "goto *(" in t or "/* unresolved_jump */" in t
        for t in texts
    )
    compile_result = {"feasible": feasible, "checked": False, "passed": None, "error": ""}
    if feasible and harness is not None and harness.compile_tool:
        compile_result = harness.compile_check(sig["signature"], texts)
    elif feasible and harness is not None and not harness.compile_tool:
        compile_result = {"feasible": True, "checked": False, "passed": None,
                          "error": "missing_compiler"}

    return {
        "lines": code_lines,
        "goto_lines": goto_lines,
        "label_lines": label_lines,
        "unreachable_labels": unreachable_labels,
        "duplicate_lines": duplicate_lines,
        "block_windows": len(windows),
        "duplicate_windows": duplicate_windows,
        "params": params,
        "argument_complete": (params >= expected_arity) if is_target else True,
        "argument_exact": (params == expected_arity) if is_target else True,
        "unstructured_edges": as_int(confidence.get("unstructured_edges")),
        "verification_failed": verification_failed,
        "verification_failures": len(failures),
        "instructions_total": as_int(lift.get("instructions_total")),
        "instructions_lifted": as_int(lift.get("instructions_lifted")),
        "instructions_partial": as_int(lift.get("instructions_partial")),
        "instructions_unsupported": as_int(lift.get("instructions_unsupported")),
        "coverage_permille": as_int(lift.get("coverage_permille")),
        "calls_total": as_int(passes.get("calls_total")),
        "calls_resolved": as_int(passes.get("calls_resolved")),
        "calls_unresolved": as_int(passes.get("calls_unresolved")),
        "typed_rows": as_int(passes.get("typed_rows")),
        "status": obj.get("status", "unknown"),
        "provenance_counts": dict(sorted(provenance_counts.items())),
        "line_rows": len(rows),
        "line_provenance_ok": prov_ok,
        "line_confidence_ok": conf_ok,
        "line_both_ok": both_ok,
        "line_confidence_sum": conf_sum,
        "line_confidence_n": conf_n,
        "machine_lines": machine_lines,
        "tmp_lines": tmp_lines,
        "raw_reg_lines": raw_reg_lines,
        "addr_lines": addr_lines,
        "local_lines": local_lines,
        "tmp_count": tmp_count,
        "raw_reg_count": raw_reg_count,
        "addr_count": addr_count,
        "local_count": local_count,
        "unsupported_lines": unsupported_lines,
        "prototype_present": sig["valid"],
        "declaration_present": declaration_present,
        "has_local_var": has_local_var,
        "structural": structural,
        "compile": compile_result,
    }


def analyze_bulk(obj: dict) -> dict:
    items = obj.get("items") if isinstance(obj.get("items"), list) else []
    valid = 0
    total_lines = 0
    prov_ok = 0
    line_total = 0
    for item in items:
        if not isinstance(item, dict):
            continue
        if "schema_version" not in item:
            continue
        lines = item.get("lines") if isinstance(item.get("lines"), list) else []
        if not isinstance(item.get("status"), str) or not lines:
            continue
        valid += 1
        for row in lines:
            if not isinstance(row, dict):
                continue
            text = row.get("text")
            if not isinstance(text, str) or not text.strip():
                continue
            total_lines += 1
            line_total += 1
            prov = row.get("provenance")
            if isinstance(prov, str) and prov in PROVENANCE_VALUES:
                prov_ok += 1
    return {
        "items": len(items),
        "valid_items": valid,
        "lines": total_lines,
        "provenance_coverage": ratio(prov_ok, line_total) if line_total else 0.0,
    }


def empty_record(name: str, base: str, expected_arity: int) -> dict:
    return {
        "name": name, "base": base, "expected_arity": expected_arity,
        "found": False, "decompile_ok": False,
        "argument_complete": False, "argument_exact": False,
        "lines": 0, "goto_lines": 0, "label_lines": 0,
        "unreachable_labels": 0, "duplicate_lines": 0,
        "block_windows": 0, "duplicate_windows": 0,
        "params": 0, "unstructured_edges": 0,
        "verification_failed": False, "verification_failures": 0,
        "instructions_total": 0, "instructions_lifted": 0,
        "instructions_partial": 0, "instructions_unsupported": 0,
        "coverage_permille": 0, "calls_total": 0, "calls_resolved": 0,
        "calls_unresolved": 0, "typed_rows": 0, "status": "missing",
        "provenance_counts": {}, "line_rows": 0,
        "line_provenance_ok": 0, "line_confidence_ok": 0,
        "line_both_ok": 0, "line_confidence_sum": 0.0,
        "line_confidence_n": 0, "machine_lines": 0, "tmp_lines": 0,
        "raw_reg_lines": 0, "addr_lines": 0, "local_lines": 0,
        "tmp_count": 0, "raw_reg_count": 0, "addr_count": 0,
        "local_count": 0, "unsupported_lines": 0,
        "prototype_present": False, "declaration_present": False,
        "has_local_var": False,
        "structural": {
            "balanced": False, "declaration_lines": 0,
            "invalid_declaration_lines": 0, "duplicate_declarations": 0,
            "declaration_syntax_valid": False, "structural_ok": False,
            "valid_declaration_rate": 0.0,
        },
        "compile": {"feasible": False, "checked": False, "passed": None,
                    "error": "not_decompiled"},
    }


def evaluate_case(case: dict, harness: Harness, runs: int, quick: bool) -> dict:
    path = case["path"]
    expected = expected_targets()
    found, locate_failures = locate_targets(case, harness)
    determinism_checks = 0
    determinism_matches = 0
    latency_samples = []

    bulk_argv = [
        "decompile-all", path, "--limit", "4" if quick else "8",
        "--line-limit", "256",
    ]
    bulk_obj, bulk_meta = harness.rex_json(bulk_argv)
    bulk_ok = (
        bulk_obj is not None and "schema_version" in bulk_obj
        and isinstance(bulk_obj.get("items"), list) and len(bulk_obj["items"]) > 0
    )
    bulk_info = analyze_bulk(bulk_obj) if bulk_obj is not None else {
        "items": 0, "valid_items": 0, "lines": 0, "provenance_coverage": 0.0,
    }
    bulk_latency = bulk_meta.get("elapsed_ms", 0.0) if bulk_meta else 0.0
    if bulk_ok and runs >= 2:
        reference = bulk_meta.get("raw", "")
        for _ in range(runs - 1):
            rc, out, err, timed_out, _ = harness.rex_raw(bulk_argv)
            determinism_checks += 1
            if rc == 0 and out == reference:
                determinism_matches += 1

    records = []
    for spec in expected:
        name = target_name(spec["base"])
        addr = found.get(name)
        rec = empty_record(name, spec["base"], spec["arity"])
        if addr is None:
            records.append(rec)
            continue
        rec["found"] = True
        argv = ["decompile", path, "--va", addr, "--line-limit", "512"]
        obj, meta = harness.rex_json(argv)
        if meta and "elapsed_ms" in meta:
            latency_samples.append(float(meta["elapsed_ms"]))
        if obj is None:
            rec["status"] = "error"
            rec["error"] = meta.get("error", "") if meta else ""
            records.append(rec)
            continue
        raw = meta.get("raw", "")
        rec.update(analyze_decompile_object(obj, spec["arity"], True, harness))
        rec["decompile_ok"] = True
        rec["status"] = str(obj.get("status", "unknown"))
        if runs >= 2:
            for _ in range(runs - 1):
                rc, out, err, timed_out, _ = harness.rex_raw(argv)
                determinism_checks += 1
                if rc == 0 and out == raw:
                    determinism_matches += 1
        records.append(rec)

    return {
        "case": case,
        "expected": expected,
        "records": records,
        "query_failures": locate_failures,
        "decompile_all_ok": bulk_ok,
        "bulk": bulk_info,
        "bulk_latency_ms": bulk_latency,
        "determinism_checks": determinism_checks,
        "determinism_matches": determinism_matches,
        "latency_samples": latency_samples,
    }


def aggregate_results(results: list[dict], runs: int) -> dict:
    all_recs = []
    for r in results:
        all_recs.extend(r["records"])
    decompiled = [r for r in all_recs if r["decompile_ok"]]
    expected_total = sum(len(r["expected"]) for r in results)
    found_total = sum(1 for r in all_recs if r["found"])
    decompiled_total = len(decompiled)
    code_lines = sum(r["lines"] for r in decompiled)
    goto_lines = sum(r["goto_lines"] for r in decompiled)
    label_lines = sum(r["label_lines"] for r in decompiled)
    unreachable_labels = sum(r["unreachable_labels"] for r in decompiled)
    duplicate_lines = sum(r["duplicate_lines"] for r in decompiled)
    block_windows = sum(r["block_windows"] for r in decompiled)
    duplicate_windows = sum(r["duplicate_windows"] for r in decompiled)
    total_insns = sum(r["instructions_total"] for r in decompiled)
    checks = sum(r["determinism_checks"] for r in results)
    matches = sum(r["determinism_matches"] for r in results)
    latency_samples = []
    for r in results:
        latency_samples.extend(r["latency_samples"])
    structural_ok = sum(1 for r in decompiled if r["structural"]["structural_ok"])
    decl_lines = sum(r["structural"]["declaration_lines"] for r in decompiled)
    invalid_decls = sum(r["structural"]["invalid_declaration_lines"] for r in decompiled)
    dup_decl_funcs = sum(1 for r in decompiled if r["structural"]["duplicate_declarations"] > 0)
    dup_decls = sum(r["structural"]["duplicate_declarations"] for r in decompiled)
    compile_feasible = sum(1 for r in decompiled if r["compile"]["feasible"])
    compile_checked = sum(1 for r in decompiled if r["compile"]["checked"])
    compile_passed = sum(1 for r in decompiled if r["compile"]["passed"] is True)
    line_rows = sum(r["line_rows"] for r in decompiled)
    prov_ok = sum(r["line_provenance_ok"] for r in decompiled)
    conf_ok = sum(r["line_confidence_ok"] for r in decompiled)
    both_ok = sum(r["line_both_ok"] for r in decompiled)
    conf_sum = sum(r["line_confidence_sum"] for r in decompiled)
    conf_n = sum(r["line_confidence_n"] for r in decompiled)
    bulk_cases = len(results)
    bulk_ok_cases = sum(1 for r in results if r["decompile_all_ok"])
    bulk_items = sum(r["bulk"]["items"] for r in results)
    bulk_valid = sum(r["bulk"]["valid_items"] for r in results)
    bulk_lines = sum(r["bulk"]["lines"] for r in results)
    bulk_prov_ok = sum(
        r["bulk"]["provenance_coverage"] * r["bulk"]["lines"] for r in results
    )
    proto_present = sum(1 for r in decompiled if r["prototype_present"])
    decl_present = sum(1 for r in decompiled if r["declaration_present"])
    prov_counts = {}
    for r in decompiled:
        for k, v in r["provenance_counts"].items():
            prov_counts[k] = prov_counts.get(k, 0) + v
    latency = latency_stats(latency_samples)
    counts = {
        "cases": len(results),
        "targets_expected": expected_total,
        "targets_found": found_total,
        "targets_decompiled": decompiled_total,
        "functions_evaluated": decompiled_total,
        "code_lines": code_lines,
        "goto_lines": goto_lines,
        "label_lines": label_lines,
        "unreachable_labels": unreachable_labels,
        "duplicate_lines": duplicate_lines,
        "block_windows": block_windows,
        "duplicate_windows": duplicate_windows,
        "instructions_total": total_insns,
        "instructions_unsupported": sum(
            r["instructions_unsupported"] for r in decompiled
        ),
        "calls_total": sum(r["calls_total"] for r in decompiled),
        "calls_unresolved": sum(r["calls_unresolved"] for r in decompiled),
        "verification_failures": sum(r["verification_failures"] for r in decompiled),
        "verification_failed_functions": sum(
            1 for r in decompiled if r["verification_failed"]
        ),
        "unstructured_functions": sum(
            1 for r in decompiled if r["unstructured_edges"] > 0
        ),
        "machine_identifier_lines": sum(r["machine_lines"] for r in decompiled),
        "tmp_identifier_lines": sum(r["tmp_lines"] for r in decompiled),
        "tmp_identifier_count": sum(r["tmp_count"] for r in decompiled),
        "raw_reg_identifier_lines": sum(r["raw_reg_lines"] for r in decompiled),
        "raw_reg_identifier_count": sum(r["raw_reg_count"] for r in decompiled),
        "address_identifier_lines": sum(r["addr_lines"] for r in decompiled),
        "address_identifier_count": sum(r["addr_count"] for r in decompiled),
        "cryptic_local_lines": sum(r["local_lines"] for r in decompiled),
        "cryptic_local_count": sum(r["local_count"] for r in decompiled),
        "unsupported_lines": sum(r["unsupported_lines"] for r in decompiled),
        "prototype_present_functions": proto_present,
        "declaration_present_functions": decl_present,
        "declaration_lines": decl_lines,
        "invalid_declaration_lines": invalid_decls,
        "duplicate_declaration_functions": dup_decl_funcs,
        "duplicate_declaration_count": dup_decls,
        "structural_ok_functions": structural_ok,
        "compile_feasible_functions": compile_feasible,
        "compile_checked_functions": compile_checked,
        "compile_passed_functions": compile_passed,
        "line_rows": line_rows,
        "line_provenance_ok": prov_ok,
        "line_confidence_ok": conf_ok,
        "line_both_ok": both_ok,
        "line_confidence_samples": conf_n,
        "determinism_checks": checks,
        "determinism_matches": matches,
        "decompile_all_cases": bulk_cases,
        "decompile_all_cases_ok": bulk_ok_cases,
        "decompile_all_items": bulk_items,
        "decompile_all_valid_items": bulk_valid,
        "decompile_all_lines": bulk_lines,
        "decompile_all_provenance_coverage": ratio(bulk_prov_ok, bulk_lines),
        "latency_samples": latency["samples"],
        "runs": runs,
    }
    metrics = {
        "target_found_rate": ratio(found_total, expected_total),
        "pseudocode_success_rate": ratio(decompiled_total, found_total),
        "decompile_all_success_rate": ratio(bulk_ok_cases, bulk_cases) if bulk_cases else 1.0,
        "decompile_all_item_success_rate": ratio(bulk_valid, bulk_items) if bulk_items else 1.0,
        "argument_completeness": ratio(
            sum(1 for r in decompiled if r["argument_complete"]), found_total
        ),
        "argument_exact_rate": ratio(
            sum(1 for r in decompiled if r["argument_exact"]), found_total
        ),
        "unresolved_call_rate": ratio(
            counts["calls_unresolved"], counts["calls_total"]
        ),
        "type_coverage": ratio(
            sum(r["typed_rows"] for r in decompiled), total_insns
        ),
        "goto_rate": ratio(goto_lines, code_lines),
        "label_rate": ratio(label_lines, code_lines),
        "goto_label_rate": ratio(goto_lines + label_lines, code_lines),
        "unreachable_label_rate": ratio(unreachable_labels, label_lines),
        "duplication_rate": ratio(duplicate_lines, code_lines),
        "block_duplication_rate": ratio(duplicate_windows, block_windows),
        "machine_identifier_rate": ratio(
            counts["machine_identifier_lines"], code_lines
        ),
        "tmp_identifier_rate": ratio(counts["tmp_identifier_lines"], code_lines),
        "raw_reg_identifier_rate": ratio(
            counts["raw_reg_identifier_lines"], code_lines
        ),
        "address_identifier_rate": ratio(
            counts["address_identifier_lines"], code_lines
        ),
        "cryptic_local_identifier_rate": ratio(
            counts["cryptic_local_lines"], code_lines
        ),
        "prototype_presence_rate": ratio(proto_present, decompiled_total),
        "declaration_presence_rate": ratio(decl_present, decompiled_total),
        "declaration_syntax_valid_rate": ratio(
            decl_lines, decl_lines + invalid_decls
        ) if (decl_lines + invalid_decls) else 1.0,
        "duplicate_declaration_rate": ratio(dup_decl_funcs, decompiled_total),
        "unsupported_rate": ratio(
            counts["instructions_unsupported"], total_insns
        ),
        "unlifted_line_rate": ratio(counts["unsupported_lines"], code_lines),
        "line_provenance_coverage": ratio(prov_ok, line_rows),
        "line_confidence_coverage": ratio(conf_ok, line_rows),
        "line_provenance_confidence_coverage": ratio(both_ok, line_rows),
        "mean_line_confidence": ratio(conf_sum, conf_n) if conf_n else 0.0,
        "verification_failure_rate": ratio(
            counts["verification_failed_functions"], decompiled_total
        ),
        "determinism_rate": ratio(matches, checks) if checks else 1.0,
        "structural_check_rate": ratio(structural_ok, decompiled_total),
        "compile_check_rate": ratio(compile_passed, compile_checked) if compile_checked else 1.0,
        "compile_feasible_rate": ratio(compile_feasible, decompiled_total),
    }
    return {
        "metrics": metrics,
        "counts": counts,
        "latency": latency,
        "provenance_counts": dict(sorted(prov_counts.items())),
        "determinism_checks": checks,
        "determinism_matches": matches,
        "compile_checked": compile_checked,
    }


def summarize_case(result: dict, runs: int, timing: bool = False) -> dict:
    case = result["case"]
    agg = aggregate_results([result], runs)
    latency = agg["latency"]
    latency_out = {
        "samples": latency.get("samples", 0),
        "bucket": latency.get("bucket", "none"),
    }
    if timing and latency.get("samples"):
        latency_out.update({
            "median_ms": round(latency["median_ms"], 3),
            "mean_ms": round(latency["mean_ms"], 3),
            "p95_ms": round(latency["p95_ms"], 3),
            "max_ms": round(latency["max_ms"], 3),
        })
    return {
        "id": case["id"],
        "language": case["language"],
        "compiler": case["compiler"],
        "optimization": case["optimization"],
        "format": case["format"],
        "arch": case["arch"],
        "targets_expected": len(result["expected"]),
        "targets_found": agg["counts"]["targets_found"],
        "targets_decompiled": agg["counts"]["targets_decompiled"],
        "decompile_all_ok": result["decompile_all_ok"],
        "query_failures": result["query_failures"],
        "metrics": agg["metrics"],
        "counts": agg["counts"],
        "latency": latency_out,
        "provenance_counts": agg["provenance_counts"],
    }


def group_breakdown(results: list[dict], runs: int, key: str) -> dict:
    groups = {}
    for r in results:
        value = r["case"][key]
        groups.setdefault(value, []).append(r)
    out = {}
    for value in sorted(groups):
        agg = aggregate_results(groups[value], runs)
        out[value] = {
            "cases": len(groups[value]),
            "functions_evaluated": agg["counts"]["functions_evaluated"],
            "metrics": agg["metrics"],
            "counts": agg["counts"],
        }
    return out


def evaluate_gates(metrics: dict, counts: dict, thresholds: dict,
                   latency_measured_median: float | None,
                   timing: bool) -> list[dict]:
    gates = []
    sample_keys = {
        "determinism_rate": counts.get("determinism_checks", 0),
        "compile_check_rate": counts.get("compile_checked_functions", 0),
    }
    for name in sorted(thresholds):
        op, threshold = thresholds[name]
        skipped = False
        if name == "latency_per_decompile_ms":
            samples = counts.get("latency_samples", 0)
            skipped = samples == 0 or latency_measured_median is None
            if skipped:
                passed = True
                value = None
                bucket = "none"
            else:
                value = latency_measured_median
                bucket = latency_bucket(value)
                passed = value <= threshold if op == "max" else value >= threshold
            gate = {
                "name": name, "op": op, "threshold": threshold,
                "passed": passed, "skipped": skipped, "value_bucket": bucket,
            }
            if timing and value is not None:
                gate["value"] = round(value, 3)
            gates.append(gate)
            continue
        value = metrics.get(name, 0.0)
        samples = sample_keys.get(name)
        skipped = samples is not None and samples == 0
        if skipped:
            passed = True
        elif op == "min":
            passed = value >= threshold
        else:
            passed = value <= threshold
        gates.append({
            "name": name, "op": op, "threshold": threshold,
            "value": value, "passed": passed, "skipped": skipped,
        })
    return gates


def render_markdown(summary: dict) -> str:
    lines = []
    lines.append("# REX decompilation quality evaluation")
    lines.append("")
    lines.append(
        f"Mode: `{summary['mode']}`, runs: {summary['runs']}, "
        f"cases: {summary['counts']['cases']}, "
        f"functions: {summary['counts']['functions_evaluated']}"
    )
    if summary["skipped"]:
        lines.append("")
        lines.append("Skipped corpus entries: " + ", ".join(
            f"`{s['id']}` ({s['reason']})" for s in summary["skipped"]
        ))
    lines.append("")
    lines.append("## Aggregate readability metrics")
    lines.append("")
    lines.append("| Metric | Value | Gate | Threshold | Status |")
    lines.append("|---|---:|---|---:|---|")
    gate_map = {g["name"]: g for g in summary["gates"]}
    for name, value in summary["metrics"].items():
        gate = gate_map.get(name)
        if gate is None:
            lines.append(f"| {name} | {value:.4f} | - | - | - |")
            continue
        op = ">=" if gate["op"] == "min" else "<="
        status = "skip" if gate["skipped"] else ("PASS" if gate["passed"] else "FAIL")
        lines.append(
            f"| {name} | {value:.4f} | {op} | {gate['threshold']:.4f} | {status} |"
        )
    latency_gate = gate_map.get("latency_per_decompile_ms")
    if latency_gate is not None:
        op = ">=" if latency_gate["op"] == "min" else "<="
        status = "skip" if latency_gate["skipped"] else (
            "PASS" if latency_gate["passed"] else "FAIL"
        )
        lines.append(
            f"| latency_per_decompile_ms | {latency_gate.get('value_bucket', 'none')} | "
            f"{op} | {latency_gate['threshold']:.1f} | {status} |"
        )
    if summary.get("timing"):
        lat = summary["latency"]
        if lat.get("samples"):
            lines.append("")
            lines.append("### Measured latency (`--timing`)")
            lines.append("")
            lines.append("| Metric | Value |")
            lines.append("|---|---:|")
            lines.append(f"| samples | {lat['samples']} |")
            lines.append(f"| median ms | {lat.get('median_ms', 0.0):.3f} |")
            lines.append(f"| p95 ms | {lat.get('p95_ms', 0.0):.3f} |")
            lines.append(f"| max ms | {lat.get('max_ms', 0.0):.3f} |")
    lines.append("")
    lines.append("## Category breakdown")
    for axis in ("arch", "format", "compiler", "optimization"):
        groups = summary["breakdown"].get(axis, {})
        if not groups:
            continue
        lines.append("")
        lines.append(f"### By {axis}")
        lines.append("")
        lines.append(
            "| Group | Cases | Funcs | Pseudo | Args | Unres | Type | Goto/Lbl | "
            "Machine | Proto | Decl | Prov | Verify | Struct | Compile | Det |"
        )
        lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
        for key, group in groups.items():
            m = group["metrics"]
            lines.append(
                "| {k} | {cases} | {funcs} | {pseudo:.2f} | {args:.2f} | "
                "{unres:.2f} | {typ:.2f} | {goto:.2f} | {mach:.2f} | "
                "{proto:.2f} | {decl:.2f} | {prov:.2f} | {ver:.2f} | "
                "{struct:.2f} | {comp:.2f} | {det:.2f} |".format(
                    k=key, cases=group["cases"],
                    funcs=group["functions_evaluated"],
                    pseudo=m["pseudocode_success_rate"],
                    args=m["argument_completeness"],
                    unres=m["unresolved_call_rate"],
                    typ=m["type_coverage"],
                    goto=m["goto_label_rate"],
                    mach=m["machine_identifier_rate"],
                    proto=m["prototype_presence_rate"],
                    decl=m["declaration_presence_rate"],
                    prov=m["line_provenance_confidence_coverage"],
                    ver=m["verification_failure_rate"],
                    struct=m["structural_check_rate"],
                    comp=m["compile_check_rate"],
                    det=m["determinism_rate"],
                )
            )
    lines.append("")
    lines.append("## Corpus cases")
    lines.append("")
    lines.append(
        "| Case | Arch | Format | Opt | Found | Decomp | Args | Unres | Type | "
        "Goto/Lbl | Unreach | Dup | Machine | Proto | Decl | Prov | Unsup | "
        "Verify | Struct | Compile | Det |"
    )
    lines.append("|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for case in summary["cases"]:
        m = case["metrics"]
        lines.append(
            "| {id} | {arch} | {fmt} | {opt} | {found}/{exp} | {dec} | "
            "{args:.2f} | {unres:.2f} | {typ:.2f} | {goto:.2f} | {unreach:.2f} | "
            "{dup:.2f} | {mach:.2f} | {proto:.2f} | {decl:.2f} | {prov:.2f} | "
            "{unsup:.2f} | {ver:.2f} | {struct:.2f} | {comp:.2f} | {det:.2f} |".format(
                id=case["id"], arch=case["arch"], fmt=case["format"],
                opt=case["optimization"], found=case["targets_found"],
                exp=case["targets_expected"], dec=case["targets_decompiled"],
                args=m["argument_completeness"],
                unres=m["unresolved_call_rate"],
                typ=m["type_coverage"],
                goto=m["goto_label_rate"],
                unreach=m["unreachable_label_rate"],
                dup=m["duplication_rate"],
                mach=m["machine_identifier_rate"],
                proto=m["prototype_presence_rate"],
                decl=m["declaration_presence_rate"],
                prov=m["line_provenance_confidence_coverage"],
                unsup=m["unsupported_rate"],
                ver=m["verification_failure_rate"],
                struct=m["structural_check_rate"],
                comp=m["compile_check_rate"],
                det=m["determinism_rate"],
            )
        )
    failed = [g["name"] for g in summary["gates"] if not g["passed"]]
    lines.append("")
    if failed:
        lines.append("Failed gates: " + ", ".join(failed))
    else:
        lines.append("All regression gates passed.")
    return "\n".join(lines) + "\n"


def parse_thresholds(overrides):
    thresholds = {k: (op, float(v)) for k, (op, v) in DEFAULT_THRESHOLDS.items()}
    for item in overrides or []:
        if "=" not in item:
            raise SystemExit(f"invalid --threshold (expected NAME=VALUE): {item}")
        name, value = item.split("=", 1)
        name = name.strip()
        if name not in thresholds:
            raise SystemExit(f"unknown threshold metric: {name}")
        thresholds[name] = (thresholds[name][0], float(value))
    return thresholds


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runs", type=int, default=2,
                    help="repeat count for determinism checks (1-5, default 2)")
    ap.add_argument("--quick", action="store_true",
                    help="tiny clang/gcc fixture corpus for fast smoke runs")
    ap.add_argument("--json", metavar="PATH", help="write JSON summary to PATH")
    ap.add_argument("--markdown", metavar="PATH",
                    help="write markdown table to PATH")
    ap.add_argument("--timeout", type=float, default=DEFAULT_QUERY_TIMEOUT,
                    help="per-REX-query timeout in seconds")
    ap.add_argument("--build-timeout", type=float, default=DEFAULT_BUILD_TIMEOUT,
                    help="per-fixture build timeout in seconds")
    ap.add_argument("--budget-seconds", type=float, default=DEFAULT_BUDGET_SECONDS,
                    help="overall bounded runtime budget in seconds")
    ap.add_argument("--threshold", action="append", default=[],
                    metavar="NAME=VALUE",
                    help="override one regression gate threshold")
    ap.add_argument("--timing", action="store_true",
                    help="include exact host-dependent latency measurements")
    ap.add_argument("--no-compile-check", action="store_true",
                    help="disable optional pseudo-C syntax compile checks")
    ap.add_argument("--rex", help="path to rex binary (default build/rex)")
    args = ap.parse_args(argv)

    if args.runs < 1 or args.runs > 5:
        print("--runs must be between 1 and 5", file=sys.stderr)
        return 2
    thresholds = parse_thresholds(args.threshold)

    rex = pathlib.Path(args.rex).resolve() if args.rex else REX
    if not rex.exists():
        print(f"{rex} is missing; run tools/build-static.sh first", file=sys.stderr)
        return 2

    harness = Harness(args)
    if args.no_compile_check:
        harness.compile_tool = None
    try:
        specs, skipped = case_specs(args.quick)
        if not specs:
            print("no usable compilers found for decompilation quality corpus",
                  file=sys.stderr)
            return 2
        versions = tool_versions(specs, harness)
        with tempfile.TemporaryDirectory(prefix="rex-decomp-quality-") as td:
            root = pathlib.Path(td)
            harness.root = root
            cache = root / "cache"
            cache.mkdir()
            harness.env["REX_CACHE_DIR"] = str(cache)
            harness.env["REX_PROJECT_DIR"] = str(root / "project")
            harness.env["TMPDIR"] = str(root)
            cases, build_skipped = build_corpus(root, specs, harness)
            skipped.extend(build_skipped)
            if not cases:
                print("all decompilation quality fixtures failed to build",
                      file=sys.stderr)
                return 2
            results = []
            for case in cases:
                results.append(evaluate_case(case, harness, args.runs, args.quick))
        cases_summary = [
            summarize_case(r, args.runs, args.timing) for r in results
        ]
        agg = aggregate_results(results, args.runs)
        latency = agg["latency"]
        measured_median = latency.get("median_ms") if latency.get("samples") else None
        gates = evaluate_gates(
            agg["metrics"], agg["counts"], thresholds,
            measured_median, args.timing,
        )
        breakdown = {
            axis: group_breakdown(results, args.runs, key)
            for axis, key in (
                ("arch", "arch"), ("format", "format"),
                ("compiler", "compiler"), ("optimization", "optimization"),
            )
        }
        latency_out = {
            "samples": latency.get("samples", 0),
            "bucket": latency.get("bucket", "none"),
            "budget_ms": thresholds["latency_per_decompile_ms"][1],
        }
        if args.timing and latency.get("samples"):
            latency_out.update({
                "median_ms": round(latency["median_ms"], 3),
                "mean_ms": round(latency["mean_ms"], 3),
                "p95_ms": round(latency["p95_ms"], 3),
                "max_ms": round(latency["max_ms"], 3),
                "decompile_all_median_ms": round(
                    statistics.median(
                        [r["bulk_latency_ms"] for r in results]
                    ), 3,
                ) if results else 0.0,
            })
        summary = {
            "schema_version": SCHEMA_VERSION,
            "mode": "quick" if args.quick else "full",
            "runs": args.runs,
            "timing": bool(args.timing),
            "tools": versions,
            "skipped": sorted(skipped, key=lambda s: s["id"]),
            "cases": sorted(cases_summary, key=lambda c: c["id"]),
            "metrics": agg["metrics"],
            "counts": agg["counts"],
            "provenance_counts": agg["provenance_counts"],
            "latency": latency_out,
            "breakdown": breakdown,
            "gates": gates,
            "thresholds": {
                k: {"op": v[0], "value": v[1]}
                for k, v in sorted(thresholds.items())
            },
        }
        markdown = render_markdown(summary)
        if args.markdown:
            pathlib.Path(args.markdown).write_text(markdown)
        if args.json:
            pathlib.Path(args.json).write_text(
                json.dumps(summary, indent=2, sort_keys=True) + "\n"
            )
        sys.stdout.write(markdown)
        failed = [g["name"] for g in gates if not g["passed"]]
        return 1 if failed else 0
    except BudgetExceeded as exc:
        print(f"decompilation quality evaluation failed: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
