#!/usr/bin/env python3
"""Held-out decompiler fidelity evaluation harness for REX.

The harness builds a small self-contained corpus from locally available
toolchains (C/C++, Rust, Go and Windows PE via MinGW) at several optimization
levels, then measures structural decompiler/IR fidelity instead of comparing
line counts.  REX's own binary is never used as a corpus target.

Every temporary artifact is written under the system temp directory through
TemporaryDirectory and removed on exit.  The summary contains no timestamps,
absolute paths or wall-clock timings, so repeated runs on the same host with
the same toolchains are deterministic.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
REX = ROOT / "build" / "rex"
SCHEMA_VERSION = 1
DEFAULT_QUERY_TIMEOUT = 10.0
DEFAULT_BUILD_TIMEOUT = 45.0
DEFAULT_BUDGET_SECONDS = 120.0

# Regression gates.  Values are (operator, threshold).  This corpus is small
# and deterministic; keep thresholds tight enough to catch regressions while
# leaving headroom for compiler/toolchain changes.
DEFAULT_THRESHOLDS = {
    "target_found_rate": ("min", 0.95),
    "decompile_success_rate": ("min", 0.95),
    "argument_completeness": ("min", 0.90),
    "unresolved_call_rate": ("max", 0.35),
    "type_coverage": ("min", 0.85),
    "goto_rate": ("max", 0.12),
    "unstructured_rate": ("max", 0.30),
    "duplication_rate": ("max", 0.15),
    "lift_coverage": ("min", 0.95),
    "unsupported_rate": ("max", 0.03),
    "verification_failure_rate": ("max", 0.30),
    "determinism_rate": ("min", 1.0),
    "format_query_success_rate": ("min", 0.98),
    "format_uniform_rate": ("min", 0.95),
    "crosscheck_consistency": ("min", 0.85),
    "emulate_success_rate": ("min", 0.85),
    "decompile_check_rate": ("min", 0.90),
}

# Target functions common to every language fixture.  "pure" gives concrete
# inputs and the expected C-ABI integer result for decompile/emulate checks.
COMMON_TARGETS = [
    {"name": "add", "arity": 2, "args": [3, 4], "expected": 7, "emulate": True},
    {"name": "sub", "arity": 2, "args": [10, 3], "expected": 7, "emulate": True},
    {"name": "mul", "arity": 2, "args": [6, 7], "expected": 42, "emulate": True},
    {"name": "classify", "arity": 1, "args": [12], "expected": 2, "emulate": True},
    {"name": "switch", "arity": 1, "args": [2], "expected": 33, "emulate": False},
    {"name": "loop", "arity": 1, "args": [6], "expected": 12, "emulate": False},
    {"name": "fib", "arity": 1, "args": [8], "expected": 21, "emulate": True},
    {"name": "calls", "arity": 2, "args": [3, 4], "expected": 19, "emulate": True},
]

C_EXTRA_TARGETS = [
    {"name": "apply", "arity": 3, "args": None, "expected": None, "emulate": False},
    {"name": "struct", "arity": 1, "args": None, "expected": None, "emulate": False},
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
          + rx_fib(8) + rx_calls(3, 4) + rx_apply(rx_add, 1, 2)
          + rx_struct(&p);
    return s & 0x7f;
}
"""

CXX_FUNCTIONS = C_FUNCTIONS

CXX_MAIN = r"""
struct Base { virtual int value(int x) const { return x + 1; } virtual ~Base() {} };
struct Derived : Base { int value(int x) const override { return x + 2; } };
int main() {
    RPair p = {3, 4};
    Derived d;
    Base *b = &d;
    int s = rx_add(3, 4) + rx_sub(10, 3) + rx_mul(6, 7)
          + rx_classify(12) + rx_switch(2) + rx_loop(6)
          + rx_fib(8) + rx_calls(3, 4) + rx_apply(rx_add, 1, 2)
          + rx_struct(&p) + b->value(3);
    return s & 0x7f;
}
"""

RUST_SOURCE = r"""
#![allow(dead_code)]

#[no_mangle]
#[inline(never)]
pub extern "C" fn rx_add(a: i32, b: i32) -> i32 { a + b }

#[no_mangle]
#[inline(never)]
pub extern "C" fn rx_sub(a: i32, b: i32) -> i32 { a - b }

#[no_mangle]
#[inline(never)]
pub extern "C" fn rx_mul(a: i32, b: i32) -> i32 { a * b }

#[no_mangle]
#[inline(never)]
pub extern "C" fn rx_classify(x: i32) -> i32 {
    if x < 0 { -1 } else if x == 0 { 0 } else if x > 10 { 2 } else { 1 }
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn rx_switch(x: i32) -> i32 {
    match x & 7 {
        0 => 11, 1 => 22, 2 => 33, 3 => 44,
        4 => 55, 5 => 66, _ => 99,
    }
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn rx_loop(n: i32) -> i32 {
    let mut s = 0i32;
    for i in 0..n {
        if i % 3 == 0 { continue; }
        s += i;
    }
    s
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn rx_fib(n: i32) -> i32 {
    let mut a = 0i32;
    let mut b = 1i32;
    for _ in 0..n {
        let t = a + b;
        a = b;
        b = t;
    }
    a
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn rx_calls(a: i32, b: i32) -> i32 {
    rx_add(a, b) + rx_mul(a, b)
}

fn main() {
    let s = rx_add(3, 4) + rx_sub(10, 3) + rx_mul(6, 7)
        + rx_classify(12) + rx_switch(2) + rx_loop(6)
        + rx_fib(8) + rx_calls(3, 4);
    std::process::exit(s & 0x7f);
}
"""

GO_SOURCE = r"""
package main

import "os"

//go:noinline
func Add(a int, b int) int { return a + b }

//go:noinline
func Sub(a int, b int) int { return a - b }

//go:noinline
func Mul(a int, b int) int { return a * b }

//go:noinline
func Classify(x int) int {
	if x < 0 { return -1 }
	if x == 0 { return 0 }
	if x > 10 { return 2 }
	return 1
}

//go:noinline
func Switch(x int) int {
	switch x & 7 {
	case 0: return 11
	case 1: return 22
	case 2: return 33
	case 3: return 44
	case 4: return 55
	case 5: return 66
	default: return 99
	}
}

//go:noinline
func Loop(n int) int {
	s := 0
	for i := 0; i < n; i++ {
		if i%3 == 0 { continue }
		s += i
	}
	return s
}

//go:noinline
func Fib(n int) int {
	a, b := 0, 1
	for i := 0; i < n; i++ {
		a, b = b, a+b
	}
	return a
}

//go:noinline
func Calls(a int, b int) int { return Add(a, b) + Mul(a, b) }

func main() {
	s := Add(3, 4) + Sub(10, 3) + Mul(6, 7) + Classify(12)
	s += Switch(2) + Loop(6) + Fib(8) + Calls(3, 4)
	os.Exit(s & 0x7f)
}
"""

GO_NAMES = {
    "add": "Add", "sub": "Sub", "mul": "Mul", "classify": "Classify",
    "switch": "Switch", "loop": "Loop", "fib": "Fib", "calls": "Calls",
}


class BudgetExceeded(RuntimeError):
    pass


def run_command(argv, timeout: float, env=None):
    try:
        p = subprocess.run(
            [str(x) for x in argv],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
        return p.returncode, p.stdout, p.stderr, False
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return 124, out, err, True


class Harness:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.rex = pathlib.Path(args.rex).resolve() if args.rex else REX
        self.deadline = time.monotonic() + float(args.budget_seconds)
        self.env = dict(os.environ)
        self.env["LC_ALL"] = "C"
        self.env["TZ"] = "UTC"
        self.query_timeout = float(args.timeout)

    def check_budget(self) -> None:
        if time.monotonic() > self.deadline:
            raise BudgetExceeded("evaluation budget exceeded")

    def run_cmd(self, argv, timeout: float):
        self.check_budget()
        return run_command(argv, timeout, env=self.env)

    def rex_json(self, args):
        self.check_budget()
        rc, out, err, timed_out = self.run_cmd(
            [self.rex, *map(str, args)], self.query_timeout
        )
        if rc != 0:
            return None, {
                "ok": False, "returncode": rc, "timed_out": timed_out,
                "error": (err or out).strip().splitlines()[0][:160] if (err or out).strip() else "",
            }
        try:
            obj = json.loads(out)
        except ValueError:
            return None, {"ok": False, "returncode": rc, "timed_out": False,
                          "error": "invalid_json"}
        if not isinstance(obj, dict):
            return None, {"ok": False, "returncode": rc, "timed_out": False,
                          "error": "non_object_json"}
        return obj, {"ok": True, "raw": out}

    def rex_raw(self, args):
        self.check_budget()
        return self.run_cmd([self.rex, *map(str, args)], self.query_timeout)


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


def hex_int(value, default=0) -> int:
    try:
        return int(str(value), 16)
    except (TypeError, ValueError):
        return default


def target_name(case: dict, base: str) -> str:
    if case["language"] == "go":
        return "main." + GO_NAMES[base]
    return "rx_" + base


def expected_targets(case: dict) -> list[dict]:
    targets = []
    for spec in COMMON_TARGETS:
        targets.append({
            "base": spec["name"],
            "name": target_name(case, spec["name"]),
            "arity": spec["arity"],
            "args": spec["args"],
            "expected": spec["expected"],
            "emulate": spec["emulate"],
        })
    if case["language"] in ("c", "c++", "pe"):
        for spec in C_EXTRA_TARGETS:
            targets.append({
                "base": spec["name"],
                "name": target_name(case, spec["name"]),
                "arity": spec["arity"],
                "args": None,
                "expected": None,
                "emulate": False,
            })
    return targets


def case_specs(quick: bool):
    """Return (case-spec, skipped) lists in deterministic order."""
    specs = []
    if quick:
        for compiler, tool in (("clang", "clang"), ("gcc", "gcc")):
            specs.append({
                "id": f"c_{compiler}_O1", "language": "c",
                "compiler": compiler, "tool": tool,
                "optimization": "O1", "format": "ELF",
                "source": "c", "opt_flag": "-O1",
            })
    else:
        for compiler, tool in (("clang", "clang"), ("gcc", "gcc")):
            for opt in ("O0", "O1", "O2", "Os"):
                specs.append({
                    "id": f"c_{compiler}_{opt}", "language": "c",
                    "compiler": compiler, "tool": tool,
                    "optimization": opt, "format": "ELF",
                    "source": "c", "opt_flag": f"-{opt}",
                })
        for compiler, tool in (("clang++", "clang++"), ("g++", "g++")):
            for opt in ("O0", "O2"):
                specs.append({
                    "id": f"cxx_{compiler.replace('+', 'p')}_{opt}",
                    "language": "c++", "compiler": compiler, "tool": tool,
                    "optimization": opt, "format": "ELF",
                    "source": "cxx", "opt_flag": f"-{opt}",
                })
        for opt in ("O0", "O2"):
            specs.append({
                "id": f"rust_rustc_{opt}", "language": "rust",
                "compiler": "rustc", "tool": "rustc",
                "optimization": opt, "format": "ELF",
                "source": "rust", "opt_level": opt[1:],
            })
        specs.append({
            "id": "go_go_default", "language": "go",
            "compiler": "go", "tool": "go",
            "optimization": "default", "format": "ELF",
            "source": "go",
        })
        for opt in ("O0", "O2"):
            specs.append({
                "id": f"pe_mingw_{opt}", "language": "pe",
                "compiler": "x86_64-w64-mingw32-gcc",
                "tool": "x86_64-w64-mingw32-gcc",
                "optimization": opt, "format": "PE",
                "source": "pe", "opt_flag": f"-{opt}",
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
        flag = "version" if tool == "go" else "--version"
        rc, out, err, _ = harness.run_cmd([tool, flag], 5.0)
        line = (out or err).strip().splitlines()
        seen[tool] = line[0] if line else ""
    return seen


def build_corpus(root: pathlib.Path, specs, harness: Harness):
    src_dir = root / "src"
    bin_dir = root / "bin"
    src_dir.mkdir(parents=True)
    bin_dir.mkdir(parents=True)
    files = {
        "c": src_dir / "fixture.c",
        "cxx": src_dir / "fixture.cc",
        "rust": src_dir / "fixture.rs",
        "go": src_dir / "main.go",
        "pe": src_dir / "fixture_pe.c",
    }
    files["c"].write_text(C_FUNCTIONS + C_MAIN)
    files["cxx"].write_text(
        "extern \"C\" {\n" + CXX_FUNCTIONS + "\n}\n" + CXX_MAIN
    )
    files["rust"].write_text(RUST_SOURCE)
    files["go"].write_text(GO_SOURCE)
    files["pe"].write_text(C_FUNCTIONS + C_MAIN)

    cases = []
    skipped = []
    for spec in specs:
        harness.check_budget()
        out_name = spec["id"] + (".exe" if spec["source"] == "pe" else "")
        out = bin_dir / out_name
        src = files[spec["source"]]
        if spec["source"] in ("c", "cxx", "pe"):
            argv = [spec["tool"], spec["opt_flag"], "-g"]
            if spec["source"] == "pe":
                argv.append("-Wl,--export-all-symbols")
            argv += ["-o", out, src]
        elif spec["source"] == "rust":
            argv = [
                spec["tool"], "-C", f"opt-level={spec['opt_level']}",
                "-C", "debuginfo=2", "-o", out, src,
            ]
        elif spec["source"] == "go":
            argv = [spec["tool"], "build", "-trimpath", "-o", out, src]
        else:
            continue
        rc, stdout, stderr, timed_out = harness.run_cmd(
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
    if case["language"] == "go":
        obj, meta = harness.rex_json(["funcs", path, "--substring", "main.", "--limit", "32"])
        if obj is None:
            failures.append("funcs:go")
            return found, failures
        for item in obj.get("items", []) or []:
            name = item.get("name")
            addr = item.get("addr")
            if isinstance(name, str) and isinstance(addr, str):
                found[name] = addr
        return found, failures
    if case["format"] == "PE":
        obj, meta = harness.rex_json(["pe", path, "--limit", "1024"])
        if obj is None:
            failures.append("pe:exports")
            return found, failures
        for item in obj.get("export_items", []) or []:
            name = item.get("name")
            addr = item.get("va")
            if isinstance(name, str) and isinstance(addr, str):
                found[name] = addr
        return found, failures
    for spec in expected_targets(case):
        name = spec["name"]
        obj, meta = harness.rex_json(["funcs", path, "--name", name, "--limit", "1"])
        if obj is None:
            failures.append(f"funcs:{name}")
            continue
        items = obj.get("items", []) or []
        if items:
            addr = items[0].get("addr")
            if isinstance(addr, str):
                found[name] = addr
        else:
            sub, submeta = harness.rex_json(
                ["funcs", path, "--substring", name, "--limit", "8"]
            )
            if sub is not None:
                for item in sub.get("items", []) or []:
                    if item.get("name") == name and isinstance(item.get("addr"), str):
                        found[name] = item["addr"]
                        break
    return found, failures


def analyze_decompile_object(obj: dict, expected_arity: int,
                             is_target: bool = True) -> dict:
    lines = obj.get("lines") if isinstance(obj.get("lines"), list) else []
    texts = []
    goto_lines = 0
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
        if re.search(r"\bgoto\b", stripped):
            goto_lines += 1
    code_lines = len(texts)
    norm_counts = {}
    for text in texts:
        norm = re.sub(r"\s+", " ", text)
        if len(norm) < 3:
            continue
        norm_counts[norm] = norm_counts.get(norm, 0) + 1
    duplicate_lines = sum(c - 1 for c in norm_counts.values() if c > 1)

    variables = obj.get("variables") if isinstance(obj.get("variables"), list) else []
    params = 0
    for var in variables:
        if not isinstance(var, dict):
            continue
        if var.get("kind") != "param":
            continue
        name = var.get("name", "")
        # Go carries its return slot as a synthetic "~rN" parameter.
        if isinstance(name, str) and name.startswith("~"):
            continue
        params += 1
    if params == 0:
        sig = obj.get("signature")
        if isinstance(sig, str):
            m = re.search(r"\((.*)\)", sig)
            if m:
                inside = m.group(1).strip()
                if inside and inside != "void":
                    params = len([p for p in inside.split(",") if p.strip()])

    confidence = obj.get("confidence") if isinstance(obj.get("confidence"), dict) else {}
    unstructured_edges = as_int(confidence.get("unstructured_edges"))
    verification = obj.get("verification") if isinstance(obj.get("verification"), dict) else {}
    failures = verification.get("failures") if isinstance(verification.get("failures"), list) else []
    verification_failed = bool(verification.get("failed")) or bool(failures)
    lift = obj.get("lift_coverage") if isinstance(obj.get("lift_coverage"), dict) else {}
    passes = obj.get("analysis_passes") if isinstance(obj.get("analysis_passes"), dict) else {}
    partial_reasons = obj.get("partial_reasons") if isinstance(obj.get("partial_reasons"), list) else []
    unstructured_partial = any(
        isinstance(p, dict) and p.get("reason") == "unstructured_control_flow"
        for p in partial_reasons
    )

    return {
        "lines": code_lines,
        "goto_lines": goto_lines,
        "duplicate_lines": duplicate_lines,
        "params": params,
        "argument_complete": (params >= expected_arity) if is_target else True,
        "argument_exact": (params == expected_arity) if is_target else True,
        "unstructured_edges": unstructured_edges,
        "unstructured": unstructured_edges > 0 or unstructured_partial,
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
        "verification_failed_detail": [f.get("kind") for f in failures if isinstance(f, dict)],
        "has_return": any("return" in t for t in texts),
    }


def decompile_ok_for_crosscheck(record: dict) -> bool:
    # Verification failures have their own gate; cross-checking decompile and
    # emulation checks that the lifted function is structurally usable and
    # produces the expected return path.
    return (
        record.get("decompile_ok") is True
        and record.get("lines", 0) > 0
        and record.get("has_return") is True
    )


def evaluate_case(case: dict, harness: Harness, runs: int) -> dict:
    path = case["path"]
    expected = expected_targets(case)
    found, locate_failures = locate_targets(case, harness)

    # Core format/query coverage.  Every query must parse as a JSON object with
    # schema_version and return success status.
    query_success = {}
    query_failures = []

    obj, meta = harness.rex_json(["inspect", path])
    query_success["inspect"] = obj is not None and "schema_version" in obj
    if not query_success["inspect"]:
        query_failures.append("inspect")

    obj, meta = harness.rex_json(["summary", path])
    query_success["summary"] = obj is not None and "schema_version" in obj
    if not query_success["summary"]:
        query_failures.append("summary")

    obj, meta = harness.rex_json(["funcs", path, "--discover", "--limit", "4"])
    query_success["funcs"] = (
        obj is not None and "schema_version" in obj
        and isinstance(obj.get("items"), list) and len(obj["items"]) > 0
    )
    if not query_success["funcs"]:
        query_failures.append("funcs")

    obj, meta = harness.rex_json(
        ["decompile-all", path, "--limit", "2", "--line-limit", "32"]
    )
    query_success["decompile_all"] = (
        obj is not None and "schema_version" in obj
        and isinstance(obj.get("items"), list) and len(obj["items"]) > 0
    )
    if not query_success["decompile_all"]:
        query_failures.append("decompile_all")

    first_addr = None
    for spec in expected:
        addr = found.get(spec["name"])
        if addr:
            first_addr = addr
            break

    if first_addr:
        obj, meta = harness.rex_json(
            ["dataflow", path, "--va", first_addr, "--limit", "128"]
        )
        query_success["dataflow"] = (
            obj is not None and "schema_version" in obj
            and isinstance(obj.get("items"), list)
        )
    else:
        query_success["dataflow"] = False
    if not query_success["dataflow"]:
        query_failures.append("dataflow")

    emu_addr = None
    emu_args = []
    for spec in expected:
        if spec["args"] is not None and found.get(spec["name"]):
            emu_addr = found[spec["name"]]
            emu_args = spec["args"]
            break
    if emu_addr is None and first_addr is not None:
        emu_addr = first_addr
        emu_args = [1, 2]
    if emu_addr:
        argv = ["emu", path, "--va", emu_addr, "--max-steps", "1024"]
        for value in emu_args:
            argv.extend(["--arg", str(value)])
        obj, meta = harness.rex_json(argv)
        query_success["emulate"] = (
            obj is not None and "schema_version" in obj
            and isinstance(obj.get("status"), str)
        )
    else:
        query_success["emulate"] = False
    if not query_success["emulate"]:
        query_failures.append("emulate")

    records = []
    determinism_checks = 0
    determinism_matches = 0
    # Repeat the bulk query for determinism as well.
    if runs >= 2:
        first_raw = None
        if query_success["decompile_all"]:
            rc, out, err, _ = harness.rex_raw(
                ["decompile-all", path, "--limit", "2", "--line-limit", "32"]
            )
            first_raw = out if rc == 0 else None
        for _ in range(runs - 1):
            if first_raw is None:
                determinism_checks += 1
                continue
            rc, out, err, _ = harness.rex_raw(
                ["decompile-all", path, "--limit", "2", "--line-limit", "32"]
            )
            determinism_checks += 1
            if rc == 0 and out == first_raw:
                determinism_matches += 1

    crosscheck_cases = 0
    crosscheck_consistency = 0
    emu_success = 0
    decompile_check_success = 0
    abi_compatible = case["language"] != "go"

    for spec in expected:
        name = spec["name"]
        addr = found.get(name)
        rec = {
            "name": name, "base": spec["base"],
            "expected_arity": spec["arity"],
            "found": addr is not None,
            "decompile_ok": False,
            "argument_complete": False,
            "argument_exact": False,
            "lines": 0, "goto_lines": 0, "duplicate_lines": 0,
            "unstructured_edges": 0, "unstructured": False,
            "verification_failed": False, "verification_failures": 0,
            "instructions_total": 0, "instructions_lifted": 0,
            "instructions_partial": 0, "instructions_unsupported": 0,
            "coverage_permille": 0,
            "calls_total": 0, "calls_resolved": 0, "calls_unresolved": 0,
            "typed_rows": 0, "status": "missing", "has_return": False,
        }
        if addr is None:
            records.append(rec)
            continue
        argv = ["decompile", path, "--va", addr, "--line-limit", "512"]
        obj, meta = harness.rex_json(argv)
        if obj is None:
            rec["status"] = "error"
            records.append(rec)
            continue
        raw = meta.get("raw", "")
        rec.update(analyze_decompile_object(obj, spec["arity"], True))
        rec["decompile_ok"] = True
        rec["status"] = str(obj.get("status", "unknown"))

        # Determinism: repeat identical decompile query and compare raw output.
        if runs >= 2:
            reference = raw
            for _ in range(runs - 1):
                rc, out, err, _ = harness.rex_raw(argv)
                determinism_checks += 1
                if rc == 0 and out == reference:
                    determinism_matches += 1

        # Decompile/emulate consistency on simple pure ABI-compatible functions.
        if abi_compatible and spec.get("emulate") and spec["args"] is not None and spec["expected"] is not None:
            eargv = ["emu", path, "--va", addr, "--max-steps", "1024"]
            for value in spec["args"]:
                eargv.extend(["--arg", str(value)])
            emu_obj, emu_meta = harness.rex_json(eargv)
            emu_ok = False
            if emu_obj is not None:
                emu_ok = (
                    emu_obj.get("completed") is True
                    and emu_obj.get("status") == "complete"
                    and emu_obj.get("stop_reason") == "complete"
                    and hex_int(emu_obj.get("return_value", "0x0"), -1)
                    == int(spec["expected"])
                )
            dec_ok = decompile_ok_for_crosscheck(rec)
            crosscheck_cases += 1
            if emu_ok:
                emu_success += 1
            if dec_ok:
                decompile_check_success += 1
            if emu_ok and dec_ok:
                crosscheck_consistency += 1
        records.append(rec)

    return {
        "case": case,
        "expected": expected,
        "records": records,
        "query_success": query_success,
        "query_failures": query_failures + locate_failures,
        "determinism_checks": determinism_checks,
        "determinism_matches": determinism_matches,
        "crosscheck_cases": crosscheck_cases,
        "crosscheck_consistency": crosscheck_consistency,
        "emu_success": emu_success,
        "decompile_check_success": decompile_check_success,
        "targets_expected": len(expected),
        "targets_found": sum(1 for spec in expected if found.get(spec["name"])),
        "targets_decompiled": sum(1 for r in records if r["decompile_ok"]),
    }


def summarize_case(result: dict) -> dict:
    case = result["case"]
    recs = result["records"]
    decompiled = [r for r in recs if r["decompile_ok"]]
    code_lines = sum(r["lines"] for r in decompiled)
    goto_lines = sum(r["goto_lines"] for r in decompiled)
    duplicate_lines = sum(r["duplicate_lines"] for r in decompiled)
    total_insns = sum(r["instructions_total"] for r in decompiled)
    uni = sum(1 for r in decompiled if r["unstructured"])
    metrics = {
        "argument_completeness": ratio(
            sum(1 for r in decompiled if r["argument_complete"]),
            result["targets_found"],
        ),
        "unresolved_call_rate": ratio(
            sum(r["calls_unresolved"] for r in decompiled),
            sum(r["calls_total"] for r in decompiled),
        ),
        "type_coverage": ratio(
            sum(r["typed_rows"] for r in decompiled), total_insns
        ),
        "goto_rate": ratio(goto_lines, code_lines),
        "unstructured_rate": ratio(uni, len(decompiled)),
        "duplication_rate": ratio(duplicate_lines, code_lines),
        "lift_coverage": (
            ratio(
                sum(r["coverage_permille"] * r["instructions_total"] for r in decompiled),
                1000 * total_insns,
            )
            if total_insns else 0.0
        ),
        "unsupported_rate": ratio(
            sum(r["instructions_unsupported"] for r in decompiled), total_insns
        ),
        "verification_failure_rate": ratio(
            sum(1 for r in decompiled if r["verification_failed"]),
            len(decompiled),
        ),
        "determinism_rate": ratio(
            result["determinism_matches"], result["determinism_checks"]
        ) if result["determinism_checks"] else 1.0,
        "format_query_success_rate": ratio(
            sum(1 for ok in result["query_success"].values() if ok),
            len(result["query_success"]),
        ),
        "crosscheck_consistency": ratio(
            result["crosscheck_consistency"], result["crosscheck_cases"]
        ) if result["crosscheck_cases"] else 1.0,
    }
    return {
        "id": case["id"],
        "language": case["language"],
        "compiler": case["compiler"],
        "optimization": case["optimization"],
        "format": case["format"],
        "targets_expected": result["targets_expected"],
        "targets_found": result["targets_found"],
        "targets_decompiled": result["targets_decompiled"],
        "query_success": result["query_success"],
        "query_failures": result["query_failures"],
        "metrics": metrics,
        "counts": {
            "code_lines": code_lines,
            "goto_lines": goto_lines,
            "duplicate_lines": duplicate_lines,
            "instructions_total": total_insns,
            "instructions_unsupported": sum(
                r["instructions_unsupported"] for r in decompiled
            ),
            "calls_total": sum(r["calls_total"] for r in decompiled),
            "calls_unresolved": sum(r["calls_unresolved"] for r in decompiled),
            "verification_failures": sum(
                r["verification_failures"] for r in decompiled
            ),
            "determinism_checks": result["determinism_checks"],
            "determinism_matches": result["determinism_matches"],
            "crosscheck_cases": result["crosscheck_cases"],
            "crosscheck_consistency": result["crosscheck_consistency"],
            "emulate_success": result["emu_success"],
            "decompile_check_success": result["decompile_check_success"],
        },
    }


def aggregate(results: list[dict], runs: int) -> dict:
    all_recs = []
    for r in results:
        all_recs.extend(r["records"])
    decompiled = [r for r in all_recs if r["decompile_ok"]]
    expected_total = sum(r["targets_expected"] for r in results)
    found_total = sum(r["targets_found"] for r in results)
    decompiled_total = sum(r["targets_decompiled"] for r in results)
    code_lines = sum(r["lines"] for r in decompiled)
    goto_lines = sum(r["goto_lines"] for r in decompiled)
    duplicate_lines = sum(r["duplicate_lines"] for r in decompiled)
    total_insns = sum(r["instructions_total"] for r in decompiled)
    checks = sum(r["determinism_checks"] for r in results)
    matches = sum(r["determinism_matches"] for r in results)
    core_total = 0
    core_ok = 0
    format_totals = {}
    format_ok = {}
    for r in results:
        fmt = r["case"]["format"]
        q = r["query_success"]
        core_total += len(q)
        core_ok += sum(1 for v in q.values() if v)
        format_totals[fmt] = format_totals.get(fmt, 0) + len(q)
        format_ok[fmt] = format_ok.get(fmt, 0) + sum(1 for v in q.values() if v)
    per_format = {
        fmt: ratio(format_ok.get(fmt, 0), format_totals[fmt])
        for fmt in sorted(format_totals)
    }
    format_uniform_rate = min(per_format.values()) if per_format else 0.0
    cross_total = sum(r["crosscheck_cases"] for r in results)
    emu_ok = sum(r["emu_success"] for r in results)
    dec_check = sum(r["decompile_check_success"] for r in results)
    cross_ok = sum(r["crosscheck_consistency"] for r in results)
    counts = {
        "cases": len(results),
        "targets_expected": expected_total,
        "targets_found": found_total,
        "targets_decompiled": decompiled_total,
        "functions_evaluated": len(decompiled),
        "instructions_total": total_insns,
        "instructions_unsupported": sum(
            r["instructions_unsupported"] for r in decompiled
        ),
        "calls_total": sum(r["calls_total"] for r in decompiled),
        "calls_unresolved": sum(r["calls_unresolved"] for r in decompiled),
        "code_lines": code_lines,
        "goto_lines": goto_lines,
        "duplicate_lines": duplicate_lines,
        "verification_failures": sum(
            r["verification_failures"] for r in decompiled
        ),
        "verification_failed_functions": sum(
            1 for r in decompiled if r["verification_failed"]
        ),
        "unstructured_functions": sum(
            1 for r in decompiled if r["unstructured"]
        ),
        "determinism_checks": checks,
        "determinism_matches": matches,
        "core_queries_total": core_total,
        "core_queries_ok": core_ok,
        "crosscheck_cases": cross_total,
        "emulate_success": emu_ok,
        "decompile_check_success": dec_check,
        "crosscheck_consistency": cross_ok,
        "runs": runs,
    }
    metrics = {
        "target_found_rate": ratio(found_total, expected_total),
        "decompile_success_rate": ratio(decompiled_total, found_total),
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
        "unstructured_rate": ratio(
            counts["unstructured_functions"], len(decompiled)
        ),
        "duplication_rate": ratio(duplicate_lines, code_lines),
        "lift_coverage": (
            ratio(
                sum(r["coverage_permille"] * r["instructions_total"] for r in decompiled),
                1000 * total_insns,
            )
            if total_insns else 0.0
        ),
        "unsupported_rate": ratio(counts["instructions_unsupported"], total_insns),
        "verification_failure_rate": ratio(
            counts["verification_failed_functions"], len(decompiled)
        ),
        "determinism_rate": ratio(matches, checks) if checks else 1.0,
        "format_query_success_rate": ratio(core_ok, core_total),
        "format_uniform_rate": format_uniform_rate,
        "crosscheck_consistency": ratio(cross_ok, cross_total) if cross_total else 1.0,
        "emulate_success_rate": ratio(emu_ok, cross_total) if cross_total else 1.0,
        "decompile_check_rate": ratio(dec_check, cross_total) if cross_total else 1.0,
    }
    return {
        "metrics": metrics,
        "counts": counts,
        "per_format_query_success": per_format,
    }


def evaluate_gates(metrics: dict, counts: dict, thresholds: dict) -> list[dict]:
    gates = []
    sample_keys = {
        "determinism_rate": counts.get("determinism_checks", 0),
        "crosscheck_consistency": counts.get("crosscheck_cases", 0),
        "emulate_success_rate": counts.get("crosscheck_cases", 0),
        "decompile_check_rate": counts.get("crosscheck_cases", 0),
    }
    for name in sorted(thresholds):
        op, threshold = thresholds[name]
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
    lines.append("# REX fidelity evaluation")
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
    lines.append("## Aggregate fidelity metrics")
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
    lines.append("")
    lines.append("## Held-out corpus cases")
    lines.append("")
    header = (
        "| Case | Lang | Format | Opt | Found | Decomp | Args | Type | "
        "Lift | Unsup | Goto | Unstr | Dup | Verify | Queries | Crosscheck |"
    )
    lines.append(header)
    lines.append("|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for case in summary["cases"]:
        m = case["metrics"]
        lines.append(
            "| {id} | {lang} | {fmt} | {opt} | {found}/{exp} | {dec} | {args:.2f} | "
            "{typ:.2f} | {lift:.2f} | {unsup:.2f} | {goto:.2f} | {unstr:.2f} | "
            "{dup:.2f} | {ver:.2f} | {queries:.2f} | {cross:.2f} |".format(
                id=case["id"], lang=case["language"], fmt=case["format"],
                opt=case["optimization"], found=case["targets_found"],
                exp=case["targets_expected"], dec=case["targets_decompiled"],
                args=m["argument_completeness"], typ=m["type_coverage"],
                lift=m["lift_coverage"], unsup=m["unsupported_rate"],
                goto=m["goto_rate"], unstr=m["unstructured_rate"],
                dup=m["duplication_rate"], ver=m["verification_failure_rate"],
                queries=m["format_query_success_rate"],
                cross=m["crosscheck_consistency"],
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
    try:
        specs, skipped = case_specs(args.quick)
        if not specs:
            print("no usable compilers found for fidelity corpus", file=sys.stderr)
            return 2
        versions = tool_versions(specs, harness)
        with tempfile.TemporaryDirectory(prefix="rex-fidelity-") as td:
            root = pathlib.Path(td)
            cache = root / "cache"
            cache.mkdir()
            harness.env["REX_CACHE_DIR"] = str(cache)
            harness.env["REX_PROJECT_DIR"] = str(root / "project")
            harness.env["TMPDIR"] = str(root)
            cases, build_skipped = build_corpus(root, specs, harness)
            skipped.extend(build_skipped)
            if not cases:
                print("all fidelity corpus fixtures failed to build", file=sys.stderr)
                return 2
            results = []
            for case in cases:
                results.append(evaluate_case(case, harness, args.runs))
        cases_summary = [summarize_case(r) for r in results]
        agg = aggregate(results, args.runs)
        gates = evaluate_gates(agg["metrics"], agg["counts"], thresholds)
        summary = {
            "schema_version": SCHEMA_VERSION,
            "mode": "quick" if args.quick else "full",
            "runs": args.runs,
            "tools": versions,
            "skipped": sorted(skipped, key=lambda s: s["id"]),
            "cases": sorted(cases_summary, key=lambda c: c["id"]),
            "metrics": agg["metrics"],
            "counts": agg["counts"],
            "per_format_query_success": agg["per_format_query_success"],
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
        print(f"fidelity evaluation failed: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
