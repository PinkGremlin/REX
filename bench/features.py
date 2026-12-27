#!/usr/bin/env python3
"""Benchmark REX first-answer analysis queries and whole-binary operations."""
import argparse
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import tempfile
import time
import json
import zipfile

ROOT = Path(__file__).resolve().parent.parent
REX = ROOT / "build/rex"


def run_once(argv):
    t0 = time.perf_counter_ns()
    p = subprocess.run(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if p.returncode != 0:
        raise RuntimeError(f"failed ({p.returncode}): {' '.join(argv)}")
    return (time.perf_counter_ns() - t0) / 1e6


def bench(name, argv, runs):
    for _ in range(2):
        run_once(argv)
    samples = [run_once(argv) for _ in range(runs)]
    samples.sort()
    return name, statistics.median(samples), samples[0], len(samples)


def make_fixtures(tmp):
    paths = {}
    clang = shutil.which("clang")
    if not clang:
        return paths
    src = Path(tmp) / "fixture.c"
    src.write_text(
        "static inline __attribute__((always_inline)) int add(int a, int b) { return a + b; }\n"
        "__attribute__((noinline)) int caller(int x) { return add(x, 3) * add(x, 4); }\n"
        "__attribute__((noinline)) int work(int n) { int s = 0; for (int i = 0; i < n; ++i) s += i * 3 + 1; return s; }\n"
        "int main(int argc, char **argv) { return caller(argc) + work(argc); }\n"
    )
    binp = Path(tmp) / "fixture"
    subprocess.run([clang, "-O2", "-g", "-o", str(binp), str(src)], check=True)
    paths["fixture"] = binp
    try:
        out = subprocess.check_output(
            [str(REX), "funcs", str(binp), "--name", "work"], text=True
        )
        paths["fixture_work"] = json.loads(out)["items"][0]["addr"]
    except Exception:
        paths["fixture_work"] = "0x1120"
    if Path("/usr/bin/perf").exists():
        try:
            out = subprocess.check_output([str(REX), "funcs", "/usr/bin/perf", "--limit", "1"], text=True)
            # first function may be _init; use a known stable address from perf's entry region
            paths["perf_va"] = "0x10070"
        except Exception:
            paths["perf_va"] = "0x10070"
    # External benchmark corpus target (never REX's own binary).  The generated
    # fixture has enough functions/code to exercise whole-binary discovery.
    big_src = Path(tmp) / "large_fixture.c"
    lines = []
    nfuncs = 1200
    for i in range(nfuncs):
        lines.append(
            f"__attribute__((noinline)) int f{i}(int x) {{ return x * {i + 3} + {i}; }}"
        )
    lines.append("int main(int argc, char **argv) { int s = 0;")
    for i in range(nfuncs):
        lines.append(f"  s += f{i}(argc);")
    lines.append("  return s; }")
    big_src.write_text("\n".join(lines))
    big_bin = Path(tmp) / "large_fixture"
    subprocess.run([clang, "-O0", "-o", str(big_bin), str(big_src)], check=True)
    paths["large_external"] = big_bin
    macho = Path(tmp) / "fixture.macho.o"
    cross = subprocess.run(
        [clang, "-target", "x86_64-apple-macos11", "-O2", "-c",
         str(src), "-o", str(macho)],
        capture_output=True,
    )
    if cross.returncode == 0:
        paths["macho"] = macho
    apk = Path(tmp) / "fixture.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("AndroidManifest.xml", "<manifest package='example.fixture'/>")
        archive.writestr("resources.arsc", b"")
        for i in range(2048):
            archive.writestr(f"assets/entry-{i}.txt", b"fixture")
    paths["apk"] = apk
    return paths


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=15)
    ap.add_argument("--slow-runs", type=int, default=3)
    args = ap.parse_args()
    if not REX.exists():
        raise SystemExit("build/rex is missing; run tools/build-static.sh first")
    try:
        os.sched_setaffinity(0, {6})
    except Exception:
        pass
    tmp = tempfile.mkdtemp(prefix="rex-features-")
    try:
        fx = make_fixtures(tmp)
        perf = Path("/usr/bin/perf")
        llvm = Path("/usr/lib/libLLVM.so.23.1")
        rows = []
        def add(name, args, runs=args.runs):
            rows.append(bench(name, [str(REX)] + args, runs))
        add("inspect perf", ["inspect", str(perf)])
        add("funcs perf 16", ["funcs", str(perf), "--limit", "16"])
        add("funcs libLLVM 16", ["funcs", str(llvm), "--limit", "16"])
        add("func perf", ["func", str(perf), "--va", "0x10070"])
        add("cfg perf", ["cfg", str(perf), "--va", "0x10070"])
        add("callgraph perf", ["callgraph", str(perf), "--va", "0x10070", "--depth", "2", "--limit", "64"])
        add("refs perf", ["refs", str(perf), "--va", "0x10070", "--limit", "16"], max(2, args.runs // 4))
        add("demangle", ["demangle", "_ZNSt6vectorIiSaIiEE9push_backEOi"])
        if "fixture" in fx:
            f = str(fx["fixture"])
            add("analyze fixture", ["analyze", f])
            add("line fixture", ["line", f, "--va", "0x1120"])
            add("dwarf fixture", ["dwarf", f, "--limit", "16"])
            add("decompile fixture", ["decompile", f, "--va", "0x1120"])
            add("decompile fixture page", ["decompile", f, "--va", fx["fixture_work"], "--line-limit", "64"])
            add("decompile fixture resume", ["decompile", f, "--va", fx["fixture_work"], "--line-start", "16", "--line-limit", "64"])
            add("decompile-all fixture", ["decompile-all", f, "--limit", "4", "--line-limit", "32"])
            add("cfg fixture page", ["cfg", f, "--va", fx["fixture_work"], "--limit", "16"])
            add("callers fixture", ["callers", f, "--va", fx["fixture_work"], "--limit", "16"])
            add("inline fixture", ["inline", f, "--va", "0x1120"])
        if "large_external" in fx:
            target = str(fx["large_external"])
            add("analyze external fixture", ["analyze", target], args.slow_runs)
            add("funcs --discover external fixture", ["funcs", target, "--discover", "--limit", "16"], args.slow_runs)
        if "macho" in fx:
            target = str(fx["macho"])
            add("detect Mach-O fixture", ["detect", target])
            add("map Mach-O fixture", ["map", target, "--va", "0x0"])
            add("disasm Mach-O fixture", ["disasm", target, "--va", "0x0", "--count", "16"])
            add("decompile Mach-O fixture", ["decompile", target, "--va", "0x0"])
        if "apk" in fx:
            target = str(fx["apk"])
            add("apk summary fixture", ["apk", target, "--limit", "16"])
            add("zip resume fixture", ["zip", target, "--cursor", "1800", "--limit", "16"])
        print("| Benchmark | Median ms | Min ms | n |")
        print("|---|---:|---:|---:|")
        for name, med, mn, n in rows:
            print(f"| {name} | {med:.2f} | {mn:.2f} | {n} |")
        slow = [name for name, med, _, _ in rows if med >= 150]
        if slow:
            raise SystemExit("150 ms median gate failed: " + ", ".join(slow))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

if __name__ == "__main__":
    main()
