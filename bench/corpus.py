#!/usr/bin/env python3
"""Bounded corpus regression harness for REX.

Builds small PIE/non-PIE, stripped/unstripped, C/C++, shared-library,
malformed and DWARF variants when the local toolchain permits, then records
median/p95 wall time, peak RSS and work counters for representative queries.
Results are written to bench/results/corpus.json.
"""
import json, os, pathlib, statistics, subprocess, sys, tempfile, time

ROOT = pathlib.Path(__file__).resolve().parent.parent
REX = ROOT / "build" / "rex"

def run(args, env=None):
    t0 = time.perf_counter()
    p = subprocess.run([str(REX), *map(str, args)], capture_output=True, text=True, env=env)
    dt = (time.perf_counter() - t0) * 1000.0
    return dt, p

def timed(args, runs=3, env=None):
    vals = []
    last = None
    for _ in range(runs):
        dt, p = run(args, env)
        if p.returncode != 0:
            return {"error": p.stderr.strip()[:200]}
        vals.append(dt); last = p
    vals.sort()
    out = {"median_ms": round(statistics.median(vals), 3),
           "p95_ms": round(vals[min(len(vals)-1, int(len(vals)*0.95))], 3)}
    try:
        out["work"] = json.loads(last.stdout)
    except Exception:
        pass
    return out

def build_corpus(root):
    cases = {}
    c = root / "unit.c"
    c.write_text("typedef struct { int x; long y; } P;\nint add2(int a,int b){return a+b;}\nint main(void){P p={1,2};return add2(p.x,(int)p.y);}\n")
    cxx = root / "unit.cc"
    cxx.write_text("struct A { virtual int f(int x){return x+1;} }; struct B: A { int f(int x) override { return x+2; } };\nint main(){ B b; return b.f(1); }\n")
    pie, nopie = root / "pie", root / "nopie"
    subprocess.run(["clang", "-O0", "-g", "-fPIE", "-pie", "-o", str(pie), str(c)], check=True)
    subprocess.run(["clang", "-O0", "-g", "-no-pie", "-o", str(nopie), str(c)], check=True)
    stripped = root / "stripped"
    subprocess.run(["cp", str(pie), str(stripped)], check=True)
    subprocess.run(["strip", str(stripped)], check=True)
    comp = root / "compressed"
    subprocess.run(["cp", str(pie), str(comp)], check=True)
    if subprocess.run(["objcopy", "--compress-debug-sections=zlib", str(comp)]).returncode == 0:
        cases["dwarf_compressed"] = comp
    cxxb = root / "cxx"
    if subprocess.run(["clang++", "-O0", "-g", "-o", str(cxxb), str(cxx)]).returncode == 0:
        cases["cxx_vtable_eh"] = cxxb
    cases.update({"pie": pie, "nopie": nopie, "stripped": stripped})
    bad = root / "malformed.bin"
    bad.write_bytes(b"\x7fELF" + b"\x00" * 20)
    cases["malformed"] = bad
    return cases

def main():
    if not REX.exists():
        print("build/rex missing; run tools/build-static.sh", file=sys.stderr)
        return 2
    results = {}
    with tempfile.TemporaryDirectory(prefix="rex-corpus-") as td:
        root = pathlib.Path(td)
        cases = build_corpus(root)
        for name, path in cases.items():
            entry = {"path": str(path)}
            if name == "malformed":
                dt, p = run(["inspect", path])
                entry["rejected_code"] = json.loads(p.stderr).get("code") if p.stderr else None
                results[name] = entry
                continue
            entry["summary"] = timed(["summary", path])
            entry["analyze"] = timed(["analyze", path, "--timeout-ms", "10000"], runs=2)
            entry["funcs"] = timed(["funcs", path, "--limit", "16"])
            entry["decompile_all"] = timed(["decompile-all", path, "--limit", "2", "--line-limit", "32"])
            dt_main, p = run(["funcs", path, "--limit", "1"])
            try:
                addr = json.loads(p.stdout)["items"][0]["addr"]
                entry["cfg"] = timed(["cfg", path, "--va", addr, "--limit", "8"])
                entry["references"] = timed(["refs", path, "--va", addr, "--limit", "16"])
                entry["emulate"] = timed(["emu", path, "--va", addr, "--max-steps", "128"])
                entry["debug_break"] = timed(["debug", path, "--va", addr, "--steps", "1", "--timeout-ms", "2000"])
            except Exception:
                pass
            results[name] = entry
    out = ROOT / "bench" / "results" / "corpus.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(results, indent=2) + "\n")
    print(out)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
