#!/usr/bin/env python3
"""Compare REX with installed binutils/LLVM tools on a read-only ELF corpus."""
import argparse
import json
import math
import os
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent
REX = ROOT / "build/rex"
RESULTS = ROOT / "bench/results"
TARGETS = [Path("/usr/bin/ls"), Path("/usr/bin/perf"), Path("/usr/lib/libLLVM.so.23.1")]


def command_version(argv):
    try:
        text = subprocess.check_output(argv, stderr=subprocess.STDOUT, text=True, timeout=2)
        return text.splitlines()[0].strip()
    except Exception:
        return None


def stream_command(argv, runs, warmup=1):
    """Run a command, consuming stdout in chunks as a real client would."""
    def once():
        start = time.perf_counter_ns()
        child = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        lines = 0
        while True:
            chunk = os.read(child.stdout.fileno(), 1 << 18)
            if not chunk:
                break
            lines += chunk.count(b"\n")
        child.stdout.close()
        status = child.wait()
        elapsed = (time.perf_counter_ns() - start) / 1e6
        if status != 0:
            raise RuntimeError(f"{' '.join(map(str, argv))} exited {status}")
        return elapsed, lines

    for _ in range(warmup):
        once()
    samples = [once() for _ in range(runs)]
    return summarize([x[0] for x in samples], samples[-1][1])


def command_many(argv, runs, warmup=2):
    def once():
        start = time.perf_counter_ns()
        subprocess.run(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        return (time.perf_counter_ns() - start) / 1e6

    for _ in range(warmup):
        once()
    return summarize([once() for _ in range(runs)])


def summarize(samples, lines=None):
    ordered = sorted(samples)
    result = {
        "median_ms": round(statistics.median(samples), 4),
        "min_ms": round(ordered[0], 4),
        "p95_ms": round(ordered[max(0, math.ceil(len(ordered) * 0.95) - 1)], 4),
        "n": len(samples),
    }
    if lines is not None:
        result["lines"] = lines
    return result


class McpSession:
    def __init__(self, binary=REX):
        self.start = time.perf_counter_ns()
        self.child = subprocess.Popen([str(binary), "mcp"], stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      text=True, bufsize=1)
        self.next_id = 1
        self.send({"jsonrpc": "2.0", "id": self.next_id, "method": "server/discover",
                   "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                                        "io.modelcontextprotocol/clientCapabilities": {}}}})
        reply = self.receive()
        if "result" not in reply:
            raise RuntimeError(f"MCP discovery failed: {reply}")
        self.startup_ms = (time.perf_counter_ns() - self.start) / 1e6

    def send(self, msg):
        self.child.stdin.write(json.dumps(msg, separators=(",", ":")) + "\n")
        self.child.stdin.flush()

    def receive(self):
        line = self.child.stdout.readline()
        if not line:
            err = self.child.stderr.read()
            raise RuntimeError(f"MCP closed: {err}")
        return json.loads(line)

    def call(self, name, arguments):
        self.next_id += 1
        ident = self.next_id
        self.send({"jsonrpc": "2.0", "id": ident, "method": "tools/call",
                   "params": {"name": name, "arguments": arguments,
                              "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                                        "io.modelcontextprotocol/clientCapabilities": {}}}})
        reply = self.receive()
        if reply.get("id") != ident:
            raise RuntimeError(f"unexpected MCP response id {reply.get('id')} != {ident}")
        result = reply["result"]
        if result.get("isError"):
            raise RuntimeError(f"{name} failed: {result['content']}")
        return result["structuredContent"]

    def traverse(self, target, view, limit=4096):
        total = 0.0
        items = 0
        pages = 0
        cursor = None
        reasons = []
        while True:
            args = {"path": str(target), "view": view, "limit": limit}
            if cursor:
                args["cursor"] = cursor
            began = time.perf_counter_ns()
            page = self.call("browse_elf", args)
            total += (time.perf_counter_ns() - began) / 1e6
            items += len(page["items"])
            pages += 1
            reasons.append(page["stop_reason"])
            cursor = page.get("next_cursor")
            if not cursor:
                break
            if pages > 100000:
                raise RuntimeError("traversal did not terminate")
        return {"query_ms": total, "items": items, "pages": pages,
                "stop_reasons": sorted(set(reasons)), "last_stop": reasons[-1]}

    def close(self):
        self.child.stdin.close()
        try:
            self.child.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.child.kill()
            self.child.wait()
        err = self.child.stderr.read()
        self.child.stderr.close()
        if self.child.returncode != 0:
            raise RuntimeError(f"mcp exit {self.child.returncode}: {err}")


def rex_traversal(target, view, runs, warmup=1, limit=4096):
    samples = []
    last = None
    for i in range(warmup + runs):
        session = McpSession()
        result = session.traverse(target, view, limit)
        session.close()
        elapsed = session.startup_ms + result["query_ms"]
        if i >= warmup:
            samples.append(elapsed)
        last = result
    out = summarize(samples)
    out.update(items=last["items"], pages=last["pages"], last_stop=last["last_stop"])
    return out


def first_answer_bench(report):
    report["first_answer_ms"] = {}
    for target in (Path("/usr/bin/perf"), Path("/usr/bin/bash")):
        if not target.exists():
            continue
        key = target.name
        section = {}
        section["inspect"] = {
            "rex": command_many([str(REX), "inspect", str(target)], 12),
            "readelf": command_many(["readelf", "-h", str(target)], 12),
            "llvm-readelf": command_many(["llvm-readelf", "-h", str(target)], 12),
        }
        report["first_answer_ms"][key] = section
    # Disassemble the entry block; objdump receives the exact byte range REX consumed.
    bench_target = Path("/usr/bin/perf")
    info = json.loads(subprocess.check_output([str(REX), "inspect", str(bench_target)], text=True))
    listing = json.loads(subprocess.check_output(
        [str(REX), "disasm", str(bench_target), "--va", info["entry_va"], "--count", "128"], text=True))
    begin, end = info["entry_va"], listing["next_va"]
    report["disasm_range"] = {"begin": begin, "end": end, "instructions": len(listing["instructions"])}
    report["first_answer_ms"]["entry_disasm"] = {
        "rex_128": command_many([str(REX), "disasm", str(bench_target), "--va", begin, "--count", "128"], 12),
        "objdump": command_many(["objdump", "-d", f"--start-address={begin}", f"--stop-address={end}", str(bench_target)], 6, 1),
        "llvm-objdump": command_many(["llvm-objdump", "-d", f"--start-address={begin}", f"--stop-address={end}", str(bench_target)], 6, 1),
    }
    # A page is useful before a whole table has been formatted, so show that comparison explicitly.
    report["first_page_vs_full_table_ms"] = {}
    for target in (Path("/usr/bin/perf"),):
        report["first_page_vs_full_table_ms"][target.name] = {
            "rex_sections_16": command_many([str(REX), "sections", str(target), "--limit", "16"], 10),
            "readelf_sections_full": command_many(["readelf", "-SW", str(target)], 10),
            "rex_symbols_16": command_many([str(REX), "symbols", str(target), "--limit", "16"], 10),
            "readelf_symbols_full": command_many(["readelf", "-sW", str(target)], 5),
        }


def full_workloads(report, runs):
    report["full_traversal"] = {}
    for target in TARGETS:
        if not target.exists():
            continue
        key = f"{target.name} ({target.stat().st_size} bytes)"
        entry = {}
        entry["sections"] = {
            "rex": rex_traversal(target, "sections", runs),
            "readelf": stream_command(["readelf", "-SW", str(target)], runs),
            "llvm-readelf": stream_command(["llvm-readelf", "-SW", str(target)], runs),
        }
        entry["symbols"] = {
            "rex": rex_traversal(target, "symbols", runs),
            "readelf": stream_command(["readelf", "-sW", str(target)], runs),
            "llvm-readelf": stream_command(["llvm-readelf", "-sW", str(target)], runs),
        }
        entry["functions"] = {"rex": rex_traversal(target, "functions", runs)}
        entry["imports"] = {"rex": rex_traversal(target, "imports", runs)}
        if shutil.which("nm"):
            entry["imports"]["nm"] = stream_command(["nm", "-D", "--undefined-only", str(target)], runs)
            entry["functions"]["nm_defined"] = stream_command(["nm", "-an", "--defined-only", str(target)], runs)
        entry["strings"] = {
            "rex": rex_traversal(target, "strings", runs),
            "strings": stream_command(["strings", "-a", "-n", "4", str(target)], runs),
            "llvm-strings": stream_command(["llvm-strings", "-a", "-n", "4", str(target)], runs),
        }
        report["full_traversal"][key] = entry


def render_markdown(report):
    out = ["# REX benchmark", ""]
    out.append(f"- CPU: {report['cpu']}")
    out.append(f"- Kernel: {report['kernel']}")
    out.append(f"- Git: {report['git']}")
    out.append(f"- Blood: {report['blood_version']}")
    out.append("- Method: OS page cache warm; wall time includes process spawn, protocol/output transfer, and client parsing. "
               "Traditional tools stream stdout through a pipe and count lines; REX drives MCP pages and parses each JSON response. "
               "Timing samples are in `bench/results/report.json`.")
    out.append("- First-page vs full-table rows are not equivalent work: they show how long a caller waits for its first answer.")
    out.append("")
    out.append("## First answer (milliseconds, median / p95)")
    out.append("")
    out.append("| Workload | REX | GNU binutils | LLVM |")
    out.append("|---|---:|---:|---:|")
    def cell(entry):
        return "n/a" if entry is None else f"{entry['median_ms']:.3f} / {entry['p95_ms']:.3f}"
    for target, workloads in report["first_answer_ms"].items():
        if target == "entry_disasm":
            continue
        for name, timings in workloads.items():
            rex = timings.get("rex") or timings.get("rex_128")
            gnu = timings.get("readelf") or timings.get("objdump")
            llvm = timings.get("llvm-readelf") or timings.get("llvm-objdump")
            out.append(f"| {target} {name} | {cell(rex)} | {cell(gnu)} | {cell(llvm)} |")
    if "entry_disasm" in report["first_answer_ms"]:
        timings = report["first_answer_ms"]["entry_disasm"]
        rng = report.get("disasm_range", {})
        label = f"entry disasm 128 insns ({rng.get('begin')}..{rng.get('end')})"
        out.append(f"| {label} | {cell(timings['rex_128'])} | {cell(timings['objdump'])} | {cell(timings['llvm-objdump'])} |")
    out.append("")
    out.append("### First page vs traditional full-table output (milliseconds)")
    out.append("")
    out.append("| Workload | Median / p95 |")
    out.append("|---|---:|")
    for target, workloads in report.get("first_page_vs_full_table_ms", {}).items():
        for name, entry in workloads.items():
            out.append(f"| {target} {name} | {entry['median_ms']:.3f} / {entry['p95_ms']:.3f} |")
    out.append("")
    out.append("## Whole traversal (milliseconds, median / p95; n samples)")
    out.append("")
    out.append("| Target | View | REX | GNU | LLVM | REX items / pages | GNU lines |")
    out.append("|---|---|---:|---:|---:|---:|---:|")
    for target, entry in report["full_traversal"].items():
        for view in ("sections", "symbols", "functions", "imports", "strings"):
            if view not in entry:
                continue
            data = entry[view]
            r = data["rex"]
            g = data.get("readelf") or data.get("strings") or data.get("nm")
            l = data.get("llvm-readelf") or data.get("llvm-strings")
            def fmt(x):
                return "n/a" if x is None else f"{x['median_ms']:.2f} / {x['p95_ms']:.2f} ({x['n']})"
            out.append(f"| {target} | {view} | {fmt(r)} | {fmt(g)} | {fmt(l)} | {r['items']} / {r['pages']} | {g.get('lines', '-') if g else '-'} |")
    out.append("")
    out.append("Notes: REX `symbols` skips the reserved null entry and reports both symtab and dynsym rows; "
               "GNU/LLVM may include additional null entries and different string character sets. "
               "`nm` is shown where available for imports/functions; it is not an exact column-format equivalent.")
    out.append("")
    return "\n".join(out)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--runs", type=int, default=3, help="samples for whole-file workloads")
    parser.add_argument("--skip-first", action="store_true")
    args = parser.parse_args()
    if not REX.exists():
        sys.exit(f"missing {REX}; build with blood build --release -o build/rex")
    RESULTS.mkdir(parents=True, exist_ok=True)
    cpu = platform.processor() or "unknown"
    for line in subprocess.check_output(["lscpu"], text=True).splitlines():
        if line.startswith("Model name:"):
            cpu = line.split(":", 1)[1].strip()
            break
    report = {
        "cpu": cpu,
        "kernel": platform.release(),
        "git": command_version(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"]) or "uncommitted",
        "blood_version": command_version(["blood", "--version"]) or "unknown",
        "tools": {
            "readelf": command_version(["readelf", "--version"]),
            "llvm-readelf": command_version(["llvm-readelf", "--version"]),
            "objdump": command_version(["objdump", "--version"]),
            "llvm-objdump": command_version(["llvm-objdump", "--version"]),
            "strings": command_version(["strings", "--version"]),
            "llvm-strings": command_version(["llvm-strings", "--version"]),
        },
    }
    if not args.skip_first:
        first_answer_bench(report)
    full_workloads(report, args.runs)
    (RESULTS / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    (RESULTS / "report.md").write_text(render_markdown(report) + "\n")
    print(render_markdown(report))


if __name__ == "__main__":
    main()
