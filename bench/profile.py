#!/usr/bin/env python3
"""Drive full REX MCP traversals under perf record/stat and save hotspots."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BINARY = ROOT / "build/rex-profile"
DEFAULT_TARGET = Path("/usr/lib/libLLVM.so.23.1")


def rpc(ident, method, params):
    return json.dumps({"jsonrpc": "2.0", "id": ident, "method": method, "params": params}) + "\n"


def discover():
    return rpc(1, "server/discover", {
        "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                  "io.modelcontextprotocol/clientCapabilities": {}}})


def browse_call(ident, target, view, cursor, limit):
    args = {"path": str(target), "view": view, "limit": limit}
    if cursor:
        args["cursor"] = cursor
    return rpc(ident, "tools/call", {
        "name": "browse_elf", "arguments": args,
        "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                  "io.modelcontextprotocol/clientCapabilities": {}}})


def drive_mcp(child, target, view, limit):
    child.stdin.write(discover())
    child.stdin.flush()
    hello = json.loads(child.stdout.readline())
    if "result" not in hello:
        raise RuntimeError(f"discovery failed: {hello}")
    ident = 1
    cursor = None
    items = 0
    pages = 0
    while True:
        ident += 1
        child.stdin.write(browse_call(ident, target, view, cursor, limit))
        child.stdin.flush()
        line = child.stdout.readline()
        if not line:
            err = child.stderr.read()
            raise RuntimeError(f"REX exited before replying: {err}")
        reply = json.loads(line)
        result = reply["result"]
        if result.get("isError"):
            raise RuntimeError(f"REX returned error: {result['content']}")
        page = result["structuredContent"]
        items += len(page["items"])
        pages += 1
        cursor = page.get("next_cursor")
        if not cursor:
            break
    child.stdin.close()
    status = child.wait()
    if status != 0:
        raise RuntimeError(f"process exited {status}: {child.stderr.read()}")
    return items, pages


def run_wrapped(argv, target, view, limit, out):
    child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, bufsize=1)
    try:
        items, pages = drive_mcp(child, target, view, limit)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
    return items, pages, out.read_text() if out.exists() else ""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    parser.add_argument("--target", type=Path, default=DEFAULT_TARGET)
    parser.add_argument("--view", action="append", default=None,
                        help="view(s) to traverse; defaults to symbols and strings")
    parser.add_argument("--limit", type=int, default=32)
    parser.add_argument("--out", type=Path, default=ROOT / "bench/results")
    args = parser.parse_args()
    for tool in ("perf",):
        if not shutil.which(tool):
            sys.exit(f"missing {tool}")
    if not args.binary.exists():
        sys.exit(f"missing {args.binary}; build with: blood build --release --symbols -o {args.binary}")
    if not args.target.exists():
        sys.exit(f"missing target {args.target}")
    args.out.mkdir(parents=True, exist_ok=True)
    views = args.view or ["symbols", "strings"]
    for view in views:
        stem = f"perf-{view}-{args.target.name}"
        record_data = args.out / f"{stem}.data"
        record_text = args.out / f"{stem}-record.txt"
        stat_text = args.out / f"{stem}-stat.txt"
        report_text = args.out / f"{stem}-report.txt"

        # perf record wraps the server process so samples belong to REX itself,
        # not to the Python driver that sends the JSON-RPC requests.
        # Stack sampling needs extra privileges on this host; symbol-level
        # sampling with cycles:u still attributes time to REX functions.
        record_cmd = ["perf", "record", "-e", "cycles:u", "-q", "-F", "999",
                      "-o", str(record_data), "--", str(args.binary), "mcp"]
        try:
            items, pages, _ = run_wrapped(record_cmd, args.target, view, args.limit, record_text)
        except Exception as exc:
            print(f"perf record failed for {view}: {exc}", file=sys.stderr)
            raise
        report = subprocess.run(
            ["perf", "report", "--stdio", "--no-children", "--sort", "symbol",
             "--show-nr-samples", "--percent-limit", "0.2", "-i", str(record_data)],
            capture_output=True, text=True)
        report_text.write_text(report.stdout + report.stderr)
        lines = [line for line in report.stdout.splitlines() if line.strip()]
        print(f"\n=== {view}: {items} items, {pages} pages, target {args.target.name} ===")
        print("\n".join(lines[:28]))

        # perf stat adds aggregate counters; its stderr is the human-readable table.
        stat_cmd = ["perf", "stat", "-e", "task-clock,cycles:u,instructions:u,branches:u,branch-misses:u,cache-misses:u",
                    "-o", str(stat_text), "--", str(args.binary), "mcp"]
        items, pages, stat = run_wrapped(stat_cmd, args.target, view, args.limit, stat_text)
        print(stat.strip())


if __name__ == "__main__":
    main()
