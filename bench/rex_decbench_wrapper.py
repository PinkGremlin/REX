#!/usr/bin/env python3
"""Convert REX JSON decompilation into DecBench-compatible C results.

Two entry points are provided:

* ``python3 bench/decbench.py kit KIT_DIR`` walks a DecBench eval kit's
  ``functions.json`` (mutated x86-64 ELF targets only), decompiles every
  requested address through one persistent ``rex mcp`` process per binary,
  and writes ``results/*.c`` plus ``results/results.json`` in the format
  described by the kit's ``results/README.md``.
* The module can be imported by a DecBench pipeline backend to obtain the
  same structured functions plus wall-clock and peak-RSS measurements.

The wrapper only drives REX's existing JSON interface and translates its
pseudocode/statements into C function definitions; it contains no
benchmark-specific analysis or target knowledge.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REX = ROOT / "build" / "rex"

PREAMBLE = """typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;
typedef unsigned __int128 u128;
typedef signed char i8;
typedef signed short i16;
typedef signed int i32;
typedef signed long i64;
typedef signed __int128 i128;
"""

REX_TYPE_MAP = {
    "u8": "unsigned char",
    "u16": "unsigned short",
    "u32": "unsigned int",
    "u64": "unsigned long long",
    "u128": "unsigned __int128",
    "i8": "signed char",
    "i16": "short",
    "i32": "int",
    "i64": "long long",
    "i128": "__int128",
}
REX_TYPE_RE = re.compile(r"\b(" + "|".join(REX_TYPE_MAP) + r")\b")


def map_rex_types(text: str) -> str:
    """Render REX's pseudo-width type names as standard C types."""
    return REX_TYPE_RE.sub(lambda m: REX_TYPE_MAP[m.group(1)], text)


C_KEYWORDS = {
    "auto", "break", "case", "char", "const", "continue", "default", "do",
    "double", "else", "enum", "extern", "float", "for", "goto", "if",
    "inline", "int", "long", "register", "restrict", "return", "short",
    "signed", "sizeof", "static", "struct", "switch", "typedef", "union",
    "unsigned", "void", "volatile", "while", "_Bool", "_Complex",
    "_Imaginary",
}


class RexSession:
    def __init__(self, rex_bin: Path, cache_dir: str | None = None) -> None:
        self.rex_bin = str(rex_bin)
        env = os.environ.copy()
        if cache_dir is not None:
            env["REX_CACHE_DIR"] = cache_dir
        self.proc = subprocess.Popen(
            [self.rex_bin, "mcp"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
            env=env,
        )
        self._id = 0
        init = self._request(
            "initialize",
            {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "rex-decbench-wrapper", "version": "1"},
            },
        )
        if not init:
            raise RuntimeError("REX MCP initialize failed")
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _send(self, obj: dict) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(obj) + "\n")
        self.proc.stdin.flush()

    def _request(self, method: str, params: dict):
        self._id += 1
        rid = self._id
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        assert self.proc.stdout is not None
        for _ in range(64):
            line = self.proc.stdout.readline()
            if not line:
                return None
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if msg.get("id") == rid:
                if "error" in msg:
                    return None
                return msg.get("result")
        return None

    def call(self, tool: str, arguments: dict):
        res = self._request("tools/call", {"name": tool, "arguments": arguments})
        if not isinstance(res, dict):
            return None
        structured = res.get("structuredContent")
        if isinstance(structured, dict):
            return structured
        content = res.get("content")
        if isinstance(content, list) and content and isinstance(content[0], dict):
            text = content[0].get("text")
            if isinstance(text, str):
                try:
                    return json.loads(text)
                except ValueError:
                    return None
        return None

    def peak_rss_kb(self) -> int:
        try:
            for line in Path(f"/proc/{self.proc.pid}/status").read_text().splitlines():
                if line.startswith("VmHWM:"):
                    return int(line.split()[1])
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
        except OSError:
            return 0
        return 0

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=2)


def is_x86_64_elf(path: Path) -> bool:
    try:
        head = path.read_bytes()[:64]
    except OSError:
        return False
    if len(head) < 20 or head[:4] != b"\x7fELF":
        return False
    if head[4] != 2 or head[5] != 1:
        return False
    machine = struct.unpack_from("<H", head, 18)[0]
    return machine == 62


def _signature_name(signature: str) -> tuple[str, int, int] | None:
    m = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(", signature)
    if not m:
        return None
    return m.group(1), m.start(1), m.end(1)


def convert_decompile(result: dict, addr: int) -> tuple[str, str, list[dict]] | None:
    """Return (identifier, definition_text, lines) from a REX decompile object."""
    lines = result.get("lines")
    sig = result.get("signature")
    if not isinstance(lines, list) or not isinstance(sig, str) or not sig.strip():
        return None
    fallback = f"sub_{addr:x}"
    parsed = _signature_name(sig)
    if parsed:
        name = parsed[0]
        if name in C_KEYWORDS:
            name = fallback
    else:
        name = fallback
        sig = f"u64 {name}(void)"
    if name != fallback and not name.startswith("sub_"):
        # Keep the decompiler's chosen symbol name; it is unique in stripped
        # binaries and lets intra-binary calls remain linked.
        pass
    body = []
    for row in lines:
        text = row.get("text", "") if isinstance(row, dict) else ""
        if not isinstance(text, str):
            continue
        body.append(text)
    # Reject only REX's explicit unresolved-expression placeholder, not valid
    # C conditional operators.
    if any(re.search(r"(?:^|[=(,]\s*)\?(?:\s*[;,)]|$)", line) for line in body):
        return None
    sig = map_rex_types(sig)
    body = [map_rex_types(line) for line in body]
    defn = sig.rstrip() + "\n{\n"
    for line in body:
        defn += line + "\n"
    defn += "}\n"
    return name, defn, lines


def convert_variables(result: dict) -> list[dict]:
    """Return structured variable metadata compatible with DecBench backends.

    REX exposes parameters and materialized stack locals with explicit native
    argument indices and stack offsets. This keeps type matching anchored to
    recovered evidence instead of re-parsing C declarations from text.
    """
    raw = result.get("variables")
    if not isinstance(raw, list):
        return []
    out: list[dict] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        typ = item.get("type")
        if not isinstance(name, str) or not isinstance(typ, str):
            continue
        kind_raw = item.get("kind")
        kind = "arg" if kind_raw == "param" else "stack"
        entry: dict = {
            "name": name,
            "type": map_rex_types(typ),
            "kind": kind,
        }
        arg_index = item.get("arg_index")
        if isinstance(arg_index, int):
            entry["arg_index"] = arg_index
        stack_offset = item.get("stack_offset")
        if isinstance(stack_offset, int):
            entry["stack_offset"] = stack_offset
        size = item.get("size")
        if isinstance(size, int) and size > 0:
            entry["size"] = size
        out.append(entry)
    return out


def decompile_binary(
    rex_bin: Path,
    binary_path: Path,
    addresses: list[int],
    cache_dir: str | None = None,
    line_limit: int = 8192,
) -> tuple[dict[int, dict], dict]:
    """Decompile requested addresses with one persistent REX MCP process."""
    t0 = time.perf_counter()
    stats = {
        "binary": binary_path.name,
        "requested": len(addresses),
        "decompiled": 0,
        "failed": 0,
        "wall_ms": 0.0,
        "peak_rss_kb": 0,
    }
    results: dict[int, dict] = {}
    sess = None
    try:
        sess = RexSession(rex_bin, cache_dir=cache_dir)
        for addr in sorted(addresses):
            merged = None
            line_start = 0
            for _page in range(8):
                obj = sess.call(
                    "decompile",
                    {
                        "path": str(binary_path),
                        "va": hex(addr),
                        "line_start": line_start,
                        "line_limit": line_limit,
                    },
                )
                if not isinstance(obj, dict) or obj.get("failed"):
                    break
                if merged is None:
                    merged = dict(obj)
                    merged["lines"] = list(obj.get("lines") or [])
                else:
                    merged["lines"].extend(obj.get("lines") or [])
                    merged.update({k: v for k, v in obj.items() if k != "lines"})
                nxt = obj.get("next_line")
                if not obj.get("truncated") or not isinstance(nxt, int) or nxt <= line_start:
                    merged["truncated"] = False
                    break
                line_start = nxt
            if merged is not None:
                results[addr] = merged
                stats["decompiled"] += 1
            else:
                stats["failed"] += 1
        stats["peak_rss_kb"] = sess.peak_rss_kb() if sess else 0
    except Exception as exc:  # noqa: BLE001
        stats["error"] = str(exc)
    finally:
        if sess is not None:
            sess.close()
    stats["wall_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
    return results, stats


def _write_binary_c(
    binary_name: str,
    results: dict[int, dict],
) -> tuple[str | None, dict[str, str], dict]:
    funcs: list[tuple[str, str]] = []
    ident_addr: dict[str, str] = {}
    used: set[str] = set()
    failed = 0
    for addr in sorted(results):
        conv = convert_decompile(results[addr], addr)
        if conv is None:
            failed += 1
            continue
        name, defn, _lines = conv
        if name in used:
            name = f"sub_{addr:x}"
            parsed = _signature_name(results[addr].get("signature", ""))
            if parsed and not (name in used):
                sig = results[addr]["signature"]
                _, s, e = parsed
                new_sig = sig[:s] + name + sig[e:]
                body = "\n".join(
                    row.get("text", "")
                    for row in results[addr].get("lines", [])
                    if isinstance(row, dict)
                )
                defn = new_sig.rstrip() + "\n{\n" + body + "\n}\n"
        if name in used:
            continue
        used.add(name)
        funcs.append((name, defn))
        ident_addr[name] = hex(addr)
    if not funcs:
        return None, {}, {"converted": 0, "conversion_failed": failed}
    text = [PREAMBLE]
    # Prototypes keep intra-file calls well-formed for the uniform fixup.
    for name, defn in funcs:
        sig_line = defn.split("\n", 1)[0]
        text.append(sig_line + ";\n")
    text.append("\n")
    for _name, defn in funcs:
        text.append(defn)
        text.append("\n")
    return "".join(text), ident_addr, {
        "converted": len(funcs),
        "conversion_failed": failed,
    }


def run_kit(kit_dir: Path, rex_bin: Path, stats_path: Path | None = None) -> int:
    kit_dir = kit_dir.resolve()
    functions = json.loads((kit_dir / "functions.json").read_text())
    public = functions.get("public") or {}
    results_dir = kit_dir / "results"
    results_dir.mkdir(exist_ok=True)
    submission: dict = {
        "decompiler": {"name": "rex", "version": "0.2.0"},
        "results": {},
    }
    all_stats = []
    cache_root = tempfile.mkdtemp(prefix="rex-decbench-cache-", dir="/tmp")
    for bin_name in sorted(public):
        addrs_raw = public[bin_name]
        addrs = [int(a, 16) if isinstance(a, str) else int(a) for a in addrs_raw]
        binary = kit_dir / "binaries" / bin_name
        if not binary.exists() or not is_x86_64_elf(binary):
            all_stats.append(
                {
                    "binary": bin_name,
                    "requested": len(addrs),
                    "decompiled": 0,
                    "failed": len(addrs),
                    "skipped": "unsupported_format",
                }
            )
            continue
        results, st = decompile_binary(
            rex_bin,
            binary,
            addrs,
            cache_dir=os.path.join(cache_root, bin_name.replace(".", "_")),
        )
        c_text, func_map, conv_stats = _write_binary_c(bin_name, results)
        st.update(conv_stats)
        all_stats.append(st)
        if c_text is None or not func_map:
            continue
        c_name = Path(bin_name).stem + ".c"
        (results_dir / c_name).write_text(c_text)
        submission["results"][c_name] = {
            "binary": bin_name,
            "functions": func_map,
        }
        print(
            f"{bin_name}: {len(addrs)} requested, {st.get('converted', 0)} emitted, "
            f"{st['wall_ms']:.1f} ms, {st['peak_rss_kb']} KiB peak",
            file=sys.stderr,
        )
    (results_dir / "results.json").write_text(json.dumps(submission, indent=2) + "\n")
    if stats_path is not None:
        stats_path.write_text(json.dumps(all_stats, indent=2) + "\n")
    total_req = sum(s.get("requested", 0) for s in all_stats)
    total_dec = sum(s.get("converted", 0) for s in all_stats if "converted" in s)
    total_ms = sum(s.get("wall_ms", 0.0) for s in all_stats)
    peak = max((s.get("peak_rss_kb", 0) for s in all_stats), default=0)
    print(
        f"total: {total_req} requested, {total_dec} emitted, "
        f"{total_ms:.1f} ms wall sum, {peak} KiB max peak RSS",
        file=sys.stderr,
    )
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    kit = sub.add_parser("kit", help="produce DecBench eval-kit results")
    kit.add_argument("kit_dir", type=Path)
    kit.add_argument("--rex", type=Path, default=DEFAULT_REX)
    kit.add_argument("--stats", type=Path, default=None)
    args = ap.parse_args()
    if args.cmd == "kit":
        return run_kit(args.kit_dir, args.rex, args.stats)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
