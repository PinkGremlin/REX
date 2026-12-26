# REX

REX is a headless binary analysis platform for AI agents. It is being built in
Blood for Linux x86-64 ELF. REX returns the evidence and the agent decides what to
inspect next.

## Status

`rex inspect` reads the 64-byte header of a local little-endian x86-64 ELF
image and returns JSON. The same query is available over MCP. It does not
execute the file or read its program and section tables.

Address mapping and bounded disassembly are the next parts of the first
milestone.

Later milestones add function and cross-reference navigation, decompilation
linked to machine instructions, runtime inspection, and binary comparison with
patches written to a separate copy.

## MCP server

The same REX executable runs as a local MCP server with `rex mcp`. Any
harness that supports MCP over stdio can launch it directly. No adapter,
network port, or separately managed daemon is required.

After building `build/rex`, register it with OpenCode from the repository root:

```sh
opencode mcp add rex -- ./build/rex mcp
opencode mcp list
```

The command writes to the checkout's ignored `opencode.json`. Once `rex` is
connected, pass an absolute path to a local ELF file to the `inspect` tool.

Example for a harness that uses an `mcpServers` configuration:

```json
{
  "mcpServers": {
    "rex": {
      "command": "/absolute/path/to/rex",
      "args": ["mcp"]
    }
  }
}
```

Each analysis feature is built against one engine and ships through both
interfaces. The CLI and MCP must return matching evidence for the same query.
The integration test checks this for MCP `2025-11-25` and `2026-07-28`.

## Development

Use Blood v0.0.23 and Clang 16 or newer. The official Blood release is at
https://github.com/anomalyco/blood/releases/tag/v0.0.23.

Build and test from the repository root:

```sh
blood pkg lock
mkdir -p build
blood check
blood lint
blood build -o build/rex
./build/rex inspect ./build/rex --json
blood test --engine native
```

The native Blood tests launch `build/rex` to check the CLI and MCP. The
writerless-pipe test uses the system `mkfifo` command.

## Performance goals

Measure time to the first useful answer separately from whole-binary analysis.
The whole-binary target is under 60 seconds for a defined workload at documented
analysis coverage. No REX benchmarks have been published yet.
