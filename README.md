# REX

REX is a headless binary analysis platform for AI agents. It is being built in
Blood for Linux x86-64 ELF. REX returns the evidence and the agent decides what to
inspect next.

## Status

The first milestone is read-only: inspect ELF metadata, map virtual addresses
to file offsets, and disassemble a bounded range. It will include both the CLI
and MCP from the first working build.

Later milestones add function and cross-reference navigation, decompilation
linked to machine instructions, runtime inspection, and binary comparison with
patches written to a separate copy.

## MCP server

The same REX executable will run as a local MCP server with `rex mcp`. Any
harness that supports MCP over stdio can launch it directly. No adapter,
network port, or separately managed daemon is required.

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
interfaces. The CLI and MCP must return matching evidence for the same query,
and tests will check that parity before the feature is considered complete.

## Development

Use Blood v0.0.23 and Clang 16 or newer. The official Blood release is at
https://github.com/anomalyco/blood/releases/tag/v0.0.23.

Confirm the compiler is available:

    blood --version

## Performance goals

Measure time to the first useful answer separately from whole-binary analysis.
The whole-binary target is under 60 seconds for a defined workload at documented
analysis coverage. No REX benchmarks have been published yet.
