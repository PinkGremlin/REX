# Security Policy

## Supported versions

REX is pre-1.0. Security fixes are made on `master` and included in the next
published artifact. There are no long-term supported release branches yet.

## Reporting a vulnerability

Do **not** open a public issue, discussion, or pull request for a suspected
vulnerability. Report it privately through GitHub's Private Vulnerability
Reporting:

https://github.com/PinkGremlin/REX/security/advisories/new

GitHub private vulnerability reporting is enabled for this repository. Its
custom reporting form is defined in `.github/VULNERABILITY_REPORT.yml`. The
report and its discussion remain private until a fix is available and a
coordinated advisory is ready.

Include as much of the following as you can:

- The affected command or MCP tool, and the REX version (`rex --version`) or
  commit.
- The input file or a minimized reproducer, if the issue is in ELF parsing,
  mapping, disassembly, cross-reference scanning, or JSON/MCP handling.
- Build configuration: dynamically linked or static (`file build/rex`), OS,
  libc, and compiler versions.
- Expected behavior, observed behavior, and impact.
- Whether the issue requires a malicious input file, a malicious MCP client,
  or only a normal query.

Do not send secrets, credentials, or third-party sensitive data.

## What is in scope

- Memory safety, crashes, hangs, or unbounded resource use while inspecting an
  untrusted ELF or raw binary.
- Incorrect address mapping, byte provenance, or decode results that could
  mislead analysis.
- JSON or MCP protocol confusion, injection, output-forgery, or path handling
  issues in the CLI and stdio MCP server.
- Build or linking issues that make the static binary unexpectedly execute or
  load untrusted code.

Third-party programs and libraries being analyzed are out of scope. Report
issues in Capstone upstream; REX vendors a pinned Capstone archive and headers
so updates can be tracked here. Issues in Blood or LLVM should be reported to
their respective projects.

## Disclosure

Maintainers will acknowledge a report, reproduce it, and coordinate a fix and
advisory with the reporter. Disclosure timing is agreed with the reporter,
with a preference for publishing an advisory when a fix or mitigation is
available. Credit is given unless the reporter requests otherwise.

## Static binary note

`tools/build-static.sh` produces a statically linked glibc executable. It is
larger than the default build and does not receive glibc security updates
without rebuilding. Release builds are rebuilt from the pinned toolchain and
dependencies in this repository.
