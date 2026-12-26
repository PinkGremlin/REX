## Summary

What problem does this change solve, and why?

## Type of change

- [ ] Bug fix
- [ ] New feature
- [ ] Wire format, result schema, or error-code change
- [ ] Documentation, CI, benchmark, or build change

## Verification

- [ ] `blood check`
- [ ] `blood lint`
- [ ] `tools/build-static.sh`
- [ ] `blood test --engine native`
- [ ] Relevant benchmark or `perf` run, with before/after numbers

## Checklist

- [ ] Tests cover the new behavior and failure paths.
- [ ] CLI and MCP results remain in parity.
- [ ] Inputs, scan budgets, allocations, and output sizes remain bounded.
- [ ] Provenance, uncertainty, and incomplete-result reasons are preserved.
- [ ] README, CHANGELOG.md, or schema documentation updated when behavior changes.
- [ ] No secrets, local paths, generated artifacts, or ignored files included.
- [ ] Security implications considered; vulnerability details were not placed in this public PR.
