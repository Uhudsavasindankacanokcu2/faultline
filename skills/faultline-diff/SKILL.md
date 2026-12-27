---
name: faultline-diff
description: Structurally diff a passing log against a failing log using shared Drain templates to find the last reached milestone, new failure templates, missing checkpoints, and p95 latency regressions.
---

# faultline-diff

Standard `diff -u` fails on logs because timestamps, UUIDs, IPs, and request IDs change on every run. Run:

```bash
faultline diff <passing.log> <failing.log> --redact --format md
```

Or invoke the MCP tool `faultline_diff` with `pass_path` and `fail_path`. Inspect:

1. **Last reached milestone**: the final template present in both runs right before divergence.
2. **New in failing run**: error and fatal templates absent from the passing baseline.
3. **Missing milestones**: expected lifecycle steps never executed in the failing run.
4. **Volume and latency regressions**: shared templates with >= 3x frequency jump or >= 2.5x p95 latency spike.
