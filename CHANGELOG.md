# Changelog

## 1.0.0 - 2026-12-27

- Clean-room Drain fixed-depth parse-tree log template miner (`faultline templates`) with variable masking (`<TS>`, `<UUID>`, `<HEX>`, `<IP>`, `<DUR>`, `<NUM>`, normalized URL paths) and p50/p95 latency tracking.
- First-domino causal incident localizer (`faultline trace`) with CUSUM/z-score error changepoint detection, cross-service and `trace_id` propagation grouping, cascade retry collapse, and OpenTelemetry (`OTLP` JSON) deepest failing leaf-span localization.
- Pass-vs-fail structural log differ (`faultline diff`) isolating the last reached common milestone, new failing templates, missing milestones, and volume/p95 latency regressions.
- Offline HTTP Archive (`.har`) waterfall analyzer (`faultline har`) detecting 4xx/5xx/aborted requests, CORS preflight mismatches, N+1 bursts, tail latency bottlenecks, uncompressed payloads, and exposed secret headers with `--redact`.
- Polyglot log normalizer stripping ANSI CSI escapes, parsing JSONL, logfmt, Docker/k8s prefixes, coalescing multi-line stack traces, and deduplicating identical Go goroutine dumps.
- Stdio JSON-RPC 2.0 MCP server (`faultline mcp`), SARIF 2.1.0 output, 18 built-in self-tests, and 20,000-line benchmark suite.
