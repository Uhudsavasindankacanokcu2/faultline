---
name: faultline
description: Mine Drain log templates, isolate first-domino root causes across multi-service logs and OpenTelemetry (OTLP) traces, deduplicate goroutine dumps, and audit offline .har captures with secret redaction.
---

# faultline

Use `faultline` before reading huge raw log files or `.har` captures:

1. **Pinpoint the first domino:** `faultline trace <incident.log> --redact --budget 1500` (or pipe stdin with `-`). Works on plain text, ANSI CI logs, JSONL, logfmt, Docker/Kubernetes prefixed streams, and OpenTelemetry (`resourceSpans`) JSON.
2. **Compress noisy logs:** `faultline templates <app.log> --top 30 --redact` mines Drain templates with counts and p50/p95 durations.
3. **Audit `.har` waterfalls offline:** `faultline har <capture.har> --redact --format md` flags `HAR-FAIL`, `HAR-CORS`, `HAR-NPLUS1`, `HAR-SLOW`, `HAR-PAYLOAD`, and `HAR-SECRET`.
4. **Emit SARIF for CI:** `faultline trace <ci.log> --format sarif --fail-on error`.
