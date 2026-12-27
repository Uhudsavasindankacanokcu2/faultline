# faultline incident and log autopsy workflow

When debugging large CI logs, multi-service crash dumps, OpenTelemetry JSON traces, or browser `.har` captures, avoid dumping raw logs into context:

1. **First-domino root cause:** run `faultline trace <file.log> --redact --budget 1500` (or MCP tool `faultline_trace`) to isolate the earliest root failure (`FIRST_DOMINO`), collapse downstream retry cascades (`CASCADE_NOISE`), and deduplicate repeated goroutine stacks.
2. **Pass-vs-fail CI or release regression:** run `faultline diff <pass.log> <fail.log> --redact` (or `faultline_diff`) to find the last reached common milestone, new failing templates, missing milestones, and p95 latency spikes.
3. **Browser/proxy HAR capture:** run `faultline har <capture.har> --redact` (or `faultline_har`) to catch 4xx/5xx/aborted requests, CORS preflight mismatches, N+1 endpoint bursts, slow tail waits, and exposed auth headers.
4. **Template compression:** run `faultline templates <file.log> --top 30` (or `faultline_templates`) to collapse repetitive log lines by 95%+ with p50/p95 durations.
