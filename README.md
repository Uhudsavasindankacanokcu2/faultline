<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg" />
    <img alt="faultline" src="assets/logo-dark.svg" width="420" />
  </picture>
</p>

<p align="center">
  <a href="https://github.com/Uhudsavasindankacanokcu2/faultline/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Uhudsavasindankacanokcu2/faultline/actions/workflows/ci.yml/badge.svg" /></a>
  <a href="https://github.com/Uhudsavasindankacanokcu2/faultline/releases"><img alt="Release" src="https://img.shields.io/github/v/release/Uhudsavasindankacanokcu2/faultline" /></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg" /></a>
  <a href="https://github.com/sponsors/Uhudsavasindankacanokcu2"><img alt="Sponsor" src="https://img.shields.io/badge/Sponsor-%E2%9D%A4-ea4aaa" /></a>
</p>

# faultline

Single-binary, zero-dependency Rust engine for deterministic log template mining, pass-vs-fail structural log diffing, systemd journal export parsing, first-domino crash localization, and offline OTLP/HAR waterfall autopsy.

Standard `tail -n 200` only shows downstream retry noise at the end of an outage, and `diff -u` fails on logs because every timestamp, UUID, IP, and request ID changes across runs. `faultline` collapses repetitive streams with a clean-room Drain parse tree, finds the earliest failing domino (or deepest failing OTLP leaf span), diffs passing vs failing runs by template structure, correlates browser console exceptions with HAR network failures, and redacts credentials before output leaves your machine.

<p align="center">
  <img alt="faultline terminal showcase" src="assets/terminal.svg" width="800" />
</p>

## Install

Homebrew:

```bash
brew install Uhudsavasindankacanokcu2/tap/faultline
```

From source (Rust 1.75+, zero crates downloaded):

```bash
cargo build --release
install -m 755 target/release/faultline ~/.local/bin/faultline
```

## Commands

```text
faultline trace <FILE|-> [--budget 1500] [--redact] [--format text|md|json|sarif] [--fail-on warn|error|fatal]
faultline diff <PASS.log> <FAIL.log> [--redact] [--format text|md|json]
faultline templates <FILE|-> [--top 30] [--redact] [--json]
faultline har <CAPTURE.har> [--console <CONSOLE.json|log>] [--redact] [--format text|md|json]
faultline mcp
faultline selftest
faultline bench
```

## Examples

### 1. First-domino causal localization (`trace`)

Handles ANSI-colored CI output, JSONL (`pino`, `zap`, `slog`, `bunyan`), `logfmt`, Docker Compose / Kubernetes prefixed streams, systemd journal exports (`journalctl -o export` including binary length-prefixed `MESSAGE` fields and `journalctl -o json`), Go goroutine dump deduplication, multi-line Python/Rust/Java stack traces, and OpenTelemetry (`resourceSpans`) JSON:

```bash
faultline trace incident.log --redact --budget 1500
faultline trace otlp-export.json --format md
journalctl -o export -u postgres.service | faultline trace - --redact
cat ci-failure.log | faultline trace - --format sarif --fail-on error
```

### 2. Structural pass-vs-fail log diff (`diff`)

Mines both logs into one shared Drain template dictionary so changing timestamps, IDs, IPs, and durations never produce noise:

```bash
faultline diff last-green-ci.log failed-ci.log --redact --format md
```

Output reports:
- **Last reached milestone**: final shared lifecycle step reached right before divergence.
- **New in failing run**: error and fatal templates absent from the passing log.
- **Missing milestones**: expected steps from the passing log never executed in the failing log.
- **Volume and latency regressions**: shared templates with >= 3x volume spike or >= 2.5x p95 latency jump.

### 3. Offline `.har` waterfall autopsy (`har`)

Inspects Chrome/Firefox/Charles HTTP Archive captures locally with zero uploads:

```bash
faultline har checkout-bug.har --redact --format md
```

Checks:
- `HAR-FAIL`: HTTP 4xx/5xx responses and aborted `status=0` requests
- `HAR-CORS`: failed `OPTIONS` preflights or cross-origin errors missing `Access-Control-Allow-Origin`
- `HAR-NPLUS1`: >= 5 calls to the same normalized URL template within 2,000 ms
- `HAR-SLOW`: requests >= 1,000 ms with `wait`/`blocked` timing breakdown
- `HAR-PAYLOAD`: uncompressed text/JSON/JS bodies > 512 KiB
- `HAR-SECRET`: exposed `Authorization`, `Cookie`, `x-api-key`, or `x-auth-token` headers

### 4. MCP Server (`mcp`)

Exposes `faultline_trace`, `faultline_diff`, `faultline_har`, and `faultline_templates` over stdio JSON-RPC 2.0 (`mcp_config.json`).

## Measured Performance

Measured on Apple M2 (`faultline bench`, release LTO binary = 635 KB, 0 external crates):

- `trace` (20,000-line multi-service outage log): **37.41 ms** (**534,550 lines/sec**, 20,000 lines -> 3 templates, **99.98% compression**, isolated `FIRST_DOMINO` = `pg-primary` and collapsed 499 downstream 503 retries)
- `diff` (20,000-line pass vs 20,000-line fail): **65.76 ms**
- Built-in verification suite: `faultline selftest` (`18/18` tests passing offline)

## License

MIT
