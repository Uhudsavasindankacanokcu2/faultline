//! 22 built-in deterministic verification tests and 20,000-line benchmark suite.

use std::time::Instant;

use crate::causal::{
    analyze_trace, format_trace_json, format_trace_markdown, format_trace_sarif, format_trace_text,
    CausalRole,
};
use crate::diff::diff_logs;
use crate::drain::DrainTree;
use crate::har::{analyze_har, analyze_har_with_console};
use crate::json::parse_json;
use crate::mcp::handle_mcp_request;
use crate::parse::{parse_logs, parse_logs_bytes, strip_ansi, LogLevel};
use crate::redact::scrub_secrets;

type TestCase = (&'static str, fn() -> Result<(), String>);

pub fn run_selftest() -> Result<usize, String> {
    let tests: [TestCase; 22] = [
        ("01_ansi_strip", t01_ansi_strip),
        ("02_jsonl_parse", t02_jsonl_parse),
        ("03_logfmt_parse", t03_logfmt_parse),
        ("04_docker_prefix_and_ts", t04_docker_prefix_and_ts),
        ("05_multiline_stack_coalesce", t05_multiline_stack_coalesce),
        ("06_goroutine_dump_dedup", t06_goroutine_dump_dedup),
        (
            "07_drain_wildcard_clustering",
            t07_drain_wildcard_clustering,
        ),
        (
            "08_drain_duration_percentiles",
            t08_drain_duration_percentiles,
        ),
        ("09_first_domino_vs_cascade", t09_first_domino_vs_cascade),
        ("10_trace_id_propagation", t10_trace_id_propagation),
        (
            "11_otlp_leaf_span_root_cause",
            t11_otlp_leaf_span_root_cause,
        ),
        (
            "12_pass_vs_fail_diff_milestone",
            t12_pass_vs_fail_diff_milestone,
        ),
        (
            "13_pass_vs_fail_latency_spike",
            t13_pass_vs_fail_latency_spike,
        ),
        (
            "14_har_fail_cors_nplus1_payload",
            t14_har_fail_cors_nplus1_payload,
        ),
        ("15_secret_pii_redaction", t15_secret_pii_redaction),
        ("16_sarif_and_json_outputs", t16_sarif_and_json_outputs),
        ("17_budget_truncation", t17_budget_truncation),
        ("18_mcp_jsonrpc_roundtrip", t18_mcp_jsonrpc_roundtrip),
        (
            "19_systemd_journal_export_text",
            t19_systemd_journal_export_text,
        ),
        (
            "20_systemd_journal_binary_field",
            t20_systemd_journal_binary_field,
        ),
        (
            "21_systemd_journal_json_stream",
            t21_systemd_journal_json_stream,
        ),
        (
            "22_har_console_error_correlation",
            t22_har_console_error_correlation,
        ),
    ];

    for (name, f) in tests {
        f().map_err(|e| format!("FAIL {}: {}", name, e))?;
        println!("  [PASS] {}", name);
    }
    Ok(tests.len())
}

fn check(cond: bool, msg: &str) -> Result<(), String> {
    if cond {
        Ok(())
    } else {
        Err(msg.to_string())
    }
}

fn t01_ansi_strip() -> Result<(), String> {
    let raw = "\x1b[31mERROR\x1b[0m database \x1b[1;33mpool exhausted\x1b[0m";
    let clean = strip_ansi(raw);
    check(
        clean == "ERROR database pool exhausted",
        &format!("unexpected ansi strip: {}", clean),
    )
}

fn t02_jsonl_parse() -> Result<(), String> {
    let line = r#"{"ts":"2026-12-27T06:00:01.250Z","level":"error","service":"billing","trace_id":"tr-9988","duration_ms":412.5,"msg":"stripe charge failed for invoice 42"}"#;
    let evs = parse_logs(line);
    check(evs.len() == 1, "expected 1 event")?;
    check(evs[0].level == LogLevel::Error, "expected Error level")?;
    check(evs[0].service == "billing", "expected billing service")?;
    check(
        evs[0].trace_id.as_deref() == Some("tr-9988"),
        "expected trace_id",
    )?;
    check(evs[0].duration_ms == Some(412.5), "expected duration_ms")?;
    check(evs[0].ts_ms.is_some(), "expected parsed timestamp")
}

fn t03_logfmt_parse() -> Result<(), String> {
    let line = r#"ts=2026-12-27T06:01:00.100Z level=warn service=edge msg="upstream slow" duration=88.5ms trace_id=abc12345"#;
    let evs = parse_logs(line);
    check(evs.len() == 1, "expected 1 logfmt event")?;
    check(evs[0].level == LogLevel::Warn, "expected Warn level")?;
    check(evs[0].service == "edge", "expected edge service")?;
    check(evs[0].duration_ms == Some(88.5), "expected 88.5ms duration")?;
    check(
        evs[0].trace_id.as_deref() == Some("abc12345"),
        "expected trace_id",
    )
}

fn t04_docker_prefix_and_ts() -> Result<(), String> {
    let log =
        "postgres-1 | 2026-12-27 06:00:00.500 FATAL remaining connection slots are reserved\n";
    let evs = parse_logs(log);
    check(evs.len() == 1, "expected 1 event")?;
    check(evs[0].service == "postgres-1", "expected postgres-1")?;
    check(evs[0].level == LogLevel::Fatal, "expected Fatal")?;
    check(evs[0].ts_ms.is_some(), "expected timestamp")
}

fn t05_multiline_stack_coalesce() -> Result<(), String> {
    let log = "2026-12-27T06:00:01Z ERROR api unhandled exception\n  File \"/app/auth.py\", line 88, in verify\n  File \"/app/main.py\", line 14, in handle\n2026-12-27T06:00:02Z INFO api recovered\n";
    let evs = parse_logs(log);
    check(
        evs.len() == 2,
        &format!("expected 2 events, got {}", evs.len()),
    )?;
    check(
        evs[0].stack_lines.len() == 2,
        "expected 2 coalesced stack lines",
    )
}

fn t06_goroutine_dump_dedup() -> Result<(), String> {
    let mut dump = String::new();
    for id in 1..=50 {
        dump.push_str(&format!(
            "goroutine {} [semacquire, 4 minutes]:\nsync.runtime_SemacquireMutex(0xc000{:04x}, 0x0)\n\t/usr/local/go/src/runtime/sema.go:71 +0x25\napp/pool.(*Conn).Acquire(0xc000{:04x})\n\t/app/pool/conn.go:94 +0x110\n\n",
            id, id, id
        ));
    }
    let evs = parse_logs(&dump);
    check(
        evs.len() == 1,
        &format!(
            "50 identical goroutines must collapse to 1, got {}",
            evs.len()
        ),
    )?;
    check(
        evs[0]
            .message
            .contains("collapsed 50 identical goroutine stacks"),
        &format!("missing collapse count: {}", evs[0].message),
    )
}

fn t07_drain_wildcard_clustering() -> Result<(), String> {
    let mut lines = String::new();
    for i in 0..200 {
        lines.push_str(&format!(
            "2026-12-27T06:00:01Z INFO api GET /api/v1/orders/{} from 10.0.0.{} took {}ms req_id=550e8400-e29b-41d4-a716-44665544{:04x}\n",
            1000 + i,
            i % 250,
            10 + (i % 50),
            i
        ));
    }
    let evs = parse_logs(&lines);
    let mut tree = DrainTree::new();
    tree.ingest_all(&evs);
    check(
        tree.clusters.len() == 1,
        &format!(
            "200 similar lines should mine 1 cluster, got {}",
            tree.clusters.len()
        ),
    )?;
    check(tree.clusters[0].count == 200, "count must be 200")
}

fn t08_drain_duration_percentiles() -> Result<(), String> {
    let mut log = String::new();
    for ms in [10, 12, 14, 15, 16, 18, 20, 22, 25, 250] {
        log.push_str(&format!(
            "2026-12-27T06:00:01Z INFO worker job completed in {}ms\n",
            ms
        ));
    }
    let evs = parse_logs(&log);
    let mut tree = DrainTree::new();
    tree.ingest_all(&evs);
    let p95 = tree.clusters[0].p95_ms().unwrap_or(0.0);
    check(p95 >= 200.0, &format!("expected p95 >= 200, got {}", p95))
}

fn t09_first_domino_vs_cascade() -> Result<(), String> {
    let mut log = String::new();
    for i in 0..40 {
        log.push_str(&format!(
            "2026-12-27T06:00:00.{:03}Z INFO gateway GET /health 200 1ms\n",
            i * 10
        ));
    }
    log.push_str("2026-12-27T06:00:01.000Z FATAL db-primary connection pool exhausted (max=100)\n");
    log.push_str(
        "2026-12-27T06:00:01.020Z ERROR auth-svc failed to query session: upstream timed out\n",
    );
    for i in 0..15 {
        log.push_str(&format!(
            "2026-12-27T06:00:01.{:03}Z ERROR gateway retrying upstream auth-svc returned 503 service unavailable\n",
            50 + i * 20
        ));
    }

    let rep = analyze_trace(&log, false);
    check(!rep.nodes.is_empty(), "expected causal nodes")?;
    check(
        rep.nodes[0].role == CausalRole::FirstDomino,
        "first node must be FIRST_DOMINO",
    )?;
    check(
        rep.nodes[0].service == "db-primary",
        &format!(
            "first domino must be db-primary, got {}",
            rep.nodes[0].service
        ),
    )?;
    check(
        rep.nodes
            .iter()
            .any(|n| n.role == CausalRole::CascadeNoise && n.count == 15),
        "15 gateway 503 retries must collapse as CASCADE_NOISE",
    )
}

fn t10_trace_id_propagation() -> Result<(), String> {
    let log = "\
{\"ts\":\"2026-12-27T06:00:01.000Z\",\"level\":\"error\",\"service\":\"pg\",\"trace_id\":\"t-777\",\"msg\":\"deadlock detected on table orders\"}\n\
{\"ts\":\"2026-12-27T06:00:01.015Z\",\"level\":\"error\",\"service\":\"orders\",\"trace_id\":\"t-777\",\"msg\":\"checkout failed\"}\n";
    let rep = analyze_trace(log, false);
    check(rep.nodes.len() == 2, "expected 2 correlated nodes")?;
    check(rep.nodes[0].service == "pg", "root must be pg")?;
    check(
        rep.nodes[1].role == CausalRole::Propagation && rep.nodes[1].delta_ms == Some(15),
        "orders node must propagate at T+15ms",
    )
}

fn t11_otlp_leaf_span_root_cause() -> Result<(), String> {
    let otlp = r#"{
      "resourceSpans": [
        {
          "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "edge-gateway"}}]},
          "scopeSpans": [{"spans": [{
            "traceId": "abc123", "spanId": "span-root", "parentSpanId": "",
            "name": "POST /checkout", "startTimeUnixNano": 1700000000000000000, "endTimeUnixNano": 1700000000250000000,
            "status": {"code": 2, "message": "HTTP 500"}
          }]}]
        },
        {
          "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "inventory-db"}}]},
          "scopeSpans": [{"spans": [{
            "traceId": "abc123", "spanId": "span-leaf", "parentSpanId": "span-root",
            "name": "SELECT stock FOR UPDATE", "startTimeUnixNano": 1700000000040000000, "endTimeUnixNano": 1700000000220000000,
            "status": {"code": 2, "message": "lock wait timeout exceeded"}
          }]}]
        }
      ]
    }"#;
    let rep = analyze_trace(otlp, false);
    check(rep.input_kind == "otlp-json", "must detect otlp-json")?;
    check(rep.nodes.len() == 2, "expected 2 OTLP nodes")?;
    check(
        rep.nodes[0].role == CausalRole::FirstDomino && rep.nodes[0].service == "inventory-db",
        "deepest failing leaf span inventory-db must be FIRST_DOMINO",
    )?;
    check(
        rep.nodes[1].role == CausalRole::Propagation && rep.nodes[1].service == "edge-gateway",
        "ancestor edge-gateway span must be PROPAGATION",
    )
}

fn t12_pass_vs_fail_diff_milestone() -> Result<(), String> {
    let pass = "\
2026-12-27T06:00:01Z INFO ci loading fixtures id=101\n\
2026-12-27T06:00:02Z INFO ci starting postgres migration 20261227\n\
2026-12-27T06:00:03Z INFO ci running integration suite\n\
2026-12-27T06:00:04Z INFO ci all 42 tests passed\n";
    let fail = "\
2026-12-27T06:10:01Z INFO ci loading fixtures id=889\n\
2026-12-27T06:10:02Z INFO ci starting postgres migration 20261228\n\
2026-12-27T06:10:03Z FATAL ci migration failed: duplicate column email\n";

    let rep = diff_logs(pass, fail, false);
    check(
        rep.last_reached_milestone
            .as_deref()
            .unwrap_or("")
            .contains("starting postgres migration"),
        &format!("unexpected milestone: {:?}", rep.last_reached_milestone),
    )?;
    check(
        rep.new_in_fail.len() == 1 && rep.new_in_fail[0].level == LogLevel::Fatal,
        "must detect new fatal migration error",
    )?;
    check(
        rep.missing_in_fail.len() == 2,
        "must detect 2 missing post-migration milestones",
    )
}

fn t13_pass_vs_fail_latency_spike() -> Result<(), String> {
    let mut pass = String::new();
    let mut fail = String::new();
    for i in 0..10 {
        pass.push_str(&format!(
            "2026-12-27T06:00:01Z INFO api query orders/{} finished in 12ms\n",
            i
        ));
        fail.push_str(&format!(
            "2026-12-27T06:10:01Z INFO api query orders/{} finished in 480ms\n",
            i + 100
        ));
    }
    let rep = diff_logs(&pass, &fail, false);
    check(
        rep.regressions.len() == 1,
        &format!(
            "expected 1 latency regression, got {}",
            rep.regressions.len()
        ),
    )?;
    check(
        rep.regressions[0].fail_p95_ms.unwrap_or(0.0) >= 400.0,
        "fail p95 must reflect 480ms",
    )
}

fn t14_har_fail_cors_nplus1_payload() -> Result<(), String> {
    let mut entries = Vec::new();
    // 6 rapid N+1 calls
    for i in 0..6 {
        entries.push(format!(
            r#"{{"startedDateTime":"2026-12-27T06:00:01.{:03}Z","time":45,"request":{{"method":"GET","url":"https://app.example/api/items/{}","headers":[]}},"response":{{"status":200,"headers":[],"content":{{"size":1200,"mimeType":"application/json"}}}}}}"#,
            i * 100,
            i + 1
        ));
    }
    // 502 + secret header + CORS + slow + huge uncompressed payload
    let fake_jwt = concat!(
        "eyJhbGciOiJIUzI1NiJ9.",
        "eyJzdWIiOiIxMjM0NSJ9.",
        "signature123456"
    );
    entries.push(format!(
        r#"{{"startedDateTime":"2026-12-27T06:00:05.000Z","time":1850,"timings":{{"blocked":12,"wait":1800}},"request":{{"method":"OPTIONS","url":"https://api.other/v1/export","headers":[{{"name":"Origin","value":"https://app.example"}},{{"name":"Authorization","value":"Bearer {}"}}]}},"response":{{"status":502,"headers":[],"content":{{"size":900000,"mimeType":"application/json"}}}}}}"#,
        fake_jwt
    ));
    let har = format!(r#"{{"log":{{"entries":[{}]}}}}"#, entries.join(","));
    let rep = analyze_har(&har, true)?;
    let has = |id: &str| rep.findings.iter().any(|f| f.rule_id == id);
    check(has("HAR-NPLUS1"), "must detect HAR-NPLUS1")?;
    check(has("HAR-FAIL"), "must detect HAR-FAIL")?;
    check(has("HAR-CORS"), "must detect HAR-CORS")?;
    check(has("HAR-SLOW"), "must detect HAR-SLOW")?;
    check(has("HAR-PAYLOAD"), "must detect HAR-PAYLOAD")?;
    check(has("HAR-SECRET"), "must detect HAR-SECRET")
}

fn t15_secret_pii_redaction() -> Result<(), String> {
    let fake_aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
    let fake_jwt = format!(
        "{}.{}.{}",
        "eyJhbGciOiJIUzI1NiJ9", "eyJ1c2VyIjoiYWxpY2UifQ", "abcdefghijklmnop"
    );
    let raw = format!(
        "Authorization: Bearer supersecretvalue999\nuser=alice@example.com key={} tok={}\n",
        fake_aws, fake_jwt
    );
    let (clean, n) = scrub_secrets(&raw);
    check(n >= 4, &format!("expected >=4 redactions, got {}", n))?;
    check(!clean.contains("supersecretvalue999"), "bearer leaked")?;
    check(!clean.contains("alice@example.com"), "email leaked")?;
    check(!clean.contains(&fake_aws), "aws key leaked")?;
    check(!clean.contains("eyJhbGciOiJIUzI1NiJ9"), "jwt leaked")
}

fn t16_sarif_and_json_outputs() -> Result<(), String> {
    let log = "2026-12-27T06:00:01Z FATAL db disk full\n";
    let rep = analyze_trace(log, false);
    let json_s = format_trace_json(&rep);
    let sarif_s = format_trace_sarif("incident.log", &rep);
    let md_s = format_trace_markdown(&rep, 1500);
    let jv = parse_json(&json_s)?;
    let sv = parse_json(&sarif_s)?;
    check(
        jv.get("error_events").and_then(|v| v.as_i64()) == Some(1),
        "json error_events mismatch",
    )?;
    check(
        sv.get("version").and_then(|v| v.as_str()) == Some("2.1.0"),
        "sarif version mismatch",
    )?;
    check(
        md_s.contains("FIRST_DOMINO"),
        "markdown missing FIRST_DOMINO",
    )
}

fn t17_budget_truncation() -> Result<(), String> {
    let mut log = String::new();
    for i in 0..30 {
        log.push_str(&format!(
            "2026-12-27T06:00:01.{:03}Z ERROR svc-{} distinct failure mode alpha_{} beta_{} gamma_{}\n",
            i * 10,
            i,
            i,
            i * 2,
            i * 3
        ));
    }
    let rep = analyze_trace(&log, false);
    let text = format_trace_text(&rep, 200);
    check(
        text.contains("FIRST_DOMINO") && text.contains("omitted"),
        "budget truncation must preserve FIRST_DOMINO and note omitted nodes",
    )
}

fn t18_mcp_jsonrpc_roundtrip() -> Result<(), String> {
    let init = handle_mcp_request(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
        .ok_or("no init response")?;
    check(init.contains("faultline"), "init missing serverInfo")?;
    let list = handle_mcp_request(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
        .ok_or("no tools/list response")?;
    check(list.contains("faultline_trace"), "missing faultline_trace")?;
    let call = handle_mcp_request(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"faultline_trace","arguments":{"text":"2026-12-27T06:00:01Z FATAL db pool exhausted","redact":true}}}"#,
    )
    .ok_or("no tools/call response")?;
    check(
        call.contains("FIRST_DOMINO"),
        "MCP trace must find FIRST_DOMINO",
    )
}

fn t19_systemd_journal_export_text() -> Result<(), String> {
    let export = "__CURSOR=s=abc1;i=1\n\
__REALTIME_TIMESTAMP=1766815201250000\n\
_SYSTEMD_UNIT=postgres.service\n\
PRIORITY=2\n\
MESSAGE=FATAL: remaining connection slots are reserved\n\
\n\
__CURSOR=s=abc1;i=2\n\
__REALTIME_TIMESTAMP=1766815202500000\n\
SYSLOG_IDENTIFIER=api-worker\n\
PRIORITY=3\n\
MESSAGE=retrying upstream database connection failed\n\n";
    let evs = parse_logs(export);
    check(
        evs.len() == 2,
        &format!("expected 2 journal events, got {}", evs.len()),
    )?;
    check(
        evs[0].service == "postgres.service",
        "expected postgres.service",
    )?;
    check(
        evs[0].level == LogLevel::Fatal,
        "expected Fatal from PRIORITY=2",
    )?;
    check(
        evs[0].ts_ms == Some(1_766_815_201_250),
        "expected usec->ms conversion",
    )?;
    check(
        evs[1].service == "api-worker",
        "expected SYSLOG_IDENTIFIER fallback",
    )?;
    check(
        evs[1].level == LogLevel::Error,
        "expected Error from PRIORITY=3",
    )
}

fn t20_systemd_journal_binary_field() -> Result<(), String> {
    let mut raw = Vec::new();
    raw.extend_from_slice(b"__REALTIME_TIMESTAMP=1766815205000000\n");
    raw.extend_from_slice(b"_SYSTEMD_UNIT=worker.service\n");
    raw.extend_from_slice(b"PRIORITY=3\n");
    raw.extend_from_slice(b"MESSAGE\n");
    let payload = b"panic: runtime error\n  at worker.go:42";
    raw.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    raw.extend_from_slice(payload);
    raw.extend_from_slice(b"\n\n");

    let evs = parse_logs_bytes(&raw);
    check(
        evs.len() == 1,
        &format!("expected 1 binary journal event, got {}", evs.len()),
    )?;
    check(
        evs[0].service == "worker.service",
        "expected worker.service",
    )?;
    check(
        evs[0].message == "panic: runtime error",
        "expected first line of binary MESSAGE",
    )?;
    check(
        evs[0].stack_lines.len() == 1,
        "expected second line preserved in stack_lines",
    )
}

fn t21_systemd_journal_json_stream() -> Result<(), String> {
    let line = r#"{"__REALTIME_TIMESTAMP":"1766815209000000","PRIORITY":"3","_SYSTEMD_UNIT":"nginx.service","MESSAGE":[117,112,115,116,114,101,97,109,32,53,48,50]}"#;
    let evs = parse_logs(line);
    check(evs.len() == 1, "expected 1 journal json event")?;
    check(evs[0].service == "nginx.service", "expected nginx.service")?;
    check(
        evs[0].level == LogLevel::Error,
        "expected Error from PRIORITY 3",
    )?;
    check(
        evs[0].message == "upstream 502",
        "expected decoded byte-array MESSAGE",
    )
}

fn t22_har_console_error_correlation() -> Result<(), String> {
    let har = r#"{
      "log": {
        "entries": [
          {
            "startedDateTime": "2026-12-27T06:00:01.000Z",
            "time": 120.0,
            "request": { "method": "POST", "url": "https://api.example.com/v1/checkout", "headers": [] },
            "response": { "status": 502, "headers": [], "content": { "size": 64, "mimeType": "application/json" } },
            "timings": { "wait": 110.0, "blocked": 5.0 }
          }
        ]
      }
    }"#;
    let console = r#"[
      {
        "timestamp": "2026-12-27T06:00:01.280Z",
        "level": "error",
        "text": "Uncaught TypeError: Cannot read properties of undefined (reading 'orderId')",
        "url": "https://api.example.com/v1/checkout"
      }
    ]"#;
    let rep = analyze_har_with_console(har, Some(console), true)?;
    let has_corr = rep.findings.iter().any(|f| {
        f.rule_id == "HAR-CONSOLE-CORR"
            && f.severity == "CRITICAL"
            && f.detail.contains("TypeError")
    });
    check(
        has_corr,
        "expected CRITICAL HAR-CONSOLE-CORR linking 502 response to TypeError",
    )
}

pub fn run_bench() -> Result<(), String> {
    let n_lines = 20_000usize;
    let mut pass_log = String::with_capacity(n_lines * 96);
    let mut fail_log = String::with_capacity(n_lines * 96);

    for i in 0..n_lines {
        let sec = (i / 1000) % 60;
        let ms = i % 1000;
        let line = format!(
            "2026-12-27T06:00:{:02}.{:03}Z INFO api-gw GET /api/v1/orders/{} 200 {}ms 10.0.{}.{}\n",
            sec,
            ms,
            10_000 + i,
            8 + (i % 15),
            (i / 250) % 255,
            i % 250
        );
        pass_log.push_str(&line);
        if i == 15_000 {
            fail_log.push_str("2026-12-27T06:00:15.000Z FATAL pg-primary connection pool exhausted (max_conns=100)\n");
        } else if i > 15_000 && i < 15_500 {
            fail_log.push_str(&format!(
                "2026-12-27T06:00:{:02}.{:03}Z ERROR api-gw retrying upstream auth returned 503 service unavailable\n",
                sec, ms
            ));
        } else {
            fail_log.push_str(&line);
        }
    }

    let t0 = Instant::now();
    let rep = analyze_trace(&fail_log, false);
    let trace_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t1 = Instant::now();
    let drep = diff_logs(&pass_log, &fail_log, false);
    let diff_ms = t1.elapsed().as_secs_f64() * 1000.0;

    let lps = (n_lines as f64) / (trace_ms / 1000.0);
    println!(
        "faultline bench ({} lines):\n  trace: {:.2} ms ({:.0} lines/sec, {} templates, {:.2}% compressed, first_domino={})\n  diff:  {:.2} ms ({} new templates in fail, {} shared)",
        n_lines,
        trace_ms,
        lps,
        rep.total_templates,
        rep.compression_pct,
        rep.nodes.first().map(|n| n.service.as_str()).unwrap_or("none"),
        diff_ms,
        drep.new_in_fail.len(),
        drep.shared_templates
    );
    Ok(())
}
