//! Polyglot log stream parser: ANSI stripping, JSONL, logfmt, k8s/docker/syslog prefixes,
//! timestamp parsing, stack-trace coalescing, and identical goroutine/thread stack dedup.

use std::collections::HashMap;

use crate::json::{parse_json, JsonVal};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
}

impl LogLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            LogLevel::Debug => "DEBUG",
            LogLevel::Info => "INFO",
            LogLevel::Warn => "WARN",
            LogLevel::Error => "ERROR",
            LogLevel::Fatal => "FATAL",
        }
    }

    pub fn parse_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "trace" | "debug" | "dbg" | "10" | "20" => Some(LogLevel::Debug),
            "info" | "inf" | "notice" | "30" => Some(LogLevel::Info),
            "warn" | "warning" | "wrn" | "40" => Some(LogLevel::Warn),
            "error" | "err" | "fail" | "failed" | "50" => Some(LogLevel::Error),
            "fatal" | "panic" | "crit" | "critical" | "emerg" | "alert" | "60" => {
                Some(LogLevel::Fatal)
            }
            _ => None,
        }
    }

    pub fn is_problem(&self) -> bool {
        *self >= LogLevel::Error
    }
}

#[derive(Debug, Clone)]
pub struct LogEvent {
    pub line_no: usize,
    pub ts_ms: Option<i64>,
    pub level: LogLevel,
    pub service: String,
    pub trace_id: Option<String>,
    pub duration_ms: Option<f64>,
    pub message: String,
    pub stack_lines: Vec<String>,
    pub raw: String,
}

pub fn strip_ansi(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            i += 2;
            while i < bytes.len() && !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'm') {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
        } else {
            let start = i;
            while i < bytes.len() && bytes[i] != 0x1b {
                i += 1;
            }
            if let Ok(chunk) = std::str::from_utf8(&bytes[start..i]) {
                out.push_str(chunk);
            } else {
                out.push_str(&String::from_utf8_lossy(&bytes[start..i]));
            }
            if i < bytes.len() && bytes[i] == 0x1b && (i + 1 >= bytes.len() || bytes[i + 1] != b'[')
            {
                i += 1;
            }
        }
    }
    out
}

pub fn parse_logs(input: &str) -> Vec<LogEvent> {
    if looks_like_systemd_export(input.as_bytes()) {
        if let Some(evs) = parse_systemd_export_bytes(input.as_bytes()) {
            if !evs.is_empty() {
                return evs;
            }
        }
    }
    let mut events: Vec<LogEvent> = Vec::new();
    let mut goroutine_sig_counts: HashMap<String, usize> = HashMap::new();
    let mut pending_goroutine: Option<(usize, Vec<String>)> = None;

    let raw_lines: Vec<&str> = input.lines().collect();
    for (idx, raw_line) in raw_lines.iter().enumerate() {
        let line_no = idx + 1;
        let clean = strip_ansi(raw_line);
        let trimmed = clean.trim_end();
        if trimmed.trim().is_empty() {
            flush_goroutine(
                &mut pending_goroutine,
                &mut goroutine_sig_counts,
                &mut events,
            );
            continue;
        }

        // Go goroutine dump block handling
        if trimmed.starts_with("goroutine ") && trimmed.contains('[') {
            flush_goroutine(
                &mut pending_goroutine,
                &mut goroutine_sig_counts,
                &mut events,
            );
            pending_goroutine = Some((line_no, vec![trimmed.to_string()]));
            continue;
        }
        if let Some((_, ref mut glines)) = pending_goroutine {
            if is_goroutine_body(trimmed) {
                glines.push(trimmed.to_string());
                continue;
            } else {
                flush_goroutine(
                    &mut pending_goroutine,
                    &mut goroutine_sig_counts,
                    &mut events,
                );
            }
        }

        // Multi-line stack continuation attached to previous event
        if !events.is_empty() && is_stack_continuation(trimmed) {
            if let Some(last) = events.last_mut() {
                if last.stack_lines.len() < 40 {
                    last.stack_lines.push(trimmed.trim().to_string());
                }
                if trimmed.contains("panicked at") || trimmed.contains("Caused by:") {
                    last.level = last.level.max(LogLevel::Error);
                }
                continue;
            }
        }

        if let Some(ev) = parse_json_line(trimmed, line_no) {
            events.push(ev);
            continue;
        }
        if let Some(ev) = parse_logfmt_line(trimmed, line_no) {
            events.push(ev);
            continue;
        }
        events.push(parse_plain_line(trimmed, line_no));
    }

    flush_goroutine(
        &mut pending_goroutine,
        &mut goroutine_sig_counts,
        &mut events,
    );

    // Annotate deduplicated goroutine counts onto the surviving representative stack
    for ev in &mut events {
        if ev.service == "runtime" && ev.message.starts_with("goroutine ") {
            let sig = goroutine_signature(&ev.stack_lines);
            if let Some(&cnt) = goroutine_sig_counts.get(&sig) {
                if cnt > 1 {
                    ev.message = format!(
                        "{} [collapsed {} identical goroutine stacks]",
                        ev.message, cnt
                    );
                }
            }
        }
    }

    events
}

/// Parse a raw byte stream, natively supporting binary length-prefixed systemd journal exports.
pub fn parse_logs_bytes(bytes: &[u8]) -> Vec<LogEvent> {
    if looks_like_systemd_export(bytes) {
        if let Some(evs) = parse_systemd_export_bytes(bytes) {
            if !evs.is_empty() {
                return evs;
            }
        }
    }
    let text = String::from_utf8_lossy(bytes);
    parse_logs(&text)
}

fn looks_like_systemd_export(bytes: &[u8]) -> bool {
    let head_len = bytes.len().min(4096);
    let head = String::from_utf8_lossy(&bytes[..head_len]);
    let has_ts = head.starts_with("__REALTIME_TIMESTAMP=")
        || head.starts_with("__CURSOR=")
        || head.contains("\n__REALTIME_TIMESTAMP=")
        || head.contains("\n__CURSOR=");
    let has_msg =
        head.starts_with("MESSAGE=") || head.contains("\nMESSAGE=") || head.contains("\nMESSAGE\n");
    has_ts && has_msg
}

fn systemd_priority_level(p: &str) -> LogLevel {
    match p.trim() {
        "0" | "1" | "2" => LogLevel::Fatal,
        "3" => LogLevel::Error,
        "4" => LogLevel::Warn,
        "5" | "6" => LogLevel::Info,
        "7" => LogLevel::Debug,
        other => LogLevel::parse_opt(other).unwrap_or(LogLevel::Info),
    }
}

/// Decode systemd Journal Export Format (`journalctl -o export`), including 64-bit LE binary fields.
pub fn parse_systemd_export_bytes(bytes: &[u8]) -> Option<Vec<LogEvent>> {
    let mut events = Vec::new();
    let mut pos = 0usize;
    let mut line_no = 1usize;

    let mut fields: HashMap<String, String> = HashMap::new();
    let mut entry_start_line = 1usize;

    let flush =
        |fields: &mut HashMap<String, String>, start_line: usize, events: &mut Vec<LogEvent>| {
            if fields.is_empty() {
                return;
            }
            let msg_raw = fields
                .remove("MESSAGE")
                .unwrap_or_else(|| "(empty journal message)".to_string());
            let mut lines_iter = msg_raw.lines();
            let first_msg = lines_iter.next().unwrap_or("").to_string();
            let stack_lines: Vec<String> = lines_iter
                .take(40)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();

            let ts_ms = fields
                .get("__REALTIME_TIMESTAMP")
                .and_then(|s| s.trim().parse::<i64>().ok())
                .map(|usec| usec / 1000);

            let level = fields
                .get("PRIORITY")
                .map(|p| systemd_priority_level(p))
                .unwrap_or_else(|| infer_level_from_text(&first_msg));

            let service = fields
                .get("_SYSTEMD_UNIT")
                .or_else(|| fields.get("SYSLOG_IDENTIFIER"))
                .or_else(|| fields.get("_COMM"))
                .cloned()
                .unwrap_or_else(|| "systemd".to_string());

            let trace_id = fields
                .get("TRACE_ID")
                .or_else(|| fields.get("CORRELATION_ID"))
                .cloned();

            let duration_ms = parse_duration_ms(&first_msg);
            let raw = format!("{} [{}] {}", service, level.as_str(), first_msg);

            events.push(LogEvent {
                line_no: start_line,
                ts_ms,
                level,
                service,
                trace_id,
                duration_ms,
                message: first_msg,
                stack_lines,
                raw,
            });
            fields.clear();
        };

    while pos < bytes.len() {
        let nl = bytes[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|o| pos + o)
            .unwrap_or(bytes.len());
        let line_bytes = &bytes[pos..nl];
        let trimmed = if line_bytes.ends_with(b"\r") {
            &line_bytes[..line_bytes.len() - 1]
        } else {
            line_bytes
        };
        let next_pos = if nl < bytes.len() {
            nl + 1
        } else {
            bytes.len()
        };

        if trimmed.is_empty() {
            flush(&mut fields, entry_start_line, &mut events);
            pos = next_pos;
            line_no += 1;
            entry_start_line = line_no;
            continue;
        }

        if fields.is_empty() {
            entry_start_line = line_no;
        }

        if let Some(eq) = trimmed.iter().position(|&b| b == b'=') {
            let key = String::from_utf8_lossy(&trimmed[..eq]).into_owned();
            let val = String::from_utf8_lossy(&trimmed[eq + 1..]).into_owned();
            fields.insert(key, val);
            pos = next_pos;
            line_no += 1;
        } else if trimmed
            .iter()
            .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        {
            // Binary length-prefixed journal field: KEY\n<u64 LE len><bytes>\n
            let key = String::from_utf8_lossy(trimmed).into_owned();
            if next_pos + 8 > bytes.len() {
                return None;
            }
            let len_bytes: [u8; 8] = bytes[next_pos..next_pos + 8].try_into().ok()?;
            let bin_len = u64::from_le_bytes(len_bytes) as usize;
            let data_start = next_pos + 8;
            let data_end = data_start.checked_add(bin_len)?;
            if data_end > bytes.len() {
                return None;
            }
            let val = String::from_utf8_lossy(&bytes[data_start..data_end]).into_owned();
            let extra_nl = val.bytes().filter(|&b| b == b'\n').count();
            fields.insert(key, val);
            pos = data_end;
            if pos < bytes.len() && bytes[pos] == b'\n' {
                pos += 1;
                line_no += 1;
            }
            line_no += 1 + extra_nl;
        } else {
            return None;
        }
    }

    flush(&mut fields, entry_start_line, &mut events);
    Some(events)
}

fn is_goroutine_body(line: &str) -> bool {
    let t = line.trim_end();
    line.starts_with('\t')
        || line.starts_with("    ")
        || t.contains(".go:")
        || t.starts_with("created by ")
        || (t.contains('(') && t.ends_with(')') && !t.starts_with('{'))
}

fn goroutine_signature(stack: &[String]) -> String {
    stack
        .iter()
        .take(6)
        .map(|s| {
            // Strip hex offsets like +0x44 and pointer args 0xc000...
            let base = s.split(" +0x").next().unwrap_or(s);
            if let Some(paren) = base.find('(') {
                base[..paren].trim().to_string()
            } else {
                base.trim().to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("|")
}

fn flush_goroutine(
    pending: &mut Option<(usize, Vec<String>)>,
    counts: &mut HashMap<String, usize>,
    events: &mut Vec<LogEvent>,
) {
    let Some((line_no, glines)) = pending.take() else {
        return;
    };
    if glines.is_empty() {
        return;
    }
    let header = glines[0].clone();
    let stack = glines[1..].to_vec();
    let sig = goroutine_signature(&stack);
    let entry = counts.entry(sig).or_insert(0);
    *entry += 1;
    if *entry == 1 {
        let lvl = if header.contains("running") || header.contains("panic") {
            LogLevel::Error
        } else {
            LogLevel::Warn
        };
        events.push(LogEvent {
            line_no,
            ts_ms: None,
            level: lvl,
            service: "runtime".to_string(),
            trace_id: None,
            duration_ms: None,
            message: header.clone(),
            stack_lines: stack,
            raw: header,
        });
    }
}

fn is_stack_continuation(line: &str) -> bool {
    let t = line.trim_start();
    let indented = line.starts_with("  ") || line.starts_with('\t');
    if indented
        && (t.starts_with("at ")
            || t.starts_with("File \"")
            || t.starts_with("... ")
            || t.starts_with("0:")
            || t.starts_with("1:")
            || t.starts_with("2:")
            || t.starts_with("3:")
            || t.starts_with("4:")
            || t.starts_with("#0 ")
            || t.starts_with("#1 ")
            || t.starts_with("in ")
            || t.contains(".go:")
            || t.contains(".rs:")
            || t.contains(".py\", line "))
    {
        return true;
    }
    t.starts_with("Caused by:") || t.starts_with("stack backtrace:")
}

fn parse_json_line(line: &str, line_no: usize) -> Option<LogEvent> {
    let t = line.trim();
    // Allow optional docker/k8s prefix before JSON object: "api-1 | {...}"
    let (prefix_svc, json_part) = if t.starts_with('{') && t.ends_with('}') {
        (None, t)
    } else {
        let pipe = t.find(" | {")?;
        let svc = t[..pipe].trim().to_string();
        let rest = t[pipe + 3..].trim();
        if rest.ends_with('}') {
            (Some(svc), rest)
        } else {
            return None;
        }
    };

    let val = parse_json(json_part).ok()?;
    let JsonVal::Obj(_) = val else { return None };

    let msg = first_str(
        &val,
        &["msg", "message", "MESSAGE", "error", "err", "event"],
    )
    .or_else(|| decode_byte_array_field(val.get("MESSAGE")))
    .unwrap_or_else(|| json_part.to_string());
    let lvl = first_str(&val, &["level", "severity", "lvl", "log.level"])
        .and_then(|s| LogLevel::parse_opt(&s))
        .or_else(|| {
            val.get("PRIORITY").and_then(|v| {
                v.as_str()
                    .map(systemd_priority_level)
                    .or_else(|| v.as_i64().map(|n| systemd_priority_level(&n.to_string())))
            })
        })
        .or_else(|| {
            val.get("level")
                .and_then(|v| v.as_i64())
                .and_then(|n| LogLevel::parse_opt(&n.to_string()))
        })
        .unwrap_or_else(|| infer_level_from_text(&msg));

    let ts_ms = val
        .get("ts")
        .or_else(|| val.get("time"))
        .or_else(|| val.get("timestamp"))
        .or_else(|| val.get("@timestamp"))
        .or_else(|| val.get("__REALTIME_TIMESTAMP"))
        .and_then(parse_json_timestamp);

    let service = first_str(
        &val,
        &[
            "service",
            "svc",
            "component",
            "app",
            "logger",
            "container",
            "_SYSTEMD_UNIT",
            "SYSLOG_IDENTIFIER",
            "_COMM",
        ],
    )
    .or(prefix_svc)
    .unwrap_or_else(|| "default".to_string());

    let trace_id = first_str(
        &val,
        &[
            "trace_id",
            "traceId",
            "request_id",
            "req_id",
            "correlation_id",
        ],
    );

    let duration_ms = val
        .get("duration_ms")
        .or_else(|| val.get("latency_ms"))
        .or_else(|| val.get("elapsed_ms"))
        .and_then(|v| v.as_f64())
        .or_else(|| first_str(&val, &["duration", "latency"]).and_then(|s| parse_duration_ms(&s)));

    let mut stack_lines = Vec::new();
    if let Some(st) = first_str(&val, &["stack", "stacktrace", "backtrace"]) {
        for sl in st.lines().take(20) {
            stack_lines.push(sl.trim().to_string());
        }
    }

    Some(LogEvent {
        line_no,
        ts_ms,
        level: lvl,
        service,
        trace_id,
        duration_ms,
        message: msg,
        stack_lines,
        raw: line.to_string(),
    })
}

fn decode_byte_array_field(v: Option<&JsonVal>) -> Option<String> {
    let arr = v?.as_arr()?;
    let mut bytes = Vec::with_capacity(arr.len());
    for item in arr {
        let n = item.as_i64()?;
        if !(0..=255).contains(&n) {
            return None;
        }
        bytes.push(n as u8);
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn first_str(val: &JsonVal, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(v) = val.get(k) {
            if let Some(s) = v.as_str() {
                if !s.is_empty() {
                    return Some(s.to_string());
                }
            }
        }
    }
    None
}

fn parse_json_timestamp(v: &JsonVal) -> Option<i64> {
    if let Some(s) = v.as_str() {
        return parse_timestamp_ms(s);
    }
    if let Some(f) = v.as_f64() {
        return normalize_epoch(f);
    }
    None
}

fn parse_logfmt_line(line: &str, line_no: usize) -> Option<LogEvent> {
    // Require at least 3 key=value pairs with a recognizable msg/level/ts key
    let pairs = extract_logfmt_pairs(line);
    if pairs.len() < 3 {
        return None;
    }
    let has_sig = pairs.iter().any(|(k, _)| {
        matches!(
            k.as_str(),
            "level" | "lvl" | "msg" | "message" | "ts" | "time" | "service" | "err"
        )
    });
    if !has_sig {
        return None;
    }

    let mut ts_ms = None;
    let mut level = None;
    let mut service = None;
    let mut trace_id = None;
    let mut duration_ms = None;
    let mut msg = None;
    let mut extras = Vec::new();

    for (k, v) in pairs {
        match k.as_str() {
            "ts" | "time" | "timestamp" => ts_ms = parse_timestamp_ms(&v),
            "level" | "lvl" | "severity" => level = LogLevel::parse_opt(&v),
            "service" | "svc" | "component" | "app" => service = Some(v),
            "trace_id" | "traceId" | "request_id" | "req_id" => trace_id = Some(v),
            "duration" | "latency" | "duration_ms" | "latency_ms" => {
                duration_ms = parse_duration_ms(&v).or_else(|| v.parse::<f64>().ok());
            }
            "msg" | "message" => msg = Some(v),
            "err" | "error" => {
                if msg.is_none() {
                    msg = Some(v);
                } else {
                    extras.push(format!("{}={}", k, v));
                }
            }
            _ => extras.push(format!("{}={}", k, v)),
        }
    }

    let mut message = msg.unwrap_or_else(|| line.to_string());
    if !extras.is_empty() && !message.contains(&extras[0]) {
        message.push(' ');
        message.push_str(&extras.join(" "));
    }
    let final_lvl = level.unwrap_or_else(|| infer_level_from_text(&message));

    Some(LogEvent {
        line_no,
        ts_ms,
        level: final_lvl,
        service: service.unwrap_or_else(|| "default".to_string()),
        trace_id,
        duration_ms,
        message,
        stack_lines: Vec::new(),
        raw: line.to_string(),
    })
}

fn extract_logfmt_pairs(line: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let k_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'"'
        {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' || i == k_start {
            // Skip non-kv token
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            continue;
        }
        let key = line[k_start..i].to_string();
        i += 1; // '='
        let val = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut v = String::new();
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                }
                v.push(bytes[i] as char);
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            v
        } else {
            let v_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            line[v_start..i].to_string()
        };
        pairs.push((key, val));
    }
    pairs
}

fn parse_plain_line(line: &str, line_no: usize) -> LogEvent {
    let mut rest = line.trim();
    let mut service = "default".to_string();
    let mut ts_ms = None;
    let mut level = None;

    // Docker Compose / k8s prefix: "postgres-1  | 2026-..."
    if let Some(pipe) = rest.find(" | ") {
        let prefix = rest[..pipe].trim();
        if !prefix.is_empty()
            && prefix.len() <= 48
            && !prefix.contains(' ')
            && prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
        {
            service = prefix.to_string();
            rest = rest[pipe + 3..].trim_start();
        }
    }

    // Leading timestamp token(s)
    if let Some((parsed_ts, after)) = consume_leading_timestamp(rest) {
        ts_ms = Some(parsed_ts);
        rest = after.trim_start();
    }

    // Leading [service] or [LEVEL] bracket
    for _ in 0..2 {
        if let Some(after_open) = rest.strip_prefix('[') {
            if let Some(close) = after_open.find(']') {
                let inside = after_open[..close].trim();
                if let Some(lvl) = LogLevel::parse_opt(inside) {
                    level = Some(lvl);
                    rest = after_open[close + 1..].trim_start();
                } else if service == "default"
                    && !inside.is_empty()
                    && inside.len() <= 40
                    && !inside.contains(' ')
                {
                    service = inside.to_string();
                    rest = after_open[close + 1..].trim_start();
                } else {
                    break;
                }
            } else {
                break;
            }
        } else {
            break;
        }
    }

    // Leading bare LEVEL token: "ERROR ...", "WARN: ..."
    if level.is_none() {
        if let Some((tok, after)) = split_first_word(rest) {
            let clean_tok = tok.trim_end_matches(':');
            if let Some(lvl) = LogLevel::parse_opt(clean_tok) {
                level = Some(lvl);
                rest = after.trim_start();
            }
        }
    }

    // Optional service prefix "auth-svc: ..." or "<ts> <LEVEL> <svc> <msg...>"
    if service == "default" {
        if let Some((tok, after)) = split_first_word(rest) {
            if let Some(svc) = tok.strip_suffix(':') {
                if !svc.is_empty()
                    && svc.len() <= 32
                    && svc
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
                    && LogLevel::parse_opt(svc).is_none()
                    && !svc.eq_ignore_ascii_case("http")
                    && !svc.eq_ignore_ascii_case("https")
                {
                    service = svc.to_string();
                    rest = after.trim_start();
                }
            } else if level.is_some()
                && (2..=32).contains(&tok.len())
                && tok
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
                && tok.bytes().any(|b| b.is_ascii_lowercase())
                && after.split_whitespace().count() >= 2
                && !is_non_service_word(tok)
            {
                service = tok.to_string();
                rest = after.trim_start();
            }
        }
    }

    let trace_id = extract_inline_trace_id(rest);
    let duration_ms = extract_inline_duration_ms(rest);
    let final_level = level.unwrap_or_else(|| infer_level_from_text(rest));

    LogEvent {
        line_no,
        ts_ms,
        level: final_level,
        service,
        trace_id,
        duration_ms,
        message: rest.to_string(),
        stack_lines: Vec::new(),
        raw: line.to_string(),
    }
}

fn is_non_service_word(tok: &str) -> bool {
    matches!(
        tok,
        "the"
            | "for"
            | "from"
            | "with"
            | "failed"
            | "cannot"
            | "unable"
            | "error"
            | "warning"
            | "panic"
            | "panicked"
            | "exception"
            | "timeout"
            | "timed"
            | "connection"
            | "retrying"
            | "retry"
            | "upstream"
            | "invalid"
            | "missing"
            | "unexpected"
            | "unknown"
            | "remaining"
            | "not"
            | "request"
            | "response"
            | "query"
            | "starting"
            | "stopping"
            | "loading"
            | "running"
            | "completed"
            | "finished"
            | "all"
            | "thread"
    )
}

fn split_first_word(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    if s.is_empty() {
        return None;
    }
    match s.find(char::is_whitespace) {
        Some(idx) => Some((&s[..idx], &s[idx..])),
        None => Some((s, "")),
    }
}

fn extract_inline_trace_id(s: &str) -> Option<String> {
    for key in ["trace_id=", "traceId=", "request_id=", "req_id="] {
        if let Some(idx) = s.find(key) {
            let rest = &s[idx + key.len()..];
            let val: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .collect();
            if val.len() >= 4 {
                return Some(val);
            }
        }
    }
    None
}

pub fn extract_inline_duration_ms(s: &str) -> Option<f64> {
    for tok in s.split_whitespace() {
        let candidate = tok
            .split('=')
            .next_back()
            .unwrap_or(tok)
            .trim_matches(|c: char| matches!(c, '(' | ')' | ',' | ';' | '"' | '\''));
        if let Some(ms) = parse_duration_ms(candidate) {
            return Some(ms);
        }
    }
    None
}

pub fn parse_duration_ms(tok: &str) -> Option<f64> {
    if let Some(num) = tok.strip_suffix("ms") {
        let v = num.parse::<f64>().ok()?;
        if v >= 0.0 {
            return Some(v);
        }
    } else if let Some(num) = tok.strip_suffix("us") {
        let v = num.parse::<f64>().ok()?;
        if v >= 0.0 {
            return Some(v / 1000.0);
        }
    } else if let Some(num) = tok.strip_suffix('s') {
        if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            let v = num.parse::<f64>().ok()?;
            if v >= 0.0 {
                return Some(v * 1000.0);
            }
        }
    }
    None
}

pub fn infer_level_from_text(s: &str) -> LogLevel {
    let lower = s.to_ascii_lowercase();
    if lower.contains("panic")
        || lower.contains("fatal")
        || lower.contains("out of memory")
        || lower.contains("oom-killer")
        || lower.contains("segfault")
        || lower.contains("sigsegv")
    {
        return LogLevel::Fatal;
    }
    if lower.contains("error")
        || lower.contains("exception")
        || lower.contains("traceback")
        || lower.contains("connection refused")
        || lower.contains("econnrefused")
        || lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("deadlock")
        || lower.contains("pool exhausted")
        || lower.contains("no space left")
        || lower.contains(" 500 ")
        || lower.contains(" 502 ")
        || lower.contains(" 503 ")
        || lower.contains(" 504 ")
        || lower.contains("status=5")
        || lower.contains("exit status ")
        || lower.contains("exit code 1")
    {
        return LogLevel::Error;
    }
    if lower.contains("warn") || lower.contains("retry") || lower.contains("degraded") {
        return LogLevel::Warn;
    }
    LogLevel::Info
}

fn consume_leading_timestamp(s: &str) -> Option<(i64, &str)> {
    // 1. ISO-8601 single token: 2026-12-27T06:00:01.123Z
    if let Some((tok, after)) = split_first_word(s) {
        if let Some(ts) = parse_timestamp_ms(tok) {
            return Some((ts, after));
        }
        // 2. Two-token date + time: 2026-12-27 06:00:01.123 or 2026/12/27 06:00:01
        if (tok.len() == 10)
            && (tok.as_bytes()[4] == b'-' || tok.as_bytes()[4] == b'/')
            && (tok.as_bytes()[7] == b'-' || tok.as_bytes()[7] == b'/')
        {
            if let Some((tok2, after2)) = split_first_word(after) {
                let combined = format!("{}T{}", tok.replace('/', "-"), tok2);
                if let Some(ts) = parse_timestamp_ms(&combined) {
                    return Some((ts, after2));
                }
            }
        }
    }
    None
}

pub fn parse_timestamp_ms(s: &str) -> Option<i64> {
    let t = s.trim().trim_matches(|c| c == '[' || c == ']');
    // Pure numeric epoch
    if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        if let Ok(f) = t.parse::<f64>() {
            return normalize_epoch(f);
        }
    }
    // ISO-8601: YYYY-MM-DD[T ]HH:MM:SS[.fff][Z|+00:00]
    if t.len() >= 19
        && (t.as_bytes()[4] == b'-' || t.as_bytes()[4] == b'/')
        && (t.as_bytes()[10] == b'T' || t.as_bytes()[10] == b' ')
        && t.as_bytes()[13] == b':'
        && t.as_bytes()[16] == b':'
    {
        let year: i64 = t[0..4].parse().ok()?;
        let month: i64 = t[5..7].parse().ok()?;
        let day: i64 = t[8..10].parse().ok()?;
        let hour: i64 = t[11..13].parse().ok()?;
        let min: i64 = t[14..16].parse().ok()?;
        let sec: i64 = t[17..19].parse().ok()?;
        if !(1..=12).contains(&month)
            || !(1..=31).contains(&day)
            || hour > 23
            || min > 59
            || sec > 60
        {
            return None;
        }
        let mut ms: i64 = 0;
        if t.len() > 19 && (t.as_bytes()[19] == b'.' || t.as_bytes()[19] == b',') {
            let frac: String = t[20..].chars().take_while(|c| c.is_ascii_digit()).collect();
            if !frac.is_empty() {
                let padded = format!("{:0<3}", &frac[..frac.len().min(3)]);
                ms = padded.parse::<i64>().unwrap_or(0);
            }
        }
        let days = days_from_civil(year, month, day);
        return Some((((days * 86_400) + hour * 3600 + min * 60 + sec) * 1000) + ms);
    }
    // Time-only HH:MM:SS[.fff]
    if t.len() >= 8 && t.as_bytes()[2] == b':' && t.as_bytes()[5] == b':' {
        let hour: i64 = t[0..2].parse().ok()?;
        let min: i64 = t[3..5].parse().ok()?;
        let sec: i64 = t[6..8].parse().ok()?;
        if hour > 23 || min > 59 || sec > 60 {
            return None;
        }
        let mut ms: i64 = 0;
        if t.len() > 8 && (t.as_bytes()[8] == b'.' || t.as_bytes()[8] == b',') {
            let frac: String = t[9..].chars().take_while(|c| c.is_ascii_digit()).collect();
            if !frac.is_empty() {
                let padded = format!("{:0<3}", &frac[..frac.len().min(3)]);
                ms = padded.parse::<i64>().unwrap_or(0);
            }
        }
        return Some((hour * 3600 + min * 60 + sec) * 1000 + ms);
    }
    None
}

fn normalize_epoch(f: f64) -> Option<i64> {
    if f > 1e17 {
        Some((f / 1e6) as i64) // nanoseconds -> ms
    } else if f > 1e14 {
        Some((f / 1e3) as i64) // microseconds -> ms
    } else if f > 1e11 {
        Some(f as i64) // milliseconds
    } else if f > 1e8 {
        Some((f * 1000.0) as i64) // seconds -> ms
    } else {
        None
    }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}
