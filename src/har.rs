//! Offline HTTP Archive (.har) waterfall autopsy: failures, CORS, N+1 bursts, tail latency,
//! uncompressed payloads, and credential/cookie redaction.

use std::collections::BTreeMap;

use crate::drain::normalize_url_path;
use crate::json::{escape_json, parse_json, JsonVal};
use crate::parse::parse_timestamp_ms;
use crate::redact::scrub_line;

#[derive(Debug, Clone)]
pub struct HarFinding {
    pub rule_id: &'static str,
    pub severity: &'static str,
    pub entry_index: usize,
    pub method: String,
    pub url: String,
    pub status: i64,
    pub time_ms: f64,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct HarReport {
    pub total_entries: usize,
    pub failed_entries: usize,
    pub total_transfer_bytes: i64,
    pub secrets_found: usize,
    pub redacted: bool,
    pub findings: Vec<HarFinding>,
}

pub fn analyze_har(raw_json: &str, redact: bool) -> Result<HarReport, String> {
    analyze_har_with_console(raw_json, None, redact)
}

#[derive(Debug, Clone)]
struct HarEntrySummary {
    idx: usize,
    ended_ms: i64,
    method: String,
    raw_url: String,
    display_url: String,
    status: i64,
    time_ms: f64,
    has_cors: bool,
}

#[derive(Debug, Clone)]
struct ConsoleError {
    ts_ms: Option<i64>,
    level: String,
    message: String,
    url: String,
}

pub fn analyze_har_with_console(
    raw_json: &str,
    console_raw: Option<&str>,
    redact: bool,
) -> Result<HarReport, String> {
    let root = parse_json(raw_json)?;
    let entries = root
        .get("log")
        .and_then(|l| l.get("entries"))
        .and_then(|e| e.as_arr())
        .ok_or_else(|| "invalid HAR: missing log.entries array".to_string())?;

    let mut findings = Vec::new();
    let mut failed_entries = 0usize;
    let mut total_transfer_bytes = 0i64;
    let mut secrets_found = 0usize;
    let mut entry_summaries: Vec<HarEntrySummary> = Vec::with_capacity(entries.len());

    // Group normalized endpoint timestamps for N+1 burst detection
    let mut endpoint_hits: BTreeMap<String, Vec<(usize, i64, String)>> = BTreeMap::new();

    for (idx, entry) in entries.iter().enumerate() {
        let req = entry.get("request");
        let resp = entry.get("response");
        let method = req
            .and_then(|r| r.get("method"))
            .and_then(|m| m.as_str())
            .unwrap_or("GET")
            .to_string();
        let raw_url = req
            .and_then(|r| r.get("url"))
            .and_then(|u| u.as_str())
            .unwrap_or("")
            .to_string();
        let display_url = if redact {
            scrub_line(&raw_url).0
        } else {
            raw_url.clone()
        };
        let status = resp
            .and_then(|r| r.get("status"))
            .and_then(|s| s.as_i64())
            .unwrap_or(0);
        let time_ms = entry.get("time").and_then(|t| t.as_f64()).unwrap_or(0.0);
        let started_ms = entry
            .get("startedDateTime")
            .and_then(|s| s.as_str())
            .and_then(parse_timestamp_ms)
            .unwrap_or((idx as i64) * 50);

        let body_size = resp
            .and_then(|r| r.get("content"))
            .and_then(|c| c.get("size"))
            .and_then(|s| s.as_i64())
            .unwrap_or(0)
            .max(0);
        let mime = resp
            .and_then(|r| r.get("content"))
            .and_then(|c| c.get("mimeType"))
            .and_then(|m| m.as_str())
            .unwrap_or("");
        total_transfer_bytes += body_size;

        let req_headers = extract_headers(req.and_then(|r| r.get("headers")));
        let resp_headers = extract_headers(resp.and_then(|r| r.get("headers")));

        // 1. Secret / credential headers in HAR capture
        for (hk, hv) in &req_headers {
            if matches!(
                hk.as_str(),
                "authorization" | "cookie" | "x-api-key" | "x-auth-token"
            ) && !hv.is_empty()
                && !hv.starts_with("<REDACTED")
            {
                secrets_found += 1;
                findings.push(HarFinding {
                    rule_id: "HAR-SECRET",
                    severity: "HIGH",
                    entry_index: idx,
                    method: method.clone(),
                    url: display_url.clone(),
                    status,
                    time_ms,
                    detail: if redact {
                        format!("sensitive request header '{}' scrubbed (<REDACTED_HEADER>)", hk)
                    } else {
                        format!(
                            "unredacted sensitive request header '{}' exposed in HAR (pass --redact)",
                            hk
                        )
                    },
                });
            }
        }

        // 2. Failed HTTP requests or aborted status=0
        if status == 0 || status >= 400 {
            failed_entries += 1;
            let sev = if status == 0 || status >= 500 {
                "CRITICAL"
            } else {
                "HIGH"
            };
            findings.push(HarFinding {
                rule_id: "HAR-FAIL",
                severity: sev,
                entry_index: idx,
                method: method.clone(),
                url: display_url.clone(),
                status,
                time_ms,
                detail: if status == 0 {
                    "aborted / network transport failure (status=0)".to_string()
                } else {
                    format!("HTTP {} failure ({:.1}ms)", status, time_ms)
                },
            });
        }

        // 3. CORS preflight or missing ACAO on cross-origin request
        let has_origin = req_headers.iter().any(|(k, _)| k == "origin");
        let has_acao = resp_headers
            .iter()
            .any(|(k, _)| k == "access-control-allow-origin");
        let mut has_cors = false;
        if (method.eq_ignore_ascii_case("OPTIONS") && (status == 0 || status >= 400 || !has_acao))
            || (has_origin && !has_acao && (status == 0 || status >= 400))
        {
            has_cors = true;
            findings.push(HarFinding {
                rule_id: "HAR-CORS",
                severity: "HIGH",
                entry_index: idx,
                method: method.clone(),
                url: display_url.clone(),
                status,
                time_ms,
                detail: "cross-origin preflight/request missing Access-Control-Allow-Origin"
                    .to_string(),
            });
        }

        // 4. Tail latency bottleneck
        if time_ms >= 1000.0 {
            let wait = entry
                .get("timings")
                .and_then(|t| t.get("wait"))
                .and_then(|w| w.as_f64())
                .unwrap_or(0.0)
                .max(0.0);
            let blocked = entry
                .get("timings")
                .and_then(|t| t.get("blocked"))
                .and_then(|b| b.as_f64())
                .unwrap_or(0.0)
                .max(0.0);
            findings.push(HarFinding {
                rule_id: "HAR-SLOW",
                severity: "MEDIUM",
                entry_index: idx,
                method: method.clone(),
                url: display_url.clone(),
                status,
                time_ms,
                detail: format!(
                    "slow request {:.1}ms (wait={:.1}ms, blocked={:.1}ms)",
                    time_ms, wait, blocked
                ),
            });
        }

        // 5. Large uncompressed text/JSON/JS payload (> 512 KiB)
        let enc = resp_headers
            .iter()
            .find(|(k, _)| k == "content-encoding")
            .map(|(_, v)| v.to_ascii_lowercase())
            .unwrap_or_default();
        let compressible = mime.contains("json")
            || mime.contains("javascript")
            || mime.contains("text")
            || mime.contains("xml");
        if compressible
            && body_size > 524_288
            && !enc.contains("gzip")
            && !enc.contains("br")
            && !enc.contains("zstd")
        {
            findings.push(HarFinding {
                rule_id: "HAR-PAYLOAD",
                severity: "MEDIUM",
                entry_index: idx,
                method: method.clone(),
                url: display_url.clone(),
                status,
                time_ms,
                detail: format!(
                    "uncompressed {} payload ({} KB) without gzip/br/zstd Content-Encoding",
                    mime,
                    body_size / 1024
                ),
            });
        }

        // Track normalized endpoint for N+1 burst detection
        entry_summaries.push(HarEntrySummary {
            idx,
            ended_ms: started_ms + (time_ms.max(0.0) as i64),
            method: method.clone(),
            raw_url: raw_url.clone(),
            display_url: display_url.clone(),
            status,
            time_ms,
            has_cors,
        });
        let norm_key = format!("{} {}", method, normalize_url_path(&raw_url));
        endpoint_hits
            .entry(norm_key)
            .or_default()
            .push((idx, started_ms, display_url));
    }

    // 6. N+1 duplicate API burst (>= 5 hits to identical normalized endpoint within 2000ms)
    for (norm_key, mut hits) in endpoint_hits {
        if hits.len() < 5 {
            continue;
        }
        hits.sort_by_key(|h| h.1);
        let mut best_win = 0usize;
        let mut best_first_idx = hits[0].0;
        let mut j = 0;
        for i in 0..hits.len() {
            while j < hits.len() && hits[j].1 - hits[i].1 <= 2_000 {
                j += 1;
            }
            if j - i > best_win {
                best_win = j - i;
                best_first_idx = hits[i].0;
            }
        }
        if best_win >= 5 {
            let (m, u) = norm_key.split_once(' ').unwrap_or(("GET", &norm_key));
            findings.push(HarFinding {
                rule_id: "HAR-NPLUS1",
                severity: "MEDIUM",
                entry_index: best_first_idx,
                method: m.to_string(),
                url: u.to_string(),
                status: 200,
                time_ms: 0.0,
                detail: format!(
                    "N+1 burst: {} requests to {} within 2000ms window",
                    best_win, norm_key
                ),
            });
        }
    }

    // 7. Chrome DevTools / browser console exception correlation
    if let Some(raw_c) = console_raw {
        let console_errors = parse_console_errors(raw_c);
        correlate_console_errors(&entry_summaries, &console_errors, redact, &mut findings);
    }

    Ok(HarReport {
        total_entries: entries.len(),
        failed_entries,
        total_transfer_bytes,
        secrets_found,
        redacted: redact,
        findings,
    })
}

fn parse_console_errors(raw: &str) -> Vec<ConsoleError> {
    let mut out = Vec::new();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return out;
    }

    // 1. Try single JSON array or object wrapper (Chrome DevTools export)
    if let Ok(val) = parse_json(trimmed) {
        if let Some(arr) = val.as_arr() {
            for item in arr {
                if let Some(ce) = console_error_from_json(item) {
                    out.push(ce);
                }
            }
            return out;
        }
        for key in ["messages", "entries", "events", "console", "logs"] {
            if let Some(arr) = val.get(key).and_then(|v| v.as_arr()) {
                for item in arr {
                    if let Some(ce) = console_error_from_json(item) {
                        out.push(ce);
                    }
                }
                return out;
            }
        }
        if let Some(ce) = console_error_from_json(&val) {
            out.push(ce);
            return out;
        }
    }

    // 2. Fallback: JSONL or plain browser console log lines
    for line in trimmed.lines() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        if l.starts_with('{') {
            if let Ok(val) = parse_json(l) {
                if let Some(ce) = console_error_from_json(&val) {
                    out.push(ce);
                    continue;
                }
            }
        }
        let low = l.to_ascii_lowercase();
        let is_err = low.contains("[error]")
            || low.contains("uncaught ")
            || low.contains("typeerror")
            || low.contains("referenceerror")
            || low.contains("syntaxerror")
            || low.contains("failed to fetch")
            || low.contains("chunkloaderror")
            || low.contains("cors");
        if is_err {
            let mut ts_ms = None;
            let mut msg = l.to_string();
            if l.starts_with('[') {
                if let Some(end) = l.find(']') {
                    ts_ms = parse_timestamp_ms(&l[1..end]);
                    msg = l[end + 1..].trim().to_string();
                }
            } else if let Some((first, rest)) = l.split_once(' ') {
                if let Some(ts) = parse_timestamp_ms(first) {
                    ts_ms = Some(ts);
                    msg = rest.trim().to_string();
                }
            }
            out.push(ConsoleError {
                ts_ms,
                level: "error".to_string(),
                message: msg,
                url: String::new(),
            });
        }
    }
    out
}

fn console_error_from_json(v: &JsonVal) -> Option<ConsoleError> {
    let level = v
        .get("level")
        .or_else(|| v.get("type"))
        .or_else(|| v.get("severity"))
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let msg = v
        .get("text")
        .or_else(|| v.get("message"))
        .or_else(|| v.get("description"))
        .or_else(|| {
            v.get("exceptionDetails").and_then(|e| {
                e.get("text")
                    .or_else(|| e.get("exception").and_then(|x| x.get("description")))
            })
        })
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if msg.is_empty() {
        return None;
    }
    let low_msg = msg.to_ascii_lowercase();
    let is_problem = matches!(
        level.as_str(),
        "error" | "fatal" | "exception" | "assert" | "critical"
    ) || low_msg.contains("uncaught")
        || low_msg.contains("typeerror")
        || low_msg.contains("referenceerror")
        || low_msg.contains("failed to fetch")
        || low_msg.contains("cors");
    if !is_problem {
        return None;
    }
    let ts_ms = v
        .get("timestamp")
        .or_else(|| v.get("ts"))
        .or_else(|| v.get("wallTime"))
        .or_else(|| v.get("time"))
        .and_then(|t| {
            if let Some(s) = t.as_str() {
                parse_timestamp_ms(s)
            } else if let Some(f) = t.as_f64() {
                if f > 1e14 {
                    Some((f / 1e3) as i64)
                } else if f > 1e11 {
                    Some(f as i64)
                } else if f > 1e8 {
                    Some((f * 1000.0) as i64)
                } else {
                    None
                }
            } else {
                None
            }
        });
    let url = v
        .get("url")
        .or_else(|| v.get("source"))
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();

    Some(ConsoleError {
        ts_ms,
        level: if level.is_empty() {
            "error".to_string()
        } else {
            level
        },
        message: msg,
        url,
    })
}

fn correlate_console_errors(
    entries: &[HarEntrySummary],
    errors: &[ConsoleError],
    redact: bool,
    findings: &mut Vec<HarFinding>,
) {
    for err in errors {
        let mut best: Option<(&HarEntrySummary, i64, i64)> = None; // (entry, rank_score, delta_ms)
        for e in entries {
            let url_match = !err.url.is_empty()
                && (e.raw_url.contains(&err.url)
                    || err.url.contains(&e.raw_url)
                    || err.message.contains(&e.raw_url));
            let is_failed = e.status == 0 || e.status >= 400 || e.has_cors;

            if let Some(c_ts) = err.ts_ms {
                let delta = c_ts - e.ended_ms;
                if !(-250..=3000).contains(&delta) {
                    continue;
                }
                let mut score = 0i64;
                if is_failed {
                    score += 100;
                }
                if e.has_cors {
                    score += 30;
                }
                if url_match {
                    score += 50;
                }
                if score == 0 && e.time_ms < 500.0 {
                    continue;
                }
                score -= (delta.abs() / 100).min(30);
                if best.map(|(_, bs, _)| score > bs).unwrap_or(true) {
                    best = Some((e, score, delta));
                }
            } else if url_match && is_failed {
                best = Some((e, 150, 0));
                break;
            }
        }

        if let Some((e, _, delta_ms)) = best {
            let display_msg = if redact {
                scrub_line(&err.message).0
            } else {
                err.message.clone()
            };
            let sev = if e.status == 0 || e.status >= 500 || e.has_cors {
                "CRITICAL"
            } else {
                "HIGH"
            };
            findings.push(HarFinding {
                rule_id: "HAR-CONSOLE-CORR",
                severity: sev,
                entry_index: e.idx,
                method: e.method.clone(),
                url: e.display_url.clone(),
                status: e.status,
                time_ms: e.time_ms,
                detail: format!(
                    "correlated browser console {} ({:+}ms after response): {}",
                    err.level, delta_ms, display_msg
                ),
            });
        }
    }
}

fn extract_headers(val: Option<&JsonVal>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Some(arr) = val.and_then(|v| v.as_arr()) else {
        return out;
    };
    for h in arr {
        let name = h
            .get("name")
            .and_then(|n| n.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let value = h
            .get("value")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if !name.is_empty() {
            out.push((name, value));
        }
    }
    out
}

pub fn format_har_text(rep: &HarReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "faultline har  entries={}  failed={}  transfer={}KB  findings={}\n",
        rep.total_entries,
        rep.failed_entries,
        rep.total_transfer_bytes / 1024,
        rep.findings.len()
    ));
    if rep.findings.is_empty() {
        out.push_str("\nno HAR waterfall hazards detected.\n");
        return out;
    }
    out.push('\n');
    for f in &rep.findings {
        out.push_str(&format!(
            "[{}] {:<12} #{} {} {} (status={}, {:.0}ms)\n  {}\n",
            f.severity, f.rule_id, f.entry_index, f.method, f.url, f.status, f.time_ms, f.detail
        ));
    }
    out
}

pub fn format_har_markdown(rep: &HarReport) -> String {
    let mut out = String::new();
    out.push_str("# HAR Waterfall Autopsy\n\n");
    out.push_str(&format!(
        "- Entries: `{}` (failed: `{}`, transfer: `{} KB`, redacted: `{}`)\n\n",
        rep.total_entries,
        rep.failed_entries,
        rep.total_transfer_bytes / 1024,
        rep.redacted
    ));
    for f in &rep.findings {
        out.push_str(&format!(
            "- **`{}` [{}]** `#{} {} {}` (`{}`): {}\n",
            f.rule_id, f.severity, f.entry_index, f.method, f.url, f.status, f.detail
        ));
    }
    out
}

pub fn format_har_json(rep: &HarReport) -> String {
    let mut items = Vec::new();
    for f in &rep.findings {
        items.push(format!(
            "    {{\"rule_id\":{},\"severity\":{},\"entry_index\":{},\"method\":{},\"url\":{},\"status\":{},\"time_ms\":{:.2},\"detail\":{}}}",
            escape_json(f.rule_id),
            escape_json(f.severity),
            f.entry_index,
            escape_json(&f.method),
            escape_json(&f.url),
            f.status,
            f.time_ms,
            escape_json(&f.detail)
        ));
    }
    format!(
        "{{\n  \"total_entries\": {},\n  \"failed_entries\": {},\n  \"total_transfer_bytes\": {},\n  \"secrets_found\": {},\n  \"redacted\": {},\n  \"findings\": [\n{}\n  ]\n}}\n",
        rep.total_entries,
        rep.failed_entries,
        rep.total_transfer_bytes,
        rep.secrets_found,
        rep.redacted,
        items.join(",\n")
    )
}
