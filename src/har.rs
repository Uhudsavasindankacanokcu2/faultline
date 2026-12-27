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
        if (method.eq_ignore_ascii_case("OPTIONS") && (status == 0 || status >= 400 || !has_acao))
            || (has_origin && !has_acao && (status == 0 || status >= 400))
        {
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

    Ok(HarReport {
        total_entries: entries.len(),
        failed_entries,
        total_transfer_bytes,
        secrets_found,
        redacted: redact,
        findings,
    })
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
