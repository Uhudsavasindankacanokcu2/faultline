//! First-domino causal incident localizer for multiplexed log streams and OpenTelemetry (OTLP) JSON.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::drain::DrainTree;
use crate::json::{escape_json, parse_json, JsonVal};
use crate::parse::{parse_logs, LogEvent, LogLevel};
use crate::redact::scrub_secrets;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CausalRole {
    FirstDomino,
    Propagation,
    CascadeNoise,
}

impl CausalRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            CausalRole::FirstDomino => "FIRST_DOMINO",
            CausalRole::Propagation => "PROPAGATION",
            CausalRole::CascadeNoise => "CASCADE_NOISE",
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            CausalRole::FirstDomino => "error",
            CausalRole::Propagation => "warning",
            CausalRole::CascadeNoise => "note",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CausalNode {
    pub role: CausalRole,
    pub service: String,
    pub level: LogLevel,
    pub line_no: usize,
    pub ts_ms: Option<i64>,
    pub delta_ms: Option<i64>,
    pub count: usize,
    pub trace_id: Option<String>,
    pub template: String,
    pub sample: String,
    pub stack: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct TraceReport {
    pub input_kind: String,
    pub total_events: usize,
    pub total_templates: usize,
    pub error_events: usize,
    pub redacted_secrets: usize,
    pub changepoint_line: Option<usize>,
    pub compression_pct: f64,
    pub nodes: Vec<CausalNode>,
}

pub fn analyze_trace(raw_input: &str, redact: bool) -> TraceReport {
    let (input, redacted_secrets) = if redact {
        scrub_secrets(raw_input)
    } else {
        (raw_input.to_string(), 0)
    };

    // Detect OTLP JSON (resourceSpans)
    let trimmed = input.trim();
    if trimmed.starts_with('{') && trimmed.contains("\"resourceSpans\"") {
        if let Ok(val) = parse_json(trimmed) {
            if val.get("resourceSpans").is_some() {
                return analyze_otlp_spans(&val, redacted_secrets);
            }
        }
    }

    let events = parse_logs(&input);
    analyze_log_events(&events, redacted_secrets)
}

#[derive(Debug, Clone)]
struct OtlpSpan {
    trace_id: String,
    span_id: String,
    parent_span_id: String,
    service: String,
    name: String,
    start_ms: i64,
    end_ms: i64,
    is_error: bool,
    status_msg: String,
}

fn analyze_otlp_spans(root: &JsonVal, redacted_secrets: usize) -> TraceReport {
    let mut spans: Vec<OtlpSpan> = Vec::new();

    if let Some(res_spans) = root.get("resourceSpans").and_then(|v| v.as_arr()) {
        for rs in res_spans {
            let mut service = "unknown".to_string();
            if let Some(attrs) = rs
                .get("resource")
                .and_then(|r| r.get("attributes"))
                .and_then(|a| a.as_arr())
            {
                for attr in attrs {
                    if attr.get("key").and_then(|k| k.as_str()) == Some("service.name") {
                        if let Some(sv) = attr
                            .get("value")
                            .and_then(|v| v.get("stringValue"))
                            .and_then(|s| s.as_str())
                        {
                            service = sv.to_string();
                        }
                    }
                }
            }
            if let Some(scope_spans) = rs.get("scopeSpans").and_then(|v| v.as_arr()) {
                for ss in scope_spans {
                    if let Some(span_arr) = ss.get("spans").and_then(|v| v.as_arr()) {
                        for sp in span_arr {
                            let trace_id = sp
                                .get("traceId")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let span_id = sp
                                .get("spanId")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let parent_span_id = sp
                                .get("parentSpanId")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let name = sp
                                .get("name")
                                .and_then(|v| v.as_str())
                                .unwrap_or("span")
                                .to_string();
                            let start_ns = sp
                                .get("startTimeUnixNano")
                                .and_then(|v| v.as_i64())
                                .unwrap_or(0);
                            let end_ns = sp
                                .get("endTimeUnixNano")
                                .and_then(|v| v.as_i64())
                                .unwrap_or(start_ns);
                            let status = sp.get("status");
                            let code_num = status
                                .and_then(|s| s.get("code"))
                                .and_then(|c| c.as_i64())
                                .unwrap_or(0);
                            let code_str = status
                                .and_then(|s| s.get("code"))
                                .and_then(|c| c.as_str())
                                .unwrap_or("");
                            let status_msg = status
                                .and_then(|s| s.get("message"))
                                .and_then(|m| m.as_str())
                                .unwrap_or("")
                                .to_string();
                            let is_error = code_num == 2
                                || code_str.eq_ignore_ascii_case("STATUS_CODE_ERROR")
                                || code_str.eq_ignore_ascii_case("ERROR");
                            spans.push(OtlpSpan {
                                trace_id,
                                span_id,
                                parent_span_id,
                                service: service.clone(),
                                name,
                                start_ms: start_ns / 1_000_000,
                                end_ms: end_ns / 1_000_000,
                                is_error,
                                status_msg,
                            });
                        }
                    }
                }
            }
        }
    }

    let total_events = spans.len();
    let error_spans: Vec<&OtlpSpan> = spans.iter().filter(|s| s.is_error).collect();
    let error_ids: BTreeSet<&str> = error_spans.iter().map(|s| s.span_id.as_str()).collect();
    let mut parents_with_error_child: BTreeSet<&str> = BTreeSet::new();
    for sp in &error_spans {
        if !sp.parent_span_id.is_empty() && error_ids.contains(sp.parent_span_id.as_str()) {
            parents_with_error_child.insert(sp.parent_span_id.as_str());
        }
    }

    // Leaf error spans (no failing child span) are the deepest causal root failures
    let mut leaf_errors: Vec<&OtlpSpan> = error_spans
        .iter()
        .copied()
        .filter(|s| !parents_with_error_child.contains(s.span_id.as_str()))
        .collect();
    leaf_errors.sort_by_key(|s| s.start_ms);

    let root_ts = leaf_errors.first().map(|s| s.start_ms);
    let mut nodes = Vec::new();
    let mut emitted_ids = BTreeSet::new();

    for (i, sp) in leaf_errors.iter().enumerate() {
        emitted_ids.insert(sp.span_id.as_str());
        let dur = (sp.end_ms - sp.start_ms).max(0);
        let msg = if sp.status_msg.is_empty() {
            format!("span '{}' failed ({}ms)", sp.name, dur)
        } else {
            format!("span '{}': {} ({}ms)", sp.name, sp.status_msg, dur)
        };
        nodes.push(CausalNode {
            role: if i == 0 {
                CausalRole::FirstDomino
            } else {
                CausalRole::Propagation
            },
            service: sp.service.clone(),
            level: LogLevel::Error,
            line_no: i + 1,
            ts_ms: Some(sp.start_ms),
            delta_ms: root_ts.map(|r| sp.start_ms - r),
            count: 1,
            trace_id: if sp.trace_id.is_empty() {
                None
            } else {
                Some(sp.trace_id.clone())
            },
            template: format!("otlp:{} {}", sp.service, sp.name),
            sample: msg,
            stack: Vec::new(),
            reason: if i == 0 {
                "deepest failing leaf span in OTLP trace tree".to_string()
            } else {
                "concurrent leaf failing span".to_string()
            },
        });
    }

    let mut prop_spans: Vec<&OtlpSpan> = error_spans
        .iter()
        .copied()
        .filter(|s| !emitted_ids.contains(s.span_id.as_str()))
        .collect();
    prop_spans.sort_by_key(|s| s.start_ms);

    for sp in prop_spans {
        let dur = (sp.end_ms - sp.start_ms).max(0);
        let msg = if sp.status_msg.is_empty() {
            format!("upstream span '{}' errored ({}ms)", sp.name, dur)
        } else {
            format!("upstream span '{}': {} ({}ms)", sp.name, sp.status_msg, dur)
        };
        nodes.push(CausalNode {
            role: CausalRole::Propagation,
            service: sp.service.clone(),
            level: LogLevel::Error,
            line_no: nodes.len() + 1,
            ts_ms: Some(sp.start_ms),
            delta_ms: root_ts.map(|r| sp.start_ms - r),
            count: 1,
            trace_id: if sp.trace_id.is_empty() {
                None
            } else {
                Some(sp.trace_id.clone())
            },
            template: format!("otlp:{} {}", sp.service, sp.name),
            sample: msg,
            stack: Vec::new(),
            reason: "ancestor span propagated child span error".to_string(),
        });
    }

    let total_templates = nodes.len();
    let compression_pct = if total_events > 0 {
        (1.0 - (total_templates as f64 / total_events as f64)).max(0.0) * 100.0
    } else {
        0.0
    };

    TraceReport {
        input_kind: "otlp-json".to_string(),
        total_events,
        total_templates,
        error_events: error_spans.len(),
        redacted_secrets,
        changepoint_line: nodes.first().map(|n| n.line_no),
        compression_pct,
        nodes,
    }
}

fn analyze_log_events(events: &[LogEvent], redacted_secrets: usize) -> TraceReport {
    let mut tree = DrainTree::new();
    let cids = tree.ingest_all(events);
    let total_events = events.len();
    let total_templates = tree.clusters.len();
    let error_events = events.iter().filter(|e| e.level.is_problem()).count();

    let changepoint_line = detect_error_changepoint(events);

    // Map each cluster to its first problem event
    let mut first_event_by_cluster: HashMap<usize, &LogEvent> = HashMap::new();
    for (ev, &cid) in events.iter().zip(cids.iter()) {
        if ev.level.is_problem() {
            first_event_by_cluster.entry(cid).or_insert(ev);
        }
    }

    let mut problem_cids: Vec<usize> = first_event_by_cluster.keys().copied().collect();
    problem_cids.sort_by(|&a, &b| {
        let ea = first_event_by_cluster[&a];
        let eb = first_event_by_cluster[&b];
        ea.ts_ms
            .cmp(&eb.ts_ms)
            .then_with(|| ea.line_no.cmp(&eb.line_no))
    });

    // Pick First Domino: earliest high-signal problem near or before changepoint,
    // preferring root-cause indicators (panic/oom/pool exhausted/refused/deadlock/fatal) over pure retry/502 cascades.
    let first_domino_cid = pick_first_domino(&problem_cids, &first_event_by_cluster, &tree);

    let root_ev = first_domino_cid.and_then(|cid| first_event_by_cluster.get(&cid).copied());
    let root_ts = root_ev.and_then(|e| e.ts_ms);
    let root_trace = root_ev.and_then(|e| e.trace_id.as_deref());
    let root_service = root_ev.map(|e| e.service.as_str()).unwrap_or("");

    let mut nodes: Vec<CausalNode> = Vec::new();

    if let Some(root_cid) = first_domino_cid {
        let cl = &tree.clusters[root_cid];
        let ev = first_event_by_cluster[&root_cid];
        nodes.push(CausalNode {
            role: CausalRole::FirstDomino,
            service: ev.service.clone(),
            level: cl.max_level,
            line_no: ev.line_no,
            ts_ms: ev.ts_ms,
            delta_ms: Some(0),
            count: cl.count,
            trace_id: ev.trace_id.clone(),
            template: cl.template_str(),
            sample: ev.message.clone(),
            stack: cl.sample_stack.clone(),
            reason: format!(
                "earliest root failure template (line {}, {} occurrence(s))",
                ev.line_no, cl.count
            ),
        });
    }

    let mut seen_services: BTreeSet<String> = BTreeSet::new();
    if !root_service.is_empty() {
        seen_services.insert(root_service.to_string());
    }

    for cid in problem_cids {
        if Some(cid) == first_domino_cid {
            continue;
        }
        let cl = &tree.clusters[cid];
        let ev = first_event_by_cluster[&cid];
        let delta_ms = match (root_ts, ev.ts_ms) {
            (Some(r), Some(t)) => Some(t - r),
            _ => None,
        };
        let same_trace = root_trace.is_some() && ev.trace_id.as_deref() == root_trace;
        let is_retry_storm = is_cascade_symptom(&ev.message) && cl.count >= 3;
        let new_service = seen_services.insert(ev.service.clone());

        let (role, reason) = if is_retry_storm && !same_trace {
            (
                CausalRole::CascadeNoise,
                format!("downstream retry/5xx cascade collapsed ({}x)", cl.count),
            )
        } else if same_trace {
            (
                CausalRole::Propagation,
                format!(
                    "correlated via trace_id={} after first domino",
                    ev.trace_id.as_deref().unwrap_or("")
                ),
            )
        } else if new_service {
            (
                CausalRole::Propagation,
                format!("service '{}' began failing after first domino", ev.service),
            )
        } else if cl.count >= 5 || is_cascade_symptom(&ev.message) {
            (
                CausalRole::CascadeNoise,
                format!("repeated secondary failure ({}x)", cl.count),
            )
        } else {
            (
                CausalRole::Propagation,
                format!("subsequent error template ({}x)", cl.count),
            )
        };

        nodes.push(CausalNode {
            role,
            service: ev.service.clone(),
            level: cl.max_level,
            line_no: ev.line_no,
            ts_ms: ev.ts_ms,
            delta_ms,
            count: cl.count,
            trace_id: ev.trace_id.clone(),
            template: cl.template_str(),
            sample: ev.message.clone(),
            stack: cl.sample_stack.clone(),
            reason,
        });
    }

    let compression_pct = if total_events > 0 {
        (1.0 - (total_templates as f64 / total_events as f64)).max(0.0) * 100.0
    } else {
        0.0
    };

    TraceReport {
        input_kind: "log-stream".to_string(),
        total_events,
        total_templates,
        error_events,
        redacted_secrets,
        changepoint_line,
        compression_pct,
        nodes,
    }
}

fn pick_first_domino(
    problem_cids: &[usize],
    first_event_by_cluster: &HashMap<usize, &LogEvent>,
    tree: &DrainTree,
) -> Option<usize> {
    if problem_cids.is_empty() {
        return None;
    }
    let earliest_ts = first_event_by_cluster[&problem_cids[0]].ts_ms;
    let earliest_line = first_event_by_cluster[&problem_cids[0]].line_no;

    // Look within the initial failure onset window (first 2 seconds or first 25 lines of failures)
    let mut best_cid = problem_cids[0];
    let mut best_score = f64::NEG_INFINITY;

    for (rank, &cid) in problem_cids.iter().enumerate() {
        let ev = first_event_by_cluster[&cid];
        let cl = &tree.clusters[cid];
        let within_window = match (earliest_ts, ev.ts_ms) {
            (Some(t0), Some(t)) => (t - t0) <= 2_000,
            _ => ev.line_no.saturating_sub(earliest_line) <= 25,
        };
        if !within_window && rank > 0 {
            break;
        }
        let mut score = 100.0 - (rank as f64 * 12.0);
        if cl.max_level == LogLevel::Fatal {
            score += 35.0;
        }
        if is_root_cause_indicator(&ev.message) {
            score += 25.0;
        }
        if is_cascade_symptom(&ev.message) {
            score -= 30.0;
        }
        if !cl.sample_stack.is_empty() {
            score += 10.0;
        }
        if score > best_score {
            best_score = score;
            best_cid = cid;
        }
    }
    Some(best_cid)
}

fn is_root_cause_indicator(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    m.contains("panic")
        || m.contains("oom")
        || m.contains("out of memory")
        || m.contains("pool exhausted")
        || m.contains("deadlock")
        || m.contains("no space left")
        || m.contains("permission denied")
        || m.contains("certificate expired")
        || m.contains("null pointer")
        || m.contains("segfault")
        || m.contains("connection refused")
        || m.contains("econnrefused")
        || m.contains("too many open files")
}

fn is_cascade_symptom(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    m.contains("retry")
        || m.contains("retrying")
        || m.contains("502")
        || m.contains("503")
        || m.contains("504")
        || m.contains("bad gateway")
        || m.contains("service unavailable")
        || m.contains("circuit breaker open")
        || m.contains("upstream timed out")
}

/// Sliding-window CUSUM / z-score changepoint detector over error density.
fn detect_error_changepoint(events: &[LogEvent]) -> Option<usize> {
    if events.is_empty() {
        return None;
    }
    let window = (events.len() / 20).clamp(5, 100);
    let mut buckets: Vec<(usize, usize)> = Vec::new(); // (first_line, err_count)
    let mut i = 0;
    while i < events.len() {
        let end = (i + window).min(events.len());
        let errs = events[i..end]
            .iter()
            .filter(|e| e.level.is_problem())
            .count();
        buckets.push((events[i].line_no, errs));
        i = end;
    }
    if buckets.len() < 2 {
        return events
            .iter()
            .find(|e| e.level.is_problem())
            .map(|e| e.line_no);
    }

    let mean = buckets.iter().map(|b| b.1 as f64).sum::<f64>() / buckets.len() as f64;
    let var = buckets
        .iter()
        .map(|b| {
            let d = b.1 as f64 - mean;
            d * d
        })
        .sum::<f64>()
        / buckets.len() as f64;
    let std = var.sqrt().max(0.5);

    let mut cusum = 0.0_f64;
    for (line, cnt) in &buckets {
        let z = (*cnt as f64 - mean) / std;
        cusum = (cusum + z - 0.5).max(0.0);
        if *cnt > 0 && (z >= 1.5 || cusum >= 2.0) {
            return events
                .iter()
                .find(|e| e.line_no >= *line && e.level.is_problem())
                .map(|e| e.line_no);
        }
    }
    events
        .iter()
        .find(|e| e.level.is_problem())
        .map(|e| e.line_no)
}

pub fn format_trace_text(rep: &TraceReport, budget_tokens: usize) -> String {
    let char_budget = budget_tokens.saturating_mul(4).max(400);
    let mut out = String::new();
    out.push_str(&format!(
        "faultline trace [{}]  events={}  templates={} ({:.1}% compressed)  errors={}",
        rep.input_kind,
        rep.total_events,
        rep.total_templates,
        rep.compression_pct,
        rep.error_events
    ));
    if rep.redacted_secrets > 0 {
        out.push_str(&format!("  redacted={}", rep.redacted_secrets));
    }
    out.push('\n');
    if let Some(cp) = rep.changepoint_line {
        out.push_str(&format!("  error changepoint onset: line {}\n", cp));
    }
    if rep.nodes.is_empty() {
        out.push_str("\nno error or fatal causal chains detected.\n");
        return out;
    }

    out.push('\n');
    let mut omitted = 0usize;
    for node in &rep.nodes {
        let delta = match node.delta_ms {
            Some(0) => "T+0ms".to_string(),
            Some(d) if d > 0 => format!("T+{}ms", d),
            Some(d) => format!("T{}ms", d),
            None => format!("line {}", node.line_no),
        };
        let mut block = format!(
            "[{}] {}  svc={}  lvl={}  count={}x  line={}\n  reason:   {}\n  template: {}\n  sample:   {}\n",
            node.role.as_str(),
            delta,
            node.service,
            node.level.as_str(),
            node.count,
            node.line_no,
            node.reason,
            node.template,
            truncate_chars(&node.sample, 180)
        );
        if let Some(ref tid) = node.trace_id {
            block.push_str(&format!("  trace_id: {}\n", tid));
        }
        for sl in node.stack.iter().take(4) {
            block.push_str(&format!("    | {}\n", truncate_chars(sl, 140)));
        }
        block.push('\n');

        if out.len() + block.len() > char_budget && node.role != CausalRole::FirstDomino {
            omitted += 1;
            continue;
        }
        out.push_str(&block);
    }
    if omitted > 0 {
        out.push_str(&format!(
            "... omitted {} lower-priority cascade node(s) due to --budget {} tokens\n",
            omitted, budget_tokens
        ));
    }
    out
}

pub fn format_trace_markdown(rep: &TraceReport, budget_tokens: usize) -> String {
    let char_budget = budget_tokens.saturating_mul(4).max(400);
    let mut out = String::new();
    out.push_str("# Incident Root-Cause Packet\n\n");
    out.push_str(&format!(
        "- Input: `{}` ({} events -> {} templates, {:.1}% reduction, {} error events)\n",
        rep.input_kind,
        rep.total_events,
        rep.total_templates,
        rep.compression_pct,
        rep.error_events
    ));
    if let Some(cp) = rep.changepoint_line {
        out.push_str(&format!("- Error changepoint onset: line `{}`\n", cp));
    }
    if rep.redacted_secrets > 0 {
        out.push_str(&format!("- Secrets redacted: `{}`\n", rep.redacted_secrets));
    }
    out.push('\n');

    if rep.nodes.is_empty() {
        out.push_str("No error or fatal causal chain detected.\n");
        return out;
    }

    for node in &rep.nodes {
        let delta = match node.delta_ms {
            Some(d) if d >= 0 => format!("T+{}ms", d),
            Some(d) => format!("T{}ms", d),
            None => format!("L{}", node.line_no),
        };
        let mut block = format!(
            "## `{}` {} (`{}`, {}x, line {})\n\n- Why: {}\n- Template: `{}`\n- Sample: `{}`\n",
            node.role.as_str(),
            delta,
            node.service,
            node.count,
            node.line_no,
            node.reason,
            node.template,
            truncate_chars(&node.sample, 180)
        );
        if !node.stack.is_empty() {
            block.push_str("\n```text\n");
            for sl in node.stack.iter().take(6) {
                block.push_str(sl);
                block.push('\n');
            }
            block.push_str("```\n");
        }
        block.push('\n');
        if out.len() + block.len() > char_budget && node.role != CausalRole::FirstDomino {
            break;
        }
        out.push_str(&block);
    }
    out
}

pub fn format_trace_json(rep: &TraceReport) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!(
        "  \"input_kind\": {},\n",
        escape_json(&rep.input_kind)
    ));
    out.push_str(&format!("  \"total_events\": {},\n", rep.total_events));
    out.push_str(&format!(
        "  \"total_templates\": {},\n",
        rep.total_templates
    ));
    out.push_str(&format!("  \"error_events\": {},\n", rep.error_events));
    out.push_str(&format!(
        "  \"redacted_secrets\": {},\n",
        rep.redacted_secrets
    ));
    out.push_str(&format!(
        "  \"compression_pct\": {:.2},\n",
        rep.compression_pct
    ));
    match rep.changepoint_line {
        Some(cp) => out.push_str(&format!("  \"changepoint_line\": {},\n", cp)),
        None => out.push_str("  \"changepoint_line\": null,\n"),
    }
    out.push_str("  \"nodes\": [\n");
    for (idx, n) in rep.nodes.iter().enumerate() {
        out.push_str("    {\n");
        out.push_str(&format!(
            "      \"role\": {},\n",
            escape_json(n.role.as_str())
        ));
        out.push_str(&format!(
            "      \"service\": {},\n",
            escape_json(&n.service)
        ));
        out.push_str(&format!(
            "      \"level\": {},\n",
            escape_json(n.level.as_str())
        ));
        out.push_str(&format!("      \"line\": {},\n", n.line_no));
        match n.delta_ms {
            Some(d) => out.push_str(&format!("      \"delta_ms\": {},\n", d)),
            None => out.push_str("      \"delta_ms\": null,\n"),
        }
        out.push_str(&format!("      \"count\": {},\n", n.count));
        match &n.trace_id {
            Some(t) => out.push_str(&format!("      \"trace_id\": {},\n", escape_json(t))),
            None => out.push_str("      \"trace_id\": null,\n"),
        }
        out.push_str(&format!(
            "      \"template\": {},\n",
            escape_json(&n.template)
        ));
        out.push_str(&format!("      \"sample\": {},\n", escape_json(&n.sample)));
        out.push_str(&format!("      \"reason\": {}\n", escape_json(&n.reason)));
        out.push_str(if idx + 1 < rep.nodes.len() {
            "    },\n"
        } else {
            "    }\n"
        });
    }
    out.push_str("  ]\n}\n");
    out
}

pub fn format_trace_sarif(path: &str, rep: &TraceReport) -> String {
    let mut results = Vec::new();
    for n in &rep.nodes {
        let rule_id = match n.role {
            CausalRole::FirstDomino => "FAULT-FIRST-DOMINO",
            CausalRole::Propagation => "FAULT-PROPAGATION",
            CausalRole::CascadeNoise => "FAULT-CASCADE",
        };
        let msg = format!(
            "[{}] {} ({}x): {}",
            n.service,
            n.reason,
            n.count,
            truncate_chars(&n.sample, 160)
        );
        results.push(format!(
            "        {{\"ruleId\":{},\"level\":{},\"message\":{{\"text\":{}}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":{}}},\"region\":{{\"startLine\":{}}}}}}}]}}",
            escape_json(rule_id),
            escape_json(n.role.sarif_level()),
            escape_json(&msg),
            escape_json(path),
            n.line_no.max(1)
        ));
    }

    let mut rules_map = BTreeMap::new();
    rules_map.insert(
        "FAULT-FIRST-DOMINO",
        "Earliest root failure triggering incident cascade",
    );
    rules_map.insert(
        "FAULT-PROPAGATION",
        "Downstream service or trace propagation error",
    );
    rules_map.insert(
        "FAULT-CASCADE",
        "Repeated retry or 5xx cascade noise collapsed by template",
    );
    let rules_json: Vec<String> = rules_map
        .iter()
        .map(|(id, desc)| {
            format!(
                "          {{\"id\":{},\"shortDescription\":{{\"text\":{}}}}}",
                escape_json(id),
                escape_json(desc)
            )
        })
        .collect();

    format!(
        "{{\n  \"version\": \"2.1.0\",\n  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n  \"runs\": [\n    {{\n      \"tool\": {{\n        \"driver\": {{\n          \"name\": \"faultline\",\n          \"version\": \"1.0.0\",\n          \"rules\": [\n{}\n          ]\n        }}\n      }},\n      \"results\": [\n{}\n      ]\n    }}\n  ]\n}}\n",
        rules_json.join(",\n"),
        results.join(",\n")
    )
}

fn truncate_chars(s: &str, max: usize) -> String {
    let mut out: String = s.chars().take(max).collect();
    if s.chars().count() > max {
        out.push_str("...");
    }
    out
}
