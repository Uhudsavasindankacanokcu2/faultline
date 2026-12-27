//! Pass-vs-fail structural log differ using a shared Drain template tree.

use std::collections::HashMap;

use crate::drain::DrainTree;
use crate::json::escape_json;
use crate::parse::{parse_logs, LogLevel};
use crate::redact::scrub_secrets;

#[derive(Debug, Clone)]
pub struct DiffEntry {
    pub template: String,
    pub level: LogLevel,
    pub pass_count: usize,
    pub fail_count: usize,
    pub fail_first_line: usize,
    pub pass_p95_ms: Option<f64>,
    pub fail_p95_ms: Option<f64>,
    pub sample: String,
}

#[derive(Debug, Clone)]
pub struct DiffReport {
    pub pass_events: usize,
    pub fail_events: usize,
    pub shared_templates: usize,
    pub last_reached_milestone: Option<String>,
    pub new_in_fail: Vec<DiffEntry>,
    pub missing_in_fail: Vec<DiffEntry>,
    pub regressions: Vec<DiffEntry>,
}

pub fn diff_logs(pass_raw: &str, fail_raw: &str, redact: bool) -> DiffReport {
    let pass_text = if redact {
        scrub_secrets(pass_raw).0
    } else {
        pass_raw.to_string()
    };
    let fail_text = if redact {
        scrub_secrets(fail_raw).0
    } else {
        fail_raw.to_string()
    };

    let pass_events = parse_logs(&pass_text);
    let fail_events = parse_logs(&fail_text);

    let mut tree = DrainTree::new();
    let pass_cids = tree.ingest_all(&pass_events);
    let fail_cids = tree.ingest_all(&fail_events);

    let mut pass_counts: HashMap<usize, usize> = HashMap::new();
    let mut pass_durs: HashMap<usize, Vec<f64>> = HashMap::new();
    let mut pass_first_pos: HashMap<usize, usize> = HashMap::new();
    for (idx, &cid) in pass_cids.iter().enumerate() {
        *pass_counts.entry(cid).or_insert(0) += 1;
        pass_first_pos.entry(cid).or_insert(idx);
        if let Some(d) = pass_events[idx].duration_ms {
            pass_durs.entry(cid).or_default().push(d);
        }
    }

    let mut fail_counts: HashMap<usize, usize> = HashMap::new();
    let mut fail_durs: HashMap<usize, Vec<f64>> = HashMap::new();
    let mut fail_first_line: HashMap<usize, usize> = HashMap::new();
    let mut fail_sample: HashMap<usize, String> = HashMap::new();
    for (idx, &cid) in fail_cids.iter().enumerate() {
        *fail_counts.entry(cid).or_insert(0) += 1;
        fail_first_line
            .entry(cid)
            .or_insert(fail_events[idx].line_no);
        fail_sample
            .entry(cid)
            .or_insert_with(|| fail_events[idx].message.clone());
        if let Some(d) = fail_events[idx].duration_ms {
            fail_durs.entry(cid).or_default().push(d);
        }
    }

    let mut new_in_fail = Vec::new();
    let mut missing_in_fail = Vec::new();
    let mut regressions = Vec::new();
    let mut shared_templates = 0usize;

    let mut missing_with_pos: Vec<(usize, DiffEntry)> = Vec::new();

    for cl in &tree.clusters {
        let pc = *pass_counts.get(&cl.id).unwrap_or(&0);
        let fc = *fail_counts.get(&cl.id).unwrap_or(&0);
        let p95_pass = pass_durs.get(&cl.id).and_then(|v| calc_p95(v));
        let p95_fail = fail_durs.get(&cl.id).and_then(|v| calc_p95(v));
        let fline = *fail_first_line.get(&cl.id).unwrap_or(&0);
        let sample = fail_sample
            .get(&cl.id)
            .cloned()
            .unwrap_or_else(|| cl.sample.clone());

        if pc == 0 && fc > 0 {
            new_in_fail.push(DiffEntry {
                template: cl.template_str(),
                level: cl.max_level,
                pass_count: 0,
                fail_count: fc,
                fail_first_line: fline,
                pass_p95_ms: None,
                fail_p95_ms: p95_fail,
                sample,
            });
        } else if pc > 0 && fc == 0 {
            let pos = *pass_first_pos.get(&cl.id).unwrap_or(&0);
            missing_with_pos.push((
                pos,
                DiffEntry {
                    template: cl.template_str(),
                    level: cl.max_level,
                    pass_count: pc,
                    fail_count: 0,
                    fail_first_line: 0,
                    pass_p95_ms: p95_pass,
                    fail_p95_ms: None,
                    sample: cl.sample.clone(),
                },
            ));
        } else if pc > 0 && fc > 0 {
            shared_templates += 1;
            let freq_ratio = fc as f64 / pc as f64;
            let lat_spike = match (p95_pass, p95_fail) {
                (Some(a), Some(b)) if a > 0.0 && b >= 10.0 => (b / a) >= 2.5,
                _ => false,
            };
            if (freq_ratio >= 3.0 && fc >= 3) || lat_spike {
                regressions.push(DiffEntry {
                    template: cl.template_str(),
                    level: cl.max_level,
                    pass_count: pc,
                    fail_count: fc,
                    fail_first_line: fline,
                    pass_p95_ms: p95_pass,
                    fail_p95_ms: p95_fail,
                    sample,
                });
            }
        }
    }

    // Sort new_in_fail: problems first, then earliest line in fail.log
    new_in_fail.sort_by(|a, b| {
        b.level
            .cmp(&a.level)
            .then_with(|| a.fail_first_line.cmp(&b.fail_first_line))
    });

    // Sort missing milestones in execution order of pass.log
    missing_with_pos.sort_by_key(|(pos, _)| *pos);
    let first_missing_pos = missing_with_pos.first().map(|(pos, _)| *pos);
    for (_, entry) in missing_with_pos {
        missing_in_fail.push(entry);
    }

    // Last Reached Milestone: last template executed in pass.log before the first missing milestone
    // that also ran in fail.log
    let last_reached_milestone = if let Some(cut) = first_missing_pos {
        let mut best: Option<String> = None;
        for (idx, &cid) in pass_cids.iter().enumerate() {
            if idx >= cut {
                break;
            }
            if *fail_counts.get(&cid).unwrap_or(&0) > 0 {
                best = Some(tree.clusters[cid].template_str());
            }
        }
        best
    } else {
        None
    };

    DiffReport {
        pass_events: pass_events.len(),
        fail_events: fail_events.len(),
        shared_templates,
        last_reached_milestone,
        new_in_fail,
        missing_in_fail,
        regressions,
    }
}

fn calc_p95(vals: &[f64]) -> Option<f64> {
    if vals.is_empty() {
        return None;
    }
    let mut s = vals.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = ((s.len() - 1) as f64 * 0.95).round() as usize;
    s.get(idx).copied()
}

pub fn format_diff_text(rep: &DiffReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "faultline diff  pass_events={}  fail_events={}  shared_templates={}\n",
        rep.pass_events, rep.fail_events, rep.shared_templates
    ));
    if let Some(ref m) = rep.last_reached_milestone {
        out.push_str(&format!("  last reached milestone: {}\n", m));
    }

    out.push_str(&format!("\n+ NEW IN FAIL ({})\n", rep.new_in_fail.len()));
    if rep.new_in_fail.is_empty() {
        out.push_str("  (none)\n");
    } else {
        for e in rep.new_in_fail.iter().take(20) {
            out.push_str(&format!(
                "  [{}] {:>4}x  L{:<5}  {}\n",
                e.level.as_str(),
                e.fail_count,
                e.fail_first_line,
                e.template
            ));
        }
    }

    out.push_str(&format!(
        "\n- MISSING MILESTONES ({})\n",
        rep.missing_in_fail.len()
    ));
    if rep.missing_in_fail.is_empty() {
        out.push_str("  (none)\n");
    } else {
        for e in rep.missing_in_fail.iter().take(15) {
            out.push_str(&format!(
                "  ({:>4}x in pass)  {}\n",
                e.pass_count, e.template
            ));
        }
    }

    out.push_str(&format!(
        "\n~ VOLUME / LATENCY REGRESSIONS ({})\n",
        rep.regressions.len()
    ));
    if rep.regressions.is_empty() {
        out.push_str("  (none)\n");
    } else {
        for e in rep.regressions.iter().take(15) {
            let lat = match (e.pass_p95_ms, e.fail_p95_ms) {
                (Some(a), Some(b)) => format!("  p95 {:.1}ms -> {:.1}ms", a, b),
                _ => String::new(),
            };
            out.push_str(&format!(
                "  {}x -> {}x{}  {}\n",
                e.pass_count, e.fail_count, lat, e.template
            ));
        }
    }
    out
}

pub fn format_diff_markdown(rep: &DiffReport) -> String {
    let mut out = String::new();
    out.push_str("# Structural Pass-vs-Fail Log Diff\n\n");
    out.push_str(&format!(
        "- Events: pass `{}` vs fail `{}` (`{}` shared templates)\n",
        rep.pass_events, rep.fail_events, rep.shared_templates
    ));
    if let Some(ref m) = rep.last_reached_milestone {
        out.push_str(&format!("- Last reached milestone: `{}`\n", m));
    }
    out.push_str("\n## New in Failing Run\n\n");
    for e in rep.new_in_fail.iter().take(20) {
        out.push_str(&format!(
            "- `[{}]` line `{}` ({}x): `{}`\n",
            e.level.as_str(),
            e.fail_first_line,
            e.fail_count,
            e.template
        ));
    }
    out.push_str("\n## Missing Milestones\n\n");
    for e in rep.missing_in_fail.iter().take(15) {
        out.push_str(&format!(
            "- ({}x in pass): `{}`\n",
            e.pass_count, e.template
        ));
    }
    if !rep.regressions.is_empty() {
        out.push_str("\n## Volume & Latency Regressions\n\n");
        for e in rep.regressions.iter().take(15) {
            let lat = match (e.pass_p95_ms, e.fail_p95_ms) {
                (Some(a), Some(b)) => format!(", p95 `{:.1}ms -> {:.1}ms`", a, b),
                _ => String::new(),
            };
            out.push_str(&format!(
                "- `{}` -> `{}`x{}: `{}`\n",
                e.pass_count, e.fail_count, lat, e.template
            ));
        }
    }
    out
}

pub fn format_diff_json(rep: &DiffReport) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!("  \"pass_events\": {},\n", rep.pass_events));
    out.push_str(&format!("  \"fail_events\": {},\n", rep.fail_events));
    out.push_str(&format!(
        "  \"shared_templates\": {},\n",
        rep.shared_templates
    ));
    match &rep.last_reached_milestone {
        Some(m) => out.push_str(&format!(
            "  \"last_reached_milestone\": {},\n",
            escape_json(m)
        )),
        None => out.push_str("  \"last_reached_milestone\": null,\n"),
    }
    out.push_str(&format!(
        "  \"new_in_fail\": {},\n",
        entries_json(&rep.new_in_fail)
    ));
    out.push_str(&format!(
        "  \"missing_in_fail\": {},\n",
        entries_json(&rep.missing_in_fail)
    ));
    out.push_str(&format!(
        "  \"regressions\": {}\n",
        entries_json(&rep.regressions)
    ));
    out.push_str("}\n");
    out
}

fn entries_json(items: &[DiffEntry]) -> String {
    let mut parts = Vec::new();
    for e in items {
        let p95_p = e
            .pass_p95_ms
            .map(|v| format!("{:.2}", v))
            .unwrap_or_else(|| "null".to_string());
        let p95_f = e
            .fail_p95_ms
            .map(|v| format!("{:.2}", v))
            .unwrap_or_else(|| "null".to_string());
        parts.push(format!(
            "{{\"template\":{},\"level\":{},\"pass_count\":{},\"fail_count\":{},\"fail_first_line\":{},\"pass_p95_ms\":{},\"fail_p95_ms\":{}}}",
            escape_json(&e.template),
            escape_json(e.level.as_str()),
            e.pass_count,
            e.fail_count,
            e.fail_first_line,
            p95_p,
            p95_f
        ));
    }
    format!("[{}]", parts.join(","))
}
