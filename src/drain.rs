//! Drain fixed-depth parse-tree log template miner (He et al. Drain algorithm, pure Rust).

use std::collections::{BTreeSet, HashMap};

use crate::parse::{LogEvent, LogLevel};

const SIM_THRESHOLD: f64 = 0.55;
const MAX_DEPTH: usize = 3; // prefix layers after length bucket

#[derive(Debug, Clone)]
pub struct TemplateCluster {
    pub id: usize,
    pub tokens: Vec<String>,
    pub count: usize,
    pub max_level: LogLevel,
    pub services: BTreeSet<String>,
    pub first_line: usize,
    pub last_line: usize,
    pub first_ts: Option<i64>,
    pub last_ts: Option<i64>,
    pub sample: String,
    pub sample_stack: Vec<String>,
    pub durations_ms: Vec<f64>,
}

impl TemplateCluster {
    pub fn template_str(&self) -> String {
        self.tokens.join(" ")
    }

    pub fn p50_ms(&self) -> Option<f64> {
        percentile(&self.durations_ms, 0.50)
    }

    pub fn p95_ms(&self) -> Option<f64> {
        percentile(&self.durations_ms, 0.95)
    }
}

fn percentile(vals: &[f64], p: f64) -> Option<f64> {
    if vals.is_empty() {
        return None;
    }
    let mut sorted = vals.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted.get(idx).copied()
}

#[derive(Default)]
struct TreeNode {
    children: HashMap<String, TreeNode>,
    cluster_ids: Vec<usize>,
}

#[derive(Default)]
pub struct DrainTree {
    roots: HashMap<usize, TreeNode>, // keyed by token length
    pub clusters: Vec<TemplateCluster>,
}

impl DrainTree {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn ingest_all(&mut self, events: &[LogEvent]) -> Vec<usize> {
        events.iter().map(|ev| self.ingest(ev)).collect()
    }

    pub fn ingest(&mut self, ev: &LogEvent) -> usize {
        let norm_tokens = tokenize_and_mask(&ev.message);
        let len = norm_tokens.len();
        let node = self.roots.entry(len).or_default();

        let mut cur = node;
        let depth = MAX_DEPTH.min(len);
        for tok in norm_tokens.iter().take(depth) {
            let key = if is_wildcard_token(tok) {
                "<*>".to_string()
            } else {
                tok.clone()
            };
            cur = cur.children.entry(key).or_default();
        }

        // Find best matching cluster in leaf
        let mut best_cid: Option<usize> = None;
        let mut best_sim = -1.0_f64;
        for &cid in &cur.cluster_ids {
            let sim = token_similarity(&self.clusters[cid].tokens, &norm_tokens);
            if sim >= SIM_THRESHOLD && sim > best_sim {
                best_sim = sim;
                best_cid = Some(cid);
            }
        }

        if let Some(cid) = best_cid {
            let cl = &mut self.clusters[cid];
            for (slot, tok) in cl.tokens.iter_mut().zip(norm_tokens.iter()) {
                if slot != tok && slot != "<*>" {
                    *slot = "<*>".to_string();
                }
            }
            cl.count += 1;
            if ev.level > cl.max_level {
                cl.max_level = ev.level;
            }
            cl.services.insert(ev.service.clone());
            cl.last_line = ev.line_no;
            if cl.first_ts.is_none() {
                cl.first_ts = ev.ts_ms;
            }
            if let Some(ts) = ev.ts_ms {
                cl.last_ts = Some(ts);
            }
            if let Some(d) = ev.duration_ms {
                cl.durations_ms.push(d);
            }
            if cl.sample_stack.is_empty() && !ev.stack_lines.is_empty() {
                cl.sample_stack = ev.stack_lines.clone();
            }
            cid
        } else {
            let cid = self.clusters.len();
            let mut services = BTreeSet::new();
            services.insert(ev.service.clone());
            let mut durations_ms = Vec::new();
            if let Some(d) = ev.duration_ms {
                durations_ms.push(d);
            }
            self.clusters.push(TemplateCluster {
                id: cid,
                tokens: norm_tokens,
                count: 1,
                max_level: ev.level,
                services,
                first_line: ev.line_no,
                last_line: ev.line_no,
                first_ts: ev.ts_ms,
                last_ts: ev.ts_ms,
                sample: ev.message.clone(),
                sample_stack: ev.stack_lines.clone(),
                durations_ms,
            });
            cur.cluster_ids.push(cid);
            cid
        }
    }
}

pub fn tokenize_and_mask(msg: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in msg.split_whitespace() {
        let masked = mask_token(raw);
        out.push(masked);
    }
    if out.is_empty() {
        out.push("<EMPTY>".to_string());
    }
    out
}

fn mask_token(raw: &str) -> String {
    // Handle key=value pairs by preserving key and masking variable value
    if let Some((k, v)) = raw.split_once('=') {
        if !k.is_empty()
            && !v.is_empty()
            && k.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
        {
            let mv = mask_scalar(v.trim_matches(|c| c == '"' || c == '\'' || c == ','));
            return format!("{}={}", k, mv);
        }
    }
    mask_scalar(raw)
}

fn mask_scalar(raw: &str) -> String {
    let t = raw.trim_matches(|c| matches!(c, ',' | ';' | '(' | ')' | '[' | ']' | '"' | '\''));
    if t.is_empty() {
        return raw.to_string();
    }
    if is_uuid(t) {
        return "<UUID>".to_string();
    }
    if is_ipv4_or_port(t) {
        return "<IP>".to_string();
    }
    if is_hex_token(t) {
        return "<HEX>".to_string();
    }
    if is_duration_token(t) {
        return "<DUR>".to_string();
    }
    if t.starts_with("http://")
        || t.starts_with("https://")
        || t.starts_with('/')
        || (t.contains('/') && t.split('/').any(|seg| is_pure_number(seg) || is_uuid(seg)))
    {
        return normalize_url_path(t);
    }
    if is_pure_number(t) {
        return "<NUM>".to_string();
    }
    if t.len() >= 19
        && (t.as_bytes()[4] == b'-' || t.as_bytes()[4] == b'/')
        && (t.as_bytes()[10] == b'T' || t.as_bytes()[10] == b' ')
    {
        return "<TS>".to_string();
    }
    raw.to_string()
}

pub fn normalize_url_path(url: &str) -> String {
    let (base, _) = url.split_once('?').unwrap_or((url, ""));
    let (scheme_host, path) = if let Some(idx) = base.find("://") {
        let after = &base[idx + 3..];
        match after.find('/') {
            Some(slash) => (&base[..idx + 3 + slash], &after[slash..]),
            None => (base, ""),
        }
    } else {
        ("", base)
    };
    if path.is_empty() {
        return scheme_host.to_string();
    }
    let norm_segs: Vec<String> = path
        .split('/')
        .map(|seg| {
            if seg.is_empty() {
                String::new()
            } else if is_uuid(seg) {
                "<UUID>".to_string()
            } else if is_pure_number(seg) {
                "<NUM>".to_string()
            } else if seg.len() >= 16 && seg.bytes().all(|b| b.is_ascii_hexdigit()) {
                "<HEX>".to_string()
            } else {
                seg.to_string()
            }
        })
        .collect();
    format!("{}{}", scheme_host, norm_segs.join("/"))
}

fn is_wildcard_token(tok: &str) -> bool {
    tok.starts_with('<') && tok.ends_with('>')
}

fn token_similarity(tmpl: &[String], cand: &[String]) -> f64 {
    if tmpl.len() != cand.len() || tmpl.is_empty() {
        return 0.0;
    }
    let mut matched = 0usize;
    for (a, b) in tmpl.iter().zip(cand.iter()) {
        if a == "<*>" || a == b {
            matched += 1;
        }
    }
    matched as f64 / tmpl.len() as f64
}

fn is_uuid(s: &str) -> bool {
    if s.len() != 36 {
        return false;
    }
    let b = s.as_bytes();
    b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, &c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
}

fn is_ipv4_or_port(s: &str) -> bool {
    let host = s.split(':').next().unwrap_or(s);
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|p| p.parse::<u8>().is_ok())
}

fn is_hex_token(s: &str) -> bool {
    if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_hexdigit());
    }
    s.len() >= 16 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_duration_token(s: &str) -> bool {
    let num = s
        .strip_suffix("ms")
        .or_else(|| s.strip_suffix("us"))
        .or_else(|| s.strip_suffix("ns"))
        .or_else(|| s.strip_suffix('s'));
    match num {
        Some(n) if !n.is_empty() => n.bytes().all(|b| b.is_ascii_digit() || b == b'.'),
        _ => false,
    }
}

fn is_pure_number(s: &str) -> bool {
    let s = s.strip_prefix('-').unwrap_or(s);
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && s.bytes().any(|b| b.is_ascii_digit())
}
