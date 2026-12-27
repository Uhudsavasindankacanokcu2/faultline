//! Stdio JSON-RPC 2.0 Model Context Protocol (MCP) server for faultline.

use std::fs;
use std::io::{self, BufRead, Write};

use crate::causal::{analyze_trace, format_trace_markdown};
use crate::diff::{diff_logs, format_diff_markdown};
use crate::drain::DrainTree;
use crate::har::{analyze_har_with_console, format_har_markdown};
use crate::json::{escape_json, parse_json, JsonVal};
use crate::parse::parse_logs;
use crate::redact::scrub_secrets;

pub fn serve_stdio() -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line in stdin.lock().lines() {
        let raw = line.map_err(|e| format!("stdin read error: {}", e))?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(resp) = handle_mcp_request(trimmed) {
            writeln!(out, "{}", resp).map_err(|e| format!("stdout write error: {}", e))?;
            out.flush().map_err(|e| format!("flush error: {}", e))?;
        }
    }
    Ok(())
}

pub fn handle_mcp_request(line: &str) -> Option<String> {
    let req = parse_json(line).ok()?;
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let id_json = match req.get("id") {
        Some(JsonVal::Str(s)) => escape_json(s),
        Some(JsonVal::Num(n)) => format!("{}", *n as i64),
        _ => {
            if method.starts_with("notifications/") {
                return None;
            }
            "null".to_string()
        }
    };

    match method {
        "initialize" => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{{\"tools\":{{}}}},\"serverInfo\":{{\"name\":\"faultline\",\"version\":\"1.1.0\"}}}}}}",
            id_json
        )),
        "notifications/initialized" => None,
        "tools/list" => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"tools\":[{{\"name\":\"faultline_trace\",\"description\":\"Identify the first-domino root cause and collapse cascade noise from a log file, raw log text, or OTLP JSON trace.\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"path\":{{\"type\":\"string\"}},\"text\":{{\"type\":\"string\"}},\"budget\":{{\"type\":\"integer\"}},\"redact\":{{\"type\":\"boolean\"}}}}}}}},{{\"name\":\"faultline_diff\",\"description\":\"Structurally diff a passing log against a failing log using Drain templates to isolate new errors, missing milestones, and latency regressions.\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"pass_path\":{{\"type\":\"string\"}},\"fail_path\":{{\"type\":\"string\"}},\"redact\":{{\"type\":\"boolean\"}}}},\"required\":[\"pass_path\",\"fail_path\"]}}}},{{\"name\":\"faultline_har\",\"description\":\"Audit an offline HTTP Archive (.har) file and optionally correlate Chrome DevTools console errors for 4xx/5xx failures, CORS issues, N+1 bursts, tail latency, and secret headers.\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"path\":{{\"type\":\"string\"}},\"console_path\":{{\"type\":\"string\"}},\"redact\":{{\"type\":\"boolean\"}}}},\"required\":[\"path\"]}}}},{{\"name\":\"faultline_templates\",\"description\":\"Mine Drain log templates from a log file to compress repetitive lines by 95%+.\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"path\":{{\"type\":\"string\"}},\"top\":{{\"type\":\"integer\"}},\"redact\":{{\"type\":\"boolean\"}}}},\"required\":[\"path\"]}}}}]}}}}",
            id_json
        )),
        "tools/call" => {
            let params = req.get("params");
            let tool = params
                .and_then(|p| p.get("name"))
                .and_then(|n| n.as_str())
                .unwrap_or("");
            let args = params.and_then(|p| p.get("arguments"));
            match dispatch_tool(tool, args) {
                Ok(text) => Some(format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":{}}}]}}}}",
                    id_json,
                    escape_json(&text)
                )),
                Err(err) => Some(format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"isError\":true,\"content\":[{{\"type\":\"text\",\"text\":{}}}]}}}}",
                    id_json,
                    escape_json(&err)
                )),
            }
        }
        _ => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":-32601,\"message\":\"method not found\"}}}}",
            id_json
        )),
    }
}

fn dispatch_tool(name: &str, args: Option<&JsonVal>) -> Result<String, String> {
    let redact = args
        .and_then(|a| a.get("redact"))
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    match name {
        "faultline_trace" => {
            let budget = args
                .and_then(|a| a.get("budget"))
                .and_then(|v| v.as_i64())
                .unwrap_or(1500)
                .max(200) as usize;
            let raw = if let Some(t) = args.and_then(|a| a.get("text")).and_then(|v| v.as_str()) {
                t.to_string()
            } else if let Some(p) = args.and_then(|a| a.get("path")).and_then(|v| v.as_str()) {
                fs::read_to_string(p).map_err(|e| format!("read {}: {}", p, e))?
            } else {
                return Err("faultline_trace requires 'path' or 'text'".to_string());
            };
            let rep = analyze_trace(&raw, redact);
            Ok(format_trace_markdown(&rep, budget))
        }
        "faultline_diff" => {
            let pass_p = args
                .and_then(|a| a.get("pass_path"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| "faultline_diff requires 'pass_path'".to_string())?;
            let fail_p = args
                .and_then(|a| a.get("fail_path"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| "faultline_diff requires 'fail_path'".to_string())?;
            let pass_raw =
                fs::read_to_string(pass_p).map_err(|e| format!("read {}: {}", pass_p, e))?;
            let fail_raw =
                fs::read_to_string(fail_p).map_err(|e| format!("read {}: {}", fail_p, e))?;
            let rep = diff_logs(&pass_raw, &fail_raw, redact);
            Ok(format_diff_markdown(&rep))
        }
        "faultline_har" => {
            let p = args
                .and_then(|a| a.get("path"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| "faultline_har requires 'path'".to_string())?;
            let raw = fs::read_to_string(p).map_err(|e| format!("read {}: {}", p, e))?;
            let console_raw = match args
                .and_then(|a| a.get("console_path"))
                .and_then(|v| v.as_str())
            {
                Some(cp) if !cp.is_empty() => {
                    Some(fs::read_to_string(cp).map_err(|e| format!("read {}: {}", cp, e))?)
                }
                _ => None,
            };
            let rep = analyze_har_with_console(&raw, console_raw.as_deref(), redact)?;
            Ok(format_har_markdown(&rep))
        }
        "faultline_templates" => {
            let p = args
                .and_then(|a| a.get("path"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| "faultline_templates requires 'path'".to_string())?;
            let top = args
                .and_then(|a| a.get("top"))
                .and_then(|v| v.as_i64())
                .unwrap_or(25)
                .max(1) as usize;
            let raw = fs::read_to_string(p).map_err(|e| format!("read {}: {}", p, e))?;
            let clean = if redact { scrub_secrets(&raw).0 } else { raw };
            let events = parse_logs(&clean);
            let mut tree = DrainTree::new();
            tree.ingest_all(&events);
            let mut clusters = tree.clusters;
            clusters.sort_by_key(|c| std::cmp::Reverse(c.count));
            let mut out = format!(
                "Mined {} templates from {} events:\n",
                clusters.len(),
                events.len()
            );
            for c in clusters.iter().take(top) {
                out.push_str(&format!(
                    "- [{}] {}x: `{}`\n",
                    c.max_level.as_str(),
                    c.count,
                    c.template_str()
                ));
            }
            Ok(out)
        }
        other => Err(format!("unknown tool '{}'", other)),
    }
}
