use std::env;
use std::fs;
use std::io::{self, Read};
use std::process;

use faultline::causal::{
    analyze_trace, format_trace_json, format_trace_markdown, format_trace_sarif, format_trace_text,
};
use faultline::diff::{diff_logs, format_diff_json, format_diff_markdown, format_diff_text};
use faultline::drain::DrainTree;
use faultline::har::{analyze_har, format_har_json, format_har_markdown, format_har_text};
use faultline::json::escape_json;
use faultline::mcp::serve_stdio;
use faultline::parse::{parse_logs, LogLevel};
use faultline::redact::scrub_secrets;
use faultline::selftest::{run_bench, run_selftest};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn print_help() {
    println!(
        "faultline {VERSION} - Drain-tree log miner, pass-vs-fail log differ, OTLP/HAR analyzer, and first-domino crash localizer

USAGE:
  faultline <COMMAND> [ARGS]

COMMANDS:
  trace <FILE|-> [--budget 1500] [--redact] [--format text|md|json|sarif] [--fail-on warn|error|fatal]
                        Identify the first-domino root cause and collapse cascade noise in logs or OTLP JSON
  diff <PASS.log> <FAIL.log> [--redact] [--format text|md|json]
                        Structurally diff passing vs failing logs via shared Drain templates
  templates <FILE|-> [--top 30] [--redact] [--json]
                        Mine Drain log templates with occurrence counts and p50/p95 durations
  har <CAPTURE.har> [--redact] [--format text|md|json]
                        Audit offline .har HTTP captures for failures, CORS, N+1 bursts, latency, and secret headers
  mcp                   Run stdio JSON-RPC 2.0 MCP server
  selftest              Run 18 built-in deterministic verification tests
  bench                 Run 20,000-line multi-service log mining, causal trace, and diff benchmark

FLAGS:
  -h, --help            Print help
  -V, --version         Print version"
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_help();
        return;
    }
    if args[0] == "-V" || args[0] == "--version" || args[0] == "version" {
        println!("faultline {}", VERSION);
        return;
    }

    let cmd = args[0].as_str();
    let rest = &args[1..];
    if rest.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return;
    }

    let code = match cmd {
        "trace" => cmd_trace(rest),
        "diff" => cmd_diff(rest),
        "templates" => cmd_templates(rest),
        "har" => cmd_har(rest),
        "mcp" => match serve_stdio() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("mcp error: {}", e);
                1
            }
        },
        "selftest" => {
            println!("Running faultline {} self-tests...", VERSION);
            match run_selftest() {
                Ok(n) => {
                    println!("All {}/{} self-tests passed.", n, n);
                    0
                }
                Err(e) => {
                    eprintln!("{}", e);
                    1
                }
            }
        }
        "bench" => match run_bench() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("bench error: {}", e);
                1
            }
        },
        other => {
            eprintln!("unknown command: {} (run `faultline --help`)", other);
            2
        }
    };
    process::exit(code);
}

fn read_input(path: &str) -> Result<String, String> {
    if path == "-" {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("failed to read stdin: {}", e))?;
        Ok(buf)
    } else {
        fs::read_to_string(path).map_err(|e| format!("failed to read {}: {}", path, e))
    }
}

fn cmd_trace(args: &[String]) -> i32 {
    let mut file: Option<String> = None;
    let mut budget = 1500usize;
    let mut redact = false;
    let mut format = "text".to_string();
    let mut fail_on: Option<LogLevel> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--budget" if i + 1 < args.len() => {
                budget = args[i + 1].parse::<usize>().unwrap_or(1500);
                i += 2;
            }
            "--format" | "-f" if i + 1 < args.len() => {
                format = args[i + 1].to_ascii_lowercase();
                i += 2;
            }
            "--json" => {
                format = "json".to_string();
                i += 1;
            }
            "--redact" => {
                redact = true;
                i += 1;
            }
            "--fail-on" if i + 1 < args.len() => {
                fail_on = LogLevel::parse_opt(&args[i + 1]);
                i += 2;
            }
            other if file.is_none() => {
                file = Some(other.to_string());
                i += 1;
            }
            _ => i += 1,
        }
    }

    let path = file.unwrap_or_else(|| "-".to_string());
    let raw = match read_input(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };

    let rep = analyze_trace(&raw, redact);
    match format.as_str() {
        "json" => print!("{}", format_trace_json(&rep)),
        "md" | "markdown" => print!("{}", format_trace_markdown(&rep, budget)),
        "sarif" => print!("{}", format_trace_sarif(&path, &rep)),
        _ => print!("{}", format_trace_text(&rep, budget)),
    }

    if let Some(min_lvl) = fail_on {
        if rep.nodes.iter().any(|n| n.level >= min_lvl) {
            return 1;
        }
    }
    0
}

fn cmd_diff(args: &[String]) -> i32 {
    let mut files = Vec::new();
    let mut redact = false;
    let mut format = "text".to_string();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--redact" => {
                redact = true;
                i += 1;
            }
            "--format" | "-f" if i + 1 < args.len() => {
                format = args[i + 1].to_ascii_lowercase();
                i += 2;
            }
            "--json" => {
                format = "json".to_string();
                i += 1;
            }
            other => {
                files.push(other.to_string());
                i += 1;
            }
        }
    }
    if files.len() < 2 {
        eprintln!("usage: faultline diff <PASS.log> <FAIL.log> [--redact] [--format text|md|json]");
        return 2;
    }

    let pass_raw = match fs::read_to_string(&files[0]) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to read {}: {}", files[0], e);
            return 1;
        }
    };
    let fail_raw = match fs::read_to_string(&files[1]) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to read {}: {}", files[1], e);
            return 1;
        }
    };

    let rep = diff_logs(&pass_raw, &fail_raw, redact);
    match format.as_str() {
        "json" => print!("{}", format_diff_json(&rep)),
        "md" | "markdown" => print!("{}", format_diff_markdown(&rep)),
        _ => print!("{}", format_diff_text(&rep)),
    }
    0
}

fn cmd_templates(args: &[String]) -> i32 {
    let mut file: Option<String> = None;
    let mut top = 30usize;
    let mut redact = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--top" if i + 1 < args.len() => {
                top = args[i + 1].parse::<usize>().unwrap_or(30);
                i += 2;
            }
            "--redact" => {
                redact = true;
                i += 1;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            other if file.is_none() => {
                file = Some(other.to_string());
                i += 1;
            }
            _ => i += 1,
        }
    }

    let path = file.unwrap_or_else(|| "-".to_string());
    let raw = match read_input(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    let clean = if redact { scrub_secrets(&raw).0 } else { raw };
    let events = parse_logs(&clean);
    let mut tree = DrainTree::new();
    tree.ingest_all(&events);
    let mut clusters = tree.clusters;
    clusters.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.first_line.cmp(&b.first_line))
    });

    if as_json {
        let mut items = Vec::new();
        for c in clusters.iter().take(top) {
            let p50 = c
                .p50_ms()
                .map(|v| format!("{:.2}", v))
                .unwrap_or_else(|| "null".to_string());
            let p95 = c
                .p95_ms()
                .map(|v| format!("{:.2}", v))
                .unwrap_or_else(|| "null".to_string());
            items.push(format!(
                "  {{\"count\":{},\"level\":{},\"first_line\":{},\"p50_ms\":{},\"p95_ms\":{},\"template\":{}}}",
                c.count,
                escape_json(c.max_level.as_str()),
                c.first_line,
                p50,
                p95,
                escape_json(&c.template_str())
            ));
        }
        println!(
            "{{\n  \"total_events\": {},\n  \"total_templates\": {},\n  \"templates\": [\n{}\n  ]\n}}",
            events.len(),
            clusters.len(),
            items.join(",\n")
        );
    } else {
        let pct = if events.is_empty() {
            0.0
        } else {
            (1.0 - (clusters.len() as f64 / events.len() as f64)).max(0.0) * 100.0
        };
        println!(
            "faultline templates  events={}  templates={} ({:.1}% compressed)\n",
            events.len(),
            clusters.len(),
            pct
        );
        for c in clusters.iter().take(top) {
            let lat = match (c.p50_ms(), c.p95_ms()) {
                (Some(a), Some(b)) => format!("  p50={:.1}ms p95={:.1}ms", a, b),
                _ => String::new(),
            };
            println!(
                "{:>6}x  [{:<5}]  L{:<6}{}  {}",
                c.count,
                c.max_level.as_str(),
                c.first_line,
                lat,
                c.template_str()
            );
        }
    }
    0
}

fn cmd_har(args: &[String]) -> i32 {
    let mut file: Option<String> = None;
    let mut redact = false;
    let mut format = "text".to_string();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--redact" => {
                redact = true;
                i += 1;
            }
            "--format" | "-f" if i + 1 < args.len() => {
                format = args[i + 1].to_ascii_lowercase();
                i += 2;
            }
            "--json" => {
                format = "json".to_string();
                i += 1;
            }
            other if file.is_none() => {
                file = Some(other.to_string());
                i += 1;
            }
            _ => i += 1,
        }
    }
    let Some(path) = file else {
        eprintln!("usage: faultline har <CAPTURE.har> [--redact] [--format text|md|json]");
        return 2;
    };
    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to read {}: {}", path, e);
            return 1;
        }
    };
    let rep = match analyze_har(&raw, redact) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("har parse error: {}", e);
            return 1;
        }
    };
    match format.as_str() {
        "json" => print!("{}", format_har_json(&rep)),
        "md" | "markdown" => print!("{}", format_har_markdown(&rep)),
        _ => print!("{}", format_har_text(&rep)),
    }
    0
}
