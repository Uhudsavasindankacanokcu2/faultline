//! Deterministic secret and PII scrubber for pre-paste log and HAR redaction.

pub fn scrub_secrets(input: &str) -> (String, usize) {
    let mut count = 0usize;
    let mut lines_out = Vec::new();

    for line in input.lines() {
        let (clean, c) = scrub_line(line);
        count += c;
        lines_out.push(clean);
    }

    let mut out = lines_out.join("\n");
    if input.ends_with('\n') {
        out.push('\n');
    }
    (out, count)
}

pub fn scrub_line(line: &str) -> (String, usize) {
    let mut cur = line.to_string();
    let mut count = 0usize;

    // 1. Sensitive HTTP header lines (Authorization, Cookie, Set-Cookie, x-api-key)
    let lower = cur.to_ascii_lowercase();
    for hdr in [
        "authorization:",
        "cookie:",
        "set-cookie:",
        "x-api-key:",
        "x-auth-token:",
    ] {
        if let Some(pos) = lower.find(hdr) {
            let val_start = pos + hdr.len();
            let rest = &cur[val_start..];
            let trimmed = rest.trim_start();
            if !trimmed.is_empty() && !trimmed.starts_with("<REDACTED") {
                let end = rest.find('\n').unwrap_or(rest.len());
                let mut next = String::with_capacity(cur.len());
                next.push_str(&cur[..val_start]);
                next.push_str(" <REDACTED_HEADER>");
                next.push_str(&cur[val_start + end..]);
                cur = next;
                count += 1;
                break;
            }
        }
    }

    // 2. Bearer tokens
    cur = replace_prefix_token(&cur, "Bearer ", "<REDACTED_BEARER>", &mut count);
    cur = replace_prefix_token(&cur, "bearer ", "<REDACTED_BEARER>", &mut count);

    // 3. Token-by-token scan for JWTs, cloud/API keys, and emails
    let (tok_clean, tok_c) = scrub_tokens(&cur);
    count += tok_c;
    (tok_clean, count)
}

fn replace_prefix_token(s: &str, prefix: &str, replacement: &str, count: &mut usize) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(idx) = rest.find(prefix) {
        out.push_str(&rest[..idx]);
        out.push_str(prefix);
        let after = &rest[idx + prefix.len()..];
        let tok_len = after
            .bytes()
            .take_while(|b| !matches!(b, b' ' | b'\t' | b'"' | b'\'' | b',' | b';' | b')' | b'}'))
            .count();
        if tok_len >= 8 && !after.starts_with("<REDACTED") {
            out.push_str(replacement);
            *count += 1;
            rest = &after[tok_len..];
        } else {
            out.push_str(&after[..tok_len]);
            rest = &after[tok_len..];
        }
    }
    out.push_str(rest);
    out
}

fn scrub_tokens(s: &str) -> (String, usize) {
    let mut out = String::with_capacity(s.len());
    let mut count = 0usize;
    let bytes = s.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if is_tok_delim(bytes[i]) {
            out.push(bytes[i] as char);
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && !is_tok_delim(bytes[i]) {
            i += 1;
        }
        let tok = &s[start..i];
        if let Some(tag) = classify_secret_token(tok) {
            out.push_str(tag);
            count += 1;
        } else {
            out.push_str(tok);
        }
    }
    (out, count)
}

fn is_tok_delim(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t'
            | b'\n'
            | b'\r'
            | b'"'
            | b'\''
            | b','
            | b';'
            | b'('
            | b')'
            | b'['
            | b']'
            | b'{'
            | b'}'
            | b'='
            | b'<'
            | b'>'
    )
}

pub fn classify_secret_token(tok: &str) -> Option<&'static str> {
    if tok.starts_with("<REDACTED") {
        return None;
    }
    // JWT: three base64url segments starting with eyJ
    if tok.starts_with("eyJ") && tok.len() >= 30 {
        let parts: Vec<&str> = tok.split('.').collect();
        if parts.len() == 3
            && parts.iter().all(|p| {
                p.len() >= 6
                    && p.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
        {
            return Some("<REDACTED_JWT>");
        }
    }
    // AWS Access Key ID
    if tok.len() == 20
        && (tok.starts_with("AKIA") || tok.starts_with("ASIA"))
        && tok
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return Some("<REDACTED_AWS_KEY>");
    }
    // GitHub PATs
    if tok.len() >= 24
        && (tok.starts_with("ghp_")
            || tok.starts_with("gho_")
            || tok.starts_with("ghu_")
            || tok.starts_with("ghs_")
            || tok.starts_with("ghr_"))
    {
        return Some("<REDACTED_GH_TOKEN>");
    }
    // OpenAI / Stripe style secret keys
    if tok.len() >= 20
        && (tok.starts_with("sk-")
            || tok.starts_with("sk_live_")
            || tok.starts_with("sk_test_")
            || tok.starts_with("AIza"))
        && tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Some("<REDACTED_API_KEY>");
    }
    // Email address
    if let Some((local, dom)) = tok.split_once('@') {
        if !local.is_empty()
            && local.len() <= 64
            && dom.contains('.')
            && !dom.starts_with('.')
            && !dom.ends_with('.')
            && local
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
            && dom
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            let tld = dom.rsplit('.').next().unwrap_or("");
            if tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()) {
                return Some("<REDACTED_EMAIL>");
            }
        }
    }
    None
}
