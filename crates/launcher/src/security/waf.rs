use std::sync::OnceLock;

use axum::http::HeaderMap;
use axum::http::header::{CONTENT_TYPE, UPGRADE, USER_AGENT};
use globset::{Glob, GlobMatcher};
use regex::Regex;
use serde::{Deserialize, Serialize};

use super::config::WafMode;

/// Target component inspected by an operator custom WAF rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WafTargetField {
    Path,
    Query,
    Header,
    Body,
}

/// Operator-defined custom WAF rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomWafRule {
    pub id: String,
    pub description: String,
    pub target: WafTargetField,
    pub pattern: String,
    #[serde(default)]
    pub header_name: Option<String>,
    #[serde(default)]
    pub excluded_paths: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// Per-scope WAF policy payload (mode + disabled curated IDs + path exclusions + custom rules).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WafRuleConfig {
    #[serde(default)]
    pub mode: Option<WafMode>,
    #[serde(default)]
    pub disabled_rule_ids: Vec<String>,
    /// Per-rule path exclusions: rule_id -> list of prefix/glob/regex patterns.
    #[serde(default)]
    pub rule_path_exclusions: std::collections::BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub custom_rules: Vec<CustomWafRule>,
}

#[derive(Debug, Clone)]
pub struct WafMatch {
    pub rule_id: String,
    pub category: &'static str,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub enum WafDecision {
    Allow,
    Detect(WafMatch),
    Block(WafMatch),
}

struct BuiltinRule {
    id: &'static str,
    category: &'static str,
    description: &'static str,
    target: BuiltinTarget,
    regex: Regex,
}

#[derive(Clone, Copy)]
enum BuiltinTarget {
    PathAndQuery,
    PathOnly,
    UserAgent,
    BodyAndInput,
}

fn builtin_rules() -> &'static [BuiltinRule] {
    static RULES: OnceLock<Vec<BuiltinRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            BuiltinRule {
                id: "sqli-union-select",
                category: "sqli",
                description: "SQL injection UNION SELECT / tautology probe",
                target: BuiltinTarget::BodyAndInput,
                regex: Regex::new(
                    r"(?i)(\bunion\s+(all\s+)?select\b|\bselect\b.{0,40}\bfrom\b\s+(information_schema|pg_catalog|mysql|sqlite_master)|'\s*or\s*'1'\s*=\s*'1|\bor\s+1\s*=\s*1\b|--\s*$|;\s*(drop|delete|truncate|alter)\s+table\b)",
                )
                .expect("valid sqli regex"),
            },
            BuiltinRule {
                id: "xss-script-tag",
                category: "xss",
                description: "Cross-site scripting payload",
                target: BuiltinTarget::BodyAndInput,
                regex: Regex::new(
                    r"(?i)(<\s*script\b|javascript\s*:|on(error|load|mouseover|focus)\s*=|<\s*iframe\b|<\s*svg\b[^>]*on\w+=)",
                )
                .expect("valid xss regex"),
            },
            BuiltinRule {
                id: "path-traversal",
                category: "lfi",
                description: "Path traversal / sensitive system file probe",
                target: BuiltinTarget::PathAndQuery,
                regex: Regex::new(
                    r"(?i)(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|/etc/passwd|/etc/shadow|/proc/self/environ|\\windows\\win\.ini)",
                )
                .expect("valid traversal regex"),
            },
            BuiltinRule {
                id: "cmd-injection",
                category: "rce",
                description: "OS command injection pattern",
                target: BuiltinTarget::BodyAndInput,
                regex: Regex::new(
                    r"(?i)(;\s*(cat|id|whoami|uname|curl|wget|nc|bash|sh|powershell)\b|\|\s*(bash|sh|id|cat)\b|\$\([^)]+\)|`[^`]{2,}`)",
                )
                .expect("valid rce regex"),
            },
            BuiltinRule {
                id: "ssrf-metadata",
                category: "ssrf",
                description: "Cloud metadata / internal SSRF probe",
                target: BuiltinTarget::BodyAndInput,
                regex: Regex::new(
                    r"(?i)(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|file:///|gopher://|dict://)",
                )
                .expect("valid ssrf regex"),
            },
            BuiltinRule {
                id: "dotfile-backup-probe",
                category: "probe",
                description: "Dotfile / VCS / backup file probe",
                target: BuiltinTarget::PathOnly,
                regex: Regex::new(
                    r"(?i)(^|/)\.(env|git|hg|svn|htaccess|htpasswd|ds_store)(/|$|\.)|(/wp-login\.php|/xmlrpc\.php|/phpmyadmin|\.(bak|sql|swp|orig)$)",
                )
                .expect("valid probe regex"),
            },
            BuiltinRule {
                id: "bad-scanner-ua",
                category: "scanner",
                description: "Known automated vulnerability scanner User-Agent",
                target: BuiltinTarget::UserAgent,
                regex: Regex::new(
                    r"(?i)\b(sqlmap|nikto|nuclei|wpscan|acunetix|nessus|masscan|dirbuster|gobuster|ffuf|zgrab)\b",
                )
                .expect("valid ua regex"),
            },
        ]
    })
}

/// Evaluates curated and custom pure-Rust WAF rules.
///
/// Body inspection applies strictly to text/JSON/form bodies up to `max_inspect_body_bytes`,
/// skipping binary/multipart payloads and WebSocket upgrade handshakes.
pub fn evaluate_waf(
    mode: WafMode,
    policy: Option<&WafRuleConfig>,
    path: &str,
    query: Option<&str>,
    headers: &HeaderMap,
    body_sample: Option<&[u8]>,
    max_inspect_body_bytes: usize,
) -> WafDecision {
    if mode == WafMode::Off {
        return WafDecision::Allow;
    }

    let is_websocket_upgrade = headers
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));

    let path_and_query = match query {
        Some(q) if !q.is_empty() => format!("{path}?{q}"),
        _ => path.to_owned(),
    };
    let decoded_pq = percent_decode_lossy(&path_and_query);

    let user_agent = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let body_text = if is_websocket_upgrade || max_inspect_body_bytes == 0 {
        None
    } else {
        extract_inspectable_body(headers, body_sample, max_inspect_body_bytes)
    };

    let disabled = policy.map(|p| &p.disabled_rule_ids);

    // 1. Curated rules
    for rule in builtin_rules() {
        if disabled.is_some_and(|d| d.iter().any(|id| id == rule.id)) {
            continue;
        }
        if let Some(p) = policy
            && let Some(exclusions) = p.rule_path_exclusions.get(rule.id)
            && is_path_excluded(path, exclusions)
        {
            continue;
        }

        let matched = match rule.target {
            BuiltinTarget::PathOnly => rule.regex.is_match(path),
            BuiltinTarget::PathAndQuery => {
                rule.regex.is_match(&path_and_query) || rule.regex.is_match(&decoded_pq)
            }
            BuiltinTarget::UserAgent => !user_agent.is_empty() && rule.regex.is_match(user_agent),
            BuiltinTarget::BodyAndInput => {
                rule.regex.is_match(&path_and_query)
                    || rule.regex.is_match(&decoded_pq)
                    || header_values_match(&rule.regex, headers)
                    || body_text.as_deref().is_some_and(|b| rule.regex.is_match(b))
            }
        };

        if matched {
            let hit = WafMatch {
                rule_id: rule.id.to_owned(),
                category: rule.category,
                reason: format!("WAF rule '{}' triggered: {}", rule.id, rule.description),
            };
            return match mode {
                WafMode::Off => WafDecision::Allow,
                WafMode::Detect => WafDecision::Detect(hit),
                WafMode::Block => WafDecision::Block(hit),
            };
        }
    }

    // 2. Operator custom rules
    if let Some(p) = policy {
        for custom in &p.custom_rules {
            if !custom.enabled {
                continue;
            }
            if disabled.is_some_and(|d| d.iter().any(|id| id == &custom.id)) {
                continue;
            }
            if is_path_excluded(path, &custom.excluded_paths) {
                continue;
            }
            if let Some(exclusions) = p.rule_path_exclusions.get(&custom.id)
                && is_path_excluded(path, exclusions)
            {
                continue;
            }

            let Ok(re) = Regex::new(&custom.pattern) else {
                continue;
            };
            let matched = match custom.target {
                WafTargetField::Path => re.is_match(path),
                WafTargetField::Query => query.is_some_and(|q| re.is_match(q)),
                WafTargetField::Header => {
                    if let Some(hname) = custom.header_name.as_deref() {
                        headers
                            .get(hname)
                            .and_then(|v| v.to_str().ok())
                            .is_some_and(|v| re.is_match(v))
                    } else {
                        header_values_match(&re, headers)
                    }
                }
                WafTargetField::Body => body_text.as_deref().is_some_and(|b| re.is_match(b)),
            };

            if matched {
                let hit = WafMatch {
                    rule_id: custom.id.clone(),
                    category: "custom",
                    reason: format!("Custom WAF rule '{}': {}", custom.id, custom.description),
                };
                return match mode {
                    WafMode::Off => WafDecision::Allow,
                    WafMode::Detect => WafDecision::Detect(hit),
                    WafMode::Block => WafDecision::Block(hit),
                };
            }
        }
    }

    WafDecision::Allow
}

fn header_values_match(re: &Regex, headers: &HeaderMap) -> bool {
    for (name, val) in headers {
        // Inspect common attack-carrier headers without touching Authorization tokens.
        let n = name.as_str();
        if n == "authorization" || n == "x-neosco-admin-token" {
            continue;
        }
        if let Ok(s) = val.to_str()
            && re.is_match(s)
        {
            return true;
        }
    }
    false
}

fn extract_inspectable_body(
    headers: &HeaderMap,
    body_sample: Option<&[u8]>,
    max_inspect_bytes: usize,
) -> Option<String> {
    let raw = body_sample?;
    if raw.is_empty() {
        return None;
    }

    let ct = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let media_type = ct.split(';').next().unwrap_or("").trim();

    if !is_inspectable_media_type(media_type, raw) {
        return None;
    }

    let capped = &raw[..raw.len().min(max_inspect_bytes)];
    let text = String::from_utf8_lossy(capped);
    Some(text.into_owned())
}

fn is_inspectable_media_type(media_type: &str, raw: &[u8]) -> bool {
    if media_type.starts_with("multipart/")
        || media_type == "application/octet-stream"
        || media_type.starts_with("image/")
        || media_type.starts_with("video/")
        || media_type.starts_with("audio/")
        || media_type == "application/pdf"
        || media_type == "application/zip"
        || media_type == "application/gzip"
    {
        return false;
    }

    if media_type.is_empty() {
        // Sniff small sample: skip if it contains NUL bytes (binary payload).
        return !raw.iter().take(512).any(|&b| b == 0);
    }

    media_type.starts_with("text/")
        || media_type == "application/json"
        || media_type.ends_with("+json")
        || media_type == "application/x-www-form-urlencoded"
        || media_type == "application/xml"
        || media_type.ends_with("+xml")
        || media_type == "application/graphql"
}

fn is_path_excluded(path: &str, patterns: &[String]) -> bool {
    for pat in patterns {
        let trimmed = pat.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rx) = trimmed.strip_prefix("regex:") {
            if let Ok(re) = Regex::new(rx)
                && re.is_match(path)
            {
                return true;
            }
            continue;
        }
        if trimmed.contains('*') || trimmed.contains('?') {
            if let Ok(glob) = Glob::new(trimmed) {
                let matcher: GlobMatcher = glob.compile_matcher();
                if matcher.is_match(path) {
                    return true;
                }
            }
            continue;
        }
        if path.starts_with(trimmed) {
            return true;
        }
    }
    false
}

fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn default_true() -> bool {
    true
}
