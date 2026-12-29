//! Safe, allowlisted rendering for operational log lines.
//!
//! WARDEN's journal is a different exposure boundary from the WardenCloud
//! envelope. Remote telemetry retains the full finding (subject to its own
//! transport policy); a local line needs only enough context to correlate an
//! event with the decision taken on this host. Nothing here accepts a raw
//! `Finding`, an error's `Debug`, or a formatted request head: callers pass
//! explicit fields, and this module is the single place that decides which of
//! them may appear.

#[cfg(test)]
use std::error::Error;
use std::fmt;

/// Redaction marker kept identical to the health-report marker so operators
/// see the same replacement text in every surface.
const REDACTED: &str = "[REDACTED]";

/// Credential-bearing assignment keys. The key name is kept because it is the
/// evidence an operator needs; the value never is.
const SECRET_KEYS: &[&str] = &[
    "api_key",
    "apikey",
    "api-key",
    "secret",
    "token",
    "password",
    "passwd",
    "private_key",
    "private-key",
    "client_secret",
    "root_token",
    "hmac_secret",
    "signing_secret",
    "mac",
    "access_token",
    "refresh_token",
    "auth_token",
    "session_id",
];

/// Markers whose *remainder of line* is never safe to print. This covers HTTP
/// auth headers and CLI flags, where the secret is a value after a marker
/// rather than a TOML `key = value` assignment.
const VALUE_MARKERS: &[&str] = &[
    "x-api-key:",
    "authorization:",
    "proxy-authorization:",
    "api-key:",
    "access-token:",
    "bearer ",
    "--api-key",
    "--apikey",
    "--token",
    "--password",
    "--secret",
    "--private-key",
    "private_key:",
    "private-key:",
    "x-warden-signature:",
    "cookie:",
    "set-cookie:",
    "basic ",
];

/// L4-01: Neutralize untrusted values before they reach a log line or terminal.
/// Control characters (C0/C1/DEL, CR/LF/tab) are rendered as visible escapes,
/// ANSI CSI/OSC escape sequences are stripped, and Unicode bidi overrides plus
/// line/paragraph separators are escaped. Output is capped at `max_chars`
/// characters so a single wire field cannot forge or flood a journal entry.
pub fn sanitize_log_field(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut out_len = 0usize;
    let mut i = 0usize;
    let is_bidi_or_sep = |c: char| -> bool {
        matches!(
            c,
            '\u{061c}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
                | '\u{feff}'
        )
    };
    let append = |out: &mut String, out_len: &mut usize, token: &str| -> bool {
        let n = token.chars().count();
        if *out_len + n > max_chars {
            return false;
        }
        out.push_str(token);
        *out_len += n;
        true
    };
    while i < chars.len() && out_len < max_chars {
        let c = chars[i];
        if c == '\u{1b}' {
            // Strip full ANSI CSI (`ESC [ ... final`) and OSC (`ESC ] ... BEL/ST`)
            // sequences; a lone/unrecognized ESC is rendered as a visible escape.
            if i + 1 < chars.len() && chars[i + 1] == '[' {
                let mut j = i + 2;
                while j < chars.len() {
                    let code = chars[j] as u32;
                    j += 1;
                    if (0x40..=0x7e).contains(&code) {
                        break;
                    }
                }
                i = j;
                continue;
            }
            if i + 1 < chars.len() && chars[i + 1] == ']' {
                let mut j = i + 2;
                while j < chars.len() {
                    if chars[j] == '\u{07}' {
                        j += 1;
                        break;
                    }
                    if chars[j] == '\u{1b}' && j + 1 < chars.len() && chars[j + 1] == '\\' {
                        j += 2;
                        break;
                    }
                    j += 1;
                }
                i = j;
                continue;
            }
            if !append(&mut out, &mut out_len, "\\x1b") {
                break;
            }
            i += 1;
            continue;
        }
        let token = if c == '\n' {
            Some("\\n".to_string())
        } else if c == '\r' {
            Some("\\r".to_string())
        } else if c == '\t' {
            Some("\\t".to_string())
        } else if c.is_control() || is_bidi_or_sep(c) {
            Some(format!("\\u{{{:x}}}", c as u32))
        } else {
            None
        };
        match token {
            Some(tok) => {
                if !append(&mut out, &mut out_len, &tok) {
                    break;
                }
            }
            None => {
                if out_len + 1 > max_chars {
                    break;
                }
                out.push(c);
                out_len += 1;
            }
        }
        i += 1;
    }
    out
}

/// Redact credential material from text that may reach a log or an assertion
/// message.
///
/// This is deliberately over-inclusive. A whole line after an auth marker is
/// dropped, and a document containing a PEM private-key header is replaced in
/// its entirety. Missing a secret is worse than hiding a benign suffix.
/// W8-M44: Strip URL userinfo (`user:pass@`), query strings (`?token=...`),
/// and fragments (`#...`) from any URL before printing to stdout, journald,
/// or error messages (`scheme://host[:port]/path`).
pub fn redact_url_for_display(url: &str) -> String {
    let trimmed = url.trim();
    if let Some(scheme_pos) = trimmed.find("://") {
        let scheme = &trimmed[..scheme_pos];
        let rest = &trimmed[scheme_pos + 3..];
        let no_frag = rest.split('#').next().unwrap_or(rest);
        let no_query = no_frag.split('?').next().unwrap_or(no_frag);
        let (authority, path) = match no_query.find('/') {
            Some(i) => (&no_query[..i], &no_query[i..]),
            None => (no_query, ""),
        };
        let host_port = match authority.rfind('@') {
            Some(at) => &authority[at + 1..],
            None => authority,
        };
        return sanitize_log_field(&format!("{scheme}://{host_port}{path}"), usize::MAX);
    }
    redact_secrets(trimmed)
}

/// Scrub `scheme://user:pass@host` userinfo credentials embedded inside free text.
fn scrub_url_userinfo(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut rest = body;
    while let Some(pos) = rest.find("://") {
        out.push_str(&rest[..pos + 3]);
        rest = &rest[pos + 3..];
        // Authority ends at first '/', '?', '#', whitespace, or quote
        let auth_end = rest
            .find(['/', '?', '#', ' ', '\t', '"', '\'', ')', '>', ','])
            .unwrap_or(rest.len());
        let auth = &rest[..auth_end];
        if let Some(at) = auth.rfind('@') {
            out.push_str(REDACTED);
            out.push('@');
            out.push_str(&auth[at + 1..]);
        } else {
            out.push_str(auth);
        }
        rest = &rest[auth_end..];
    }
    out.push_str(rest);
    out
}

pub fn redact_secrets(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    if lower.contains("-----begin") && lower.contains("private key") {
        return "[REDACTED: PRIVATE KEY MATERIAL]".to_string();
    }

    let mut out = String::with_capacity(text.len() + 16);
    let mut in_secret_multiline: Option<&'static str> = None;
    for line in text.split_inclusive('\n') {
        if let Some(delim) = in_secret_multiline {
            let nl = if line.ends_with('\n') { "\n" } else { "" };
            out.push_str(REDACTED);
            out.push_str(nl);
            if line.contains(delim) {
                in_secret_multiline = None;
            }
            continue;
        }
        let redacted = redact_line(line);
        // If a redacted TOML assignment opened a triple-quoted multi-line secret,
        // continue masking lines until the closing delimiter appears.
        if redacted.contains(REDACTED) {
            for delim in ["\"\"\"", "'''"] {
                if line.matches(delim).count() % 2 == 1 {
                    in_secret_multiline = Some(delim);
                    break;
                }
            }
        }
        out.push_str(&redacted);
    }
    // L4-01: Redaction output must never carry raw CR/LF/ESC/control bytes or
    // bidi overrides back to a journal, terminal, or SIEM consumer.
    sanitize_log_field(&out, usize::MAX)
}

fn redact_line(line: &str) -> String {
    let newline = if line.ends_with('\n') { "\n" } else { "" };
    let raw_body = line.strip_suffix('\n').unwrap_or(line);
    // W8-M45: First scrub embedded URL userinfo (`scheme://user:pass@host`).
    let body_owned = scrub_url_userinfo(raw_body);
    let body = body_owned.as_str();
    let lower = body.to_ascii_lowercase();

    // 1. Credential assignment (`key = ...`, JSON `"key": ...`, JSON-escaped `\"key\":...`,
    //    query param `?mac=...`, or suffixed keys like `secret_key` / `api_key_v2`).
    let mut assignment: Option<(usize, char)> = None;
    for key in SECRET_KEYS {
        let mut search = 0usize;
        while let Some(rel) = lower[search..].find(key) {
            let p = search + rel;
            // WRD-30: Allow `_` or `-` immediately before a secret key suffix so
            // prefixed keys (`cloud_api_key`, `bridge-token`, `db_password`) are redacted.
            let preceded_ok = p == 0 || !lower.as_bytes()[p - 1].is_ascii_alphanumeric();
            // W8-M45: Also allow suffixed identifier characters (`_v2`, `_key`, `-id`)
            // after the matched key (except for short `"mac"` which must end cleanly
            // to avoid false positives on `"machine"`/`"macro"`).
            let mut key_end = p + key.len();
            if *key != "mac" {
                while key_end < lower.len() {
                    let b = lower.as_bytes()[key_end];
                    if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                        key_end += 1;
                    } else {
                        break;
                    }
                }
            } else if key_end < lower.len()
                && (lower.as_bytes()[key_end].is_ascii_alphanumeric()
                    || lower.as_bytes()[key_end] == b'_')
            {
                search = p + key.len();
                continue;
            }
            let after_key = &lower[key_end..];
            // Strip optional closing quote or JSON-escaped quote `\"`
            let trimmed = if let Some(r) = after_key.strip_prefix("\\\"") {
                r.trim_start()
            } else if let Some(r) = after_key.strip_prefix('"') {
                r.trim_start()
            } else if let Some(r) = after_key.strip_prefix('\'') {
                r.trim_start()
            } else {
                after_key.trim_start()
            };
            let sep = if trimmed.starts_with('=') {
                Some('=')
            } else if trimmed.starts_with(':') {
                Some(':')
            } else {
                None
            };
            if preceded_ok && sep.is_some() && assignment.is_none_or(|(old, _)| key_end < old) {
                assignment = sep.map(|c| (key_end, c));
                break;
            }
            search = p + key.len();
        }
    }

    // 2. Header/CLI marker: keep the marker itself, drop its value. Choose the
    //    earliest marker so a command line with several flags is all masked.
    let mut marker: Option<(usize, usize)> = None;
    for needle in VALUE_MARKERS {
        let mut search = 0usize;
        while let Some(rel) = lower[search..].find(needle) {
            let p = search + rel;
            if marker.is_none_or(|(old, _)| p < old) {
                marker = Some((p, needle.len()));
                break;
            }
            search = p + needle.len();
        }
    }

    let mut end = body.len();
    if let Some((key_end, sep_ch)) = assignment {
        if let Some(sep_rel) = body[key_end..].find(sep_ch) {
            end = end.min(key_end + sep_rel + 1);
        }
    }
    if let Some((p, n)) = marker {
        end = end.min(p + n);
    }
    if end == body.len() && assignment.is_none() && marker.is_none() {
        return format!("{body}{newline}");
    }

    let mut out = String::with_capacity(body.len() + 16);
    out.push_str(&body[..end]);
    out.push(' ');
    out.push_str(REDACTED);
    out.push_str(newline);
    out
}

/// RASA-093: Return true when a JSON key name represents credential/secret material
/// (distinct from cryptographic audit/binary digests such as `sha256` or `audit_*`).
fn is_secret_json_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    // R37-T3-02: Only exempt the exact 7 non-secret audit seal keys.
    if crate::audit_chain::is_audit_seal_key(&lower) {
        return false;
    }
    if SECRET_KEYS.iter().any(|&sk| {
        if sk == "mac" {
            lower == "mac"
        } else {
            lower == sk
                || lower.ends_with(&format!("_{sk}"))
                || lower.ends_with(&format!("-{sk}"))
                || lower.starts_with(&format!("{sk}_"))
                || lower.starts_with(&format!("{sk}-"))
                || lower.contains(&format!("_{sk}_"))
                || lower.contains(&format!("-{sk}-"))
        }
    }) {
        return true;
    }
    // R21-T2-04: Catch suffixed/variant credential keys (e.g. `api_key_v2`,
    // `private_key_pem`, `session_cookie_id`, `auth_header`, `jwt_payload`).
    let segments: Vec<&str> = lower.split(['_', '-']).filter(|s| !s.is_empty()).collect();
    if segments.iter().any(|s| {
        matches!(
            *s,
            "password"
                | "passwd"
                | "secret"
                | "token"
                | "cookie"
                | "jwt"
                | "credential"
                | "credentials"
        )
    }) {
        return true;
    }
    matches!(
        lower.as_str(),
        "proxy_authorization" | "cookie" | "set_cookie" | "bearer_token" | "auth_header"
    ) || (lower.contains("private_key") || lower.contains("private-key"))
}

/// RASA-093: Recursively scrub credentials in JSON finding detail payloads while
/// keeping `audit_*` and cryptographic hash fields untouched.
pub(crate) fn redact_json_value(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::String(s) => {
            let red = redact_secrets(s);
            if red != *s {
                *s = red;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_value(item);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                // R37-T3-02: Only exempt the exact 7 non-secret audit seal keys.
                if crate::audit_chain::is_audit_seal_key(k) {
                    continue;
                }
                if is_secret_json_key(k) {
                    // R30-T2-04: Redact ALL non-null/non-empty value types under secret keys
                    // (strings, numbers, arrays, objects) so structured secret values never leak.
                    match v {
                        serde_json::Value::Null => {}
                        serde_json::Value::String(s) if s.is_empty() || s == REDACTED => {}
                        _ => {
                            *v = serde_json::Value::String(REDACTED.to_string());
                        }
                    }
                    continue;
                }
                redact_json_value(v);
            }
        }
        _ => {}
    }
}

/// RASA-093: Redact secrets in `Finding.summary`, `Finding.process.cmdline`, and
/// non-audit string leaves of `Finding.detail` BEFORE sealing the audit chain.
pub(crate) fn redact_finding_in_place(f: &mut crate::detect::Finding) {
    let red_summary = redact_secrets(&f.summary);
    if red_summary != f.summary {
        f.summary = red_summary;
    }
    if let Some(ref mut cmd) = f.process.cmdline {
        let red_cmd = redact_secrets(cmd);
        if red_cmd != *cmd {
            *cmd = red_cmd;
        }
    }
    redact_json_value(&mut f.detail);
}

/// Render an error chain without using `Debug` and without carrying a secret
/// quoted by one of its causes.
#[cfg(test)]
pub(crate) fn safe_error(err: &(dyn Error + 'static)) -> String {
    let mut parts = Vec::new();
    let mut current = Some(err);
    // Error chains are ordinarily short. The bound keeps a pathological
    // self-referential source from turning a diagnostic into a hang.
    for _ in 0..8 {
        let Some(e) = current else { break };
        parts.push(redact_secrets(&e.to_string()));
        current = e.source();
    }
    parts.join(": ")
}

/// A diagnostic-only view of a command invocation: allowlisted command words
/// and flag names only. Argument *values* are where credentials hide, so they
/// are never included.
#[cfg(test)]
pub(crate) fn safe_command_summary(args: &[&str]) -> String {
    const COMMANDS: &[&str] = &[
        "req", "x509", "verify", "version", "pkcs12", "ca", "genrsa", "rsa", "dgst", "rand",
        "s_client", "s_server",
    ];
    let mut parts = Vec::new();
    for arg in args {
        if parts.len() == 8 {
            break;
        }
        let token = arg.split('=').next().unwrap_or(arg);
        let flag_like = token.starts_with('-')
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if flag_like || COMMANDS.contains(&token) {
            parts.push(token.to_string());
        }
    }
    if parts.is_empty() {
        "(no allowlisted command tokens)".to_string()
    } else {
        parts.join(" ")
    }
}

/// The fields a local finding line is allowed to carry.
///
/// No summary, detail, comm, exe, cmdline, cgroup, environment or request body
/// is present by construction. The stable event id ties the local line to the
/// full remote record; pid is kept because it is the operator's immediate
/// correlate on the host.
pub(crate) struct FindingLog<'a> {
    event_id: Option<&'a str>,
    severity: &'static str,
    event_type: &'static str,
    action: &'static str,
    pid: u32,
}

impl<'a> FindingLog<'a> {
    pub(crate) fn new(
        event_id: Option<&'a str>,
        severity: &'static str,
        event_type: &'static str,
        action: &'static str,
        pid: u32,
    ) -> Self {
        Self {
            event_id,
            severity,
            event_type,
            action,
            pid,
        }
    }
}

impl fmt::Display for FindingLog<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let raw_id = self.event_id.unwrap_or("pending");
        let clean_id = sanitize_log_field(raw_id, 128);
        write!(
            f,
            "[event_id={}] {} {} action={} pid={}",
            clean_id, self.severity, self.event_type, self.action, self.pid
        )
    }
}

/// Even an accidental `Debug` formatting of this wrapper uses the allowlisted
/// Display form; there is no derived field dump to bypass redaction.
impl fmt::Debug for FindingLog<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::{Finding, FindingType, ProcessInfo, Severity};
    use serde_json::json;
    use std::fmt;
    use std::io;

    const API_KEY_CANARY: &str = "CANARY_NOT_REAL_API_KEY_4d21";
    const AUTH_CANARY: &str = "CANARY_NOT_REAL_BEARER_8ba7";
    const KEY_CANARY: &str = "CANARY_NOT_REAL_PRIVATE_KEY_BODY_6c02";
    const CONFIG_CANARY: &str = "CANARY_NOT_REAL_CONFIG_SECRET_1f93";
    const COMMAND_CANARY: &str = "CANARY_NOT_REAL_CLI_PASSWORD_7e44";
    const FINDING_CANARY: &str = "CANARY_NOT_REAL_FINDING_DETAIL_0a55";

    fn assert_no_canary(text: &str, canary: &str) {
        assert!(
            !text.contains(canary),
            "redacted text must not carry the synthetic canary"
        );
    }

    #[derive(Debug)]
    struct Inner;

    impl fmt::Display for Inner {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "inner: Authorization: Bearer {AUTH_CANARY}")
        }
    }

    impl Error for Inner {}

    #[derive(Debug)]
    struct Outer;

    impl fmt::Display for Outer {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "outer: X-API-Key: {API_KEY_CANARY}")
        }
    }

    impl Error for Outer {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            Some(&Inner)
        }
    }

    #[test]
    fn api_key_header_is_redacted() {
        let input = format!("request head\r\nX-API-Key: {API_KEY_CANARY}\r\nContent-Length: 2");
        let redacted = redact_secrets(&input);
        assert_no_canary(&redacted, API_KEY_CANARY);
        assert!(redacted.contains("X-API-Key:"));
        assert!(redacted.contains(REDACTED));
    }

    #[test]
    fn authorization_header_is_redacted() {
        let input = format!("Authorization: Bearer {AUTH_CANARY}");
        let redacted = redact_secrets(&input);
        assert_no_canary(&redacted, AUTH_CANARY);
        assert!(redacted.contains("Authorization:"));
    }

    #[test]
    fn private_key_contents_are_redacted_as_a_whole_document() {
        let input =
            format!("-----BEGIN PRIVATE KEY-----\n{KEY_CANARY}\n-----END PRIVATE KEY-----\n");
        let redacted = redact_secrets(&input);
        assert_no_canary(&redacted, KEY_CANARY);
        assert!(redacted.contains("PRIVATE KEY MATERIAL"));
    }

    #[test]
    fn secret_bearing_config_error_is_redacted() {
        let input = format!("TOML parse error: api_key = \"{CONFIG_CANARY}\"\n");
        let redacted = redact_secrets(&input);
        assert_no_canary(&redacted, CONFIG_CANARY);
        assert!(redacted.contains("api_key"));
        assert!(redacted.contains(REDACTED));
    }

    #[test]
    fn command_line_credentials_are_not_in_the_summary() {
        let args = [
            "openssl",
            "req",
            "--password",
            COMMAND_CANARY,
            "--api-key=another-value",
            "/tmp/warden-canary.pem",
        ];
        let summary = safe_command_summary(&args);
        assert_no_canary(&summary, COMMAND_CANARY);
        assert!(!summary.contains("/tmp/warden-canary.pem"));
        assert!(summary.contains("req"));
        assert!(summary.contains("--password"));
    }

    #[test]
    fn nested_formatted_errors_are_redacted_without_debug() {
        let outer = Outer;
        let rendered = safe_error(&outer);
        assert_no_canary(&rendered, API_KEY_CANARY);
        assert_no_canary(&rendered, AUTH_CANARY);
        assert!(rendered.contains("outer"));
        assert!(rendered.contains("inner"));
    }

    #[test]
    fn io_error_chain_is_rendered_without_raw_debug() {
        let err = io::Error::new(io::ErrorKind::PermissionDenied, "no canary here");
        let rendered = safe_error(&err);
        assert!(rendered.contains("no canary here"));
        assert!(!rendered.contains("PermissionDenied {"));
    }

    #[test]
    fn finding_log_omits_sensitive_fields_but_keeps_audit_metadata() {
        let finding = Finding {
            source_ts_ns: 42,
            event_type: FindingType::AccessDenied,
            severity: Severity::High,
            summary: format!("summary with {FINDING_CANARY}"),
            detail: json!({"cmdline": FINDING_CANARY, "secret": FINDING_CANARY}),
            process: ProcessInfo {
                pid: 4242,
                ppid: 1,
                uid: 0,
                comm: "canary-comm".to_string(),
                exe: Some(format!("/tmp/{FINDING_CANARY}")),
                cmdline: Some(FINDING_CANARY.to_string()),
                cgroup: Some(FINDING_CANARY.to_string()),
                starttime: Some(7),
            },
            target_pid: None,
            wants_kill: false,
        };
        let line = FindingLog::new(
            Some("event-001"),
            finding.severity_str(),
            finding.event_type_str(),
            "observed",
            finding.process.pid,
        )
        .to_string();

        assert_no_canary(&line, FINDING_CANARY);
        assert!(line.contains("event_id=event-001"));
        assert!(line.contains("high"));
        assert!(line.contains("endpoint:access_denied"));
        assert!(line.contains("action=observed"));
        assert!(line.contains("pid=4242"));
    }

    #[test]
    fn l4_01_sanitize_log_field_neutralizes_controls_ansi_bidi_and_caps() {
        let raw = "a\r\nb\tc\u{1b}[31mRED\u{1b}[0m\u{1b}]0;title\u{07}\u{202e}rtl\u{0007}";
        let clean = sanitize_log_field(raw, 512);
        assert!(!clean.chars().any(|c| c.is_control()), "{clean:?}");
        assert!(!clean.contains('\u{1b}'), "{clean:?}");
        assert!(!clean.contains('\u{202e}'), "{clean:?}");
        assert!(clean.contains("a\\r\\nb\\tc"), "{clean:?}");
        assert!(clean.contains("RED"), "{clean:?}");
        assert!(
            !clean.contains("title"),
            "OSC sequence must be stripped: {clean:?}"
        );
        assert!(
            clean.contains("\\u{202e}rtl"),
            "bidi override must be visible: {clean:?}"
        );
        assert_eq!(sanitize_log_field("abcdefghij", 4), "abcd");
        assert_eq!(sanitize_log_field("\n\n\n\n", 5), "\\n\\n");
        assert_eq!(sanitize_log_field("ignored", 0), "");

        let url =
            redact_url_for_display("https://user:pass@host.example/p?token=secret#frag\u{1b}[31m");
        assert!(!url.chars().any(|c| c.is_control()), "{url:?}");
        assert!(!url.contains("user:pass"), "{url:?}");
        assert!(!url.contains("token="), "{url:?}");
        assert!(!url.contains("secret"), "{url:?}");

        let redacted = redact_secrets("line1\r\napi_key = 'secretvalue'\u{1b}[31m\nline3");
        assert!(!redacted.chars().any(|c| c.is_control()), "{redacted:?}");
        assert!(redacted.contains("api_key = [REDACTED]"), "{redacted:?}");
        assert!(redacted.contains("\\r\\n"), "{redacted:?}");

        let line = FindingLog::new(
            Some("evt\nforged\u{1b}[2J"),
            "high",
            "endpoint:test",
            "observed",
            1,
        )
        .to_string();
        assert!(!line.contains('\n'), "{line:?}");
        assert!(!line.contains('\u{1b}'), "{line:?}");
        assert!(line.contains("evt\\nforged"), "{line:?}");
    }

    #[test]
    fn debug_formatting_cannot_bypass_the_allowlist() {
        let line = format!(
            "{:?}",
            FindingLog::new(None, "critical", "endpoint:self_tamper", "killed", 9)
        );
        assert!(line.contains("endpoint:self_tamper"));
        assert!(line.contains("action=killed"));
        assert!(!line.contains("Finding {"));
        assert!(!line.contains("ProcessInfo"));
    }
}
