use std::collections::HashMap;
use std::net::IpAddr;

use chrono::{DateTime, FixedOffset, NaiveDateTime, Utc};
use regex::Regex;
use tracing::trace;

use hiveguard_core::models::{EventType, NormalizedEvent};

pub use hiveguard_plugin_utils::ssh::{parse_ssh_line, SshEvent, SshPatterns};

pub fn parse_syslog_timestamp(ts: &str) -> Option<DateTime<Utc>> {
    let current_year = Utc::now().format("%Y").to_string();
    let with_year = format!("{} {}", current_year, ts);
    NaiveDateTime::parse_from_str(&with_year, "%Y %b %e %H:%M:%S").ok().map(|naive| naive.and_utc())
}

pub fn ssh_event_to_normalized(event: SshEvent) -> NormalizedEvent {
    let metadata = event.metadata();
    NormalizedEvent {
        timestamp: parse_syslog_timestamp(&event.timestamp_str).unwrap_or_else(Utc::now),
        source_ip: event.source_ip,
        event_type: event.event_type,
        source_name: "ssh".to_string(),
        raw_line: event.raw_line,
        metadata,
    }
}

#[derive(Debug, Clone)]
pub struct NginxEvent {
    pub source_ip: IpAddr,
    pub timestamp: DateTime<Utc>,
    pub method: String,
    pub path: String,
    pub status_code: u16,
    pub user_agent: String,
    /// `$remote_user` as logged (`-` = no credentials).
    pub remote_user: String,
    /// `$http_referer` (`None` for `-`).
    pub referer: Option<String>,
    pub vhost: Option<String>,
    pub raw_line: String,
}

pub struct NginxPattern {
    combined: Regex,
}

impl NginxPattern {
    pub fn new() -> Self {
        Self {
            combined: Regex::new(hiveguard_plugin_utils::nginx::COMBINED_PATTERN).unwrap(),
        }
    }
}

fn parse_nginx_timestamp(ts: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_str(ts, "%d/%b/%Y:%H:%M:%S %z").ok().map(|dt: DateTime<FixedOffset>| dt.with_timezone(&Utc))
}

pub fn parse_nginx_line(line: &str, pattern: &NginxPattern) -> Option<NginxEvent> {
    let caps = pattern.combined.captures(line)?;
    // Malformed request lines still yield an event (method "-", empty path).
    let (method, path, _) = hiveguard_plugin_utils::nginx::split_request_line(&caps[4]);
    Some(NginxEvent {
        source_ip: caps[1].parse().ok()?,
        timestamp: parse_nginx_timestamp(&caps[3]).unwrap_or_else(Utc::now),
        method,
        path,
        status_code: caps[5].parse().ok()?,
        user_agent: caps[8].to_string(),
        remote_user: caps[2].to_string(),
        referer: hiveguard_plugin_utils::nginx::referer_field(&caps[7]),
        vhost: hiveguard_plugin_utils::nginx::trailing_vhost(&line[caps.get(0)?.end()..]),
        raw_line: line.to_string(),
    })
}

pub fn nginx_event_to_normalized(event: NginxEvent) -> NormalizedEvent {
    let event_type = match event.status_code {
        400..=499 => EventType::Http4xx,
        500..=599 => EventType::Http5xx,
        _ => EventType::HttpRequest,
    };
    let mut metadata = HashMap::new();
    metadata.insert("path".to_string(), event.path);
    metadata.insert("method".to_string(), event.method);
    metadata.insert("user_agent".to_string(), event.user_agent);
    metadata.insert("status_code".to_string(), event.status_code.to_string());
    metadata.insert("remote_user".to_string(), event.remote_user);
    if let Some(referer) = event.referer {
        metadata.insert("referer".to_string(), referer);
    }
    if let Some(vhost) = event.vhost {
        metadata.insert("vhost".to_string(), vhost);
    }
    NormalizedEvent {
        timestamp: event.timestamp,
        source_ip: event.source_ip,
        event_type,
        source_name: "nginx".to_string(),
        raw_line: event.raw_line,
        metadata,
    }
}

#[derive(Debug, Clone)]
pub struct PostfixEvent {
    pub timestamp_str: String,
    pub source_ip: IpAddr,
    pub mechanism: String,
    pub raw_line: String,
}

pub struct PostfixPatterns {
    sasl_warning: Regex,
    sasl_login_failed: Regex,
    syslog_timestamp: Regex,
}

impl PostfixPatterns {
    pub fn new() -> Self {
        Self {
            sasl_warning: Regex::new(r"warning:\s+\S+\[(?P<ip>[^\]]+)\]:\s+SASL\s+(?P<mech>\S+)\s+authentication\s+failed").unwrap(),
            sasl_login_failed: Regex::new(r"SASL\s+LOGIN\s+authentication\s+failed.*client=\S+\[(?P<ip>[^\]]+)\]").unwrap(),
            syslog_timestamp: Regex::new(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+").unwrap(),
        }
    }
}

pub fn parse_postfix_line(line: &str, patterns: &PostfixPatterns) -> Option<PostfixEvent> {
    let timestamp_str = patterns.syslog_timestamp.captures(line).and_then(|caps| caps.name("ts")).map(|m| m.as_str().to_string()).unwrap_or_default();
    if let Some(caps) = patterns.sasl_warning.captures(line) {
        return Some(PostfixEvent { timestamp_str, source_ip: caps.name("ip")?.as_str().parse().ok()?, mechanism: caps.name("mech").map(|m| m.as_str().to_string()).unwrap_or_default(), raw_line: line.to_string() });
    }
    if let Some(caps) = patterns.sasl_login_failed.captures(line) {
        return Some(PostfixEvent { timestamp_str, source_ip: caps.name("ip")?.as_str().parse().ok()?, mechanism: "LOGIN".to_string(), raw_line: line.to_string() });
    }
    trace!(line = line, "postfix line did not match any known pattern");
    None
}

pub fn postfix_event_to_normalized(event: PostfixEvent) -> NormalizedEvent {
    let mut metadata = HashMap::new();
    metadata.insert("mechanism".to_string(), event.mechanism);
    NormalizedEvent {
        timestamp: parse_syslog_timestamp(&event.timestamp_str).unwrap_or_else(Utc::now),
        source_ip: event.source_ip,
        event_type: EventType::SmtpAuthFailure,
        source_name: "postfix".to_string(),
        raw_line: event.raw_line,
        metadata,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_parser_emits_auth_failure() {
        let event = parse_ssh_line("May  7 11:42:12 host sshd[123]: Failed password for invalid user root from 192.0.2.1 port 22 ssh2", &SshPatterns::new()).unwrap();
        assert_eq!(event.source_ip, "192.0.2.1".parse::<IpAddr>().unwrap());
        assert!(event.invalid_user);
    }

    #[test]
    fn nginx_parser_emits_http4xx() {
        let event = parse_nginx_line(r#"203.0.113.9 - - [08/Apr/2026:14:31:11 +0000] "GET /wp-login.php HTTP/1.1" 404 153 "-" "scanner""#, &NginxPattern::new()).unwrap();
        assert_eq!(nginx_event_to_normalized(event).event_type, EventType::Http4xx);
        let event = parse_nginx_line(r#"9.9.9.9 - - [10/Oct/2026:03:43:27 +0000] "POST /wp-login.php HTTP/1.1" 200 5 "-" "UA" "site-a.example.org""#, &NginxPattern::new()).unwrap();
        assert_eq!(nginx_event_to_normalized(event).metadata.get("vhost").map(String::as_str), Some("site-a.example.org"));
    }

    #[test]
    fn nginx_parser_tolerates_odd_remote_users() {
        for user in ["-", "a b", r"x\x22y", "a]b [c"] {
            let line = format!(
                r#"100.64.90.2 - {user} [20/Nov/2026:10:00:00 +0000] "GET /admin/ HTTP/1.1" 401 179 "-" "UA" "panel.node-a.example.org""#
            );
            let event =
                parse_nginx_line(&line, &NginxPattern::new()).unwrap_or_else(|| panic!("{line}"));
            let event = nginx_event_to_normalized(event);
            assert_eq!(
                event.metadata.get("remote_user").map(String::as_str),
                Some(user)
            );
            assert_eq!(
                event.metadata.get("path").map(String::as_str),
                Some("/admin/")
            );
            assert_eq!(
                event.metadata.get("vhost").map(String::as_str),
                Some("panel.node-a.example.org")
            );
        }
    }

    #[test]
    fn nginx_parser_keeps_malformed_request_lines() {
        for line in [
            r#"100.64.72.70 - - [21/Oct/2026:11:23:01 +0000] "-" 400 166 "-" "-""#,
            r#"100.64.72.70 - - [21/Oct/2026:11:23:01 +0000] "" 400 0 "-" "-""#,
            r#"100.64.72.70 - - [21/Oct/2026:11:23:01 +0000] "\x16\x03\x01\x00\xF7\x01" 400 166 "-" "-""#,
        ] {
            let event =
                parse_nginx_line(line, &NginxPattern::new()).unwrap_or_else(|| panic!("{line}"));
            let event = nginx_event_to_normalized(event);
            assert_eq!(event.event_type, EventType::Http4xx);
            assert_eq!(event.metadata.get("method").map(String::as_str), Some("-"));
            assert_eq!(event.metadata.get("path").map(String::as_str), Some(""));
        }
    }

    #[test]
    fn postfix_parser_emits_smtp_auth_failure() {
        let event = parse_postfix_line("May  7 11:42:12 mail postfix/smtpd[1234]: warning: client.example[192.0.2.5]: SASL PLAIN authentication failed", &PostfixPatterns::new()).unwrap();
        assert_eq!(postfix_event_to_normalized(event).event_type, EventType::SmtpAuthFailure);
    }
}