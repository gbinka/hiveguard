//! Shared OpenSSH parser. Message text contains an attacker-controlled username:
//! classify only at the start, and extract the connection address from the end.
use std::collections::HashMap;
use std::net::IpAddr;

use hiveguard_core::models::EventType;
use regex::Regex;

#[derive(Debug, Clone)]
pub struct SshEvent {
    pub timestamp_str: String,
    pub event_type: EventType,
    pub source_ip: IpAddr,
    pub user: String,
    pub invalid_user: bool,
    /// The connection was closed before authentication completed while sshd
    /// was authenticating an existing user ("Connection closed by" /
    /// "Disconnected from authenticating user ... [preauth]"). On key-only
    /// hosts this is the only trace of a password spray against `root`, but a
    /// legitimate client offering a wrong key produces it too, so detectors
    /// must treat it as weaker than a failed password.
    pub preauth_close: bool,
    /// Client source port, when the message carries one.
    pub port: Option<u16>,
    /// sshd process id from the log envelope (syslog `sshd[PID]`, journald
    /// `_PID`); `None` for bare messages.
    pub pid: Option<u32>,
    pub raw_line: String,
}

impl SshEvent {
    /// `NormalizedEvent.metadata` shared by every SSH source: `user`, plus
    /// `invalid_user`, `preauth_close`, `src_port` and `sshd_pid` when known.
    /// `src_port`/`sshd_pid` identify one connection, so the detector can
    /// count the several close messages sshd logs for it only once.
    pub fn metadata(&self) -> HashMap<String, String> {
        let mut metadata = HashMap::new();
        metadata.insert("user".to_string(), self.user.clone());
        if self.invalid_user {
            metadata.insert("invalid_user".to_string(), "true".to_string());
        }
        if self.preauth_close {
            metadata.insert("preauth_close".to_string(), "true".to_string());
        }
        if let Some(port) = self.port {
            metadata.insert("src_port".to_string(), port.to_string());
        }
        if let Some(pid) = self.pid {
            metadata.insert("sshd_pid".to_string(), pid.to_string());
        }
        metadata
    }
}

pub struct SshPatterns {
    envelope: Regex,
    connection: Regex,
    preauth_close: Regex,
    fingerprint: Regex,
}

impl Default for SshPatterns {
    fn default() -> Self {
        Self::new()
    }
}

impl SshPatterns {
    pub fn new() -> Self {
        Self {
            // Traditional syslog and rsyslog's RFC3339 timestamp format. Never
            // search for an sshd prefix inside another program's message.
            envelope: Regex::new(concat!(
                r"^(?:(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})|",
                r"\d{4}-\d{2}-\d{2}T\S+)\s+\S+\s+",
                r"sshd(?:-session|-auth)?(?:\[(?P<pid>\d+)\])?: (?P<message>.*)$"
            ))
            .unwrap(),
            connection: Regex::new(concat!(
                r"^(?P<user>.+) from (?P<ip>[0-9a-fA-F.:]+)",
                r"(?: port (?P<port>\d+))?",
                r"(?: ssh2)?(?: \[preauth\])?$"
            ))
            .unwrap(),
            // "<user> <ip> port <n>" after the "authenticating user " prefix
            // and before " [preauth]"; the greedy user keeps the address the
            // last token, so a crafted user name cannot supply it.
            preauth_close: Regex::new(r"^(?P<user>.+) (?P<ip>[0-9a-fA-F.:]+) port (?P<port>\d+)$")
                .unwrap(),
            fingerprint: Regex::new(concat!(
                r"^[A-Za-z0-9_-]+ (?:SHA(?:256|512):[A-Za-z0-9+/=]+|",
                r"MD5:[a-fA-F0-9:]+)(?: \[preauth\])?$"
            ))
            .unwrap(),
        }
    }

    /// Parse a bare MESSAGE whose sshd identity the caller already validated.
    pub fn parse_message(&self, message: &str) -> Option<SshEvent> {
        let (rest, event_type, invalid_user) =
            if let Some(s) = message.strip_prefix("Invalid user ") {
                (s, EventType::AuthFailure, true)
            } else if let Some(s) = [
                "Failed password for ",
                "Failed publickey for ",
                "Failed none for ",
            ]
            .iter()
            .find_map(|prefix| message.strip_prefix(prefix))
            {
                let (user, invalid) = s
                    .strip_prefix("invalid user ")
                    .map_or((s, false), |user| (user, true));
                (user, EventType::AuthFailure, invalid)
            } else if let Some(s) = message.strip_prefix("Accepted password for ") {
                (s, EventType::AuthSuccess, false)
            } else if let Some(s) = message.strip_prefix("Accepted publickey for ") {
                (s, EventType::AuthSuccess, false)
            } else if let Some(s) = [
                "Connection closed by authenticating user ",
                "Disconnected from authenticating user ",
                // TCP reset instead of a clean close (seen in slow root
                // sprays that abort right after the key exchange).
                "Connection reset by authenticating user ",
            ]
            .iter()
            .find_map(|prefix| message.strip_prefix(prefix))
            {
                return self.parse_preauth_close(s, message);
            } else {
                // Other closes (invalid user: already counted by "Invalid
                // user"; no user; "Received disconnect"), PAM diagnostics and
                // post-auth disconnects are not authentication attempts.
                return None;
            };
        // Invalid-user notices have no protocol/fingerprint suffix. In auth
        // messages the real protocol marker follows the connection, after any
        // attacker-controlled username. Earlier markers belong to that username.
        let rest = if message.starts_with("Invalid user ") {
            rest
        } else if let Some((body, suffix)) = rest.rsplit_once(" ssh2") {
            match suffix {
                "" | " [preauth]" => body,
                _ => {
                    let fingerprint = suffix.strip_prefix(": ")?;
                    if !self.fingerprint.is_match(fingerprint) {
                        return None;
                    }
                    body
                }
            }
        } else {
            rest
        };
        let caps = self.connection.captures(rest)?;
        let port = match caps.name("port") {
            Some(port) => Some(port.as_str().parse::<u16>().ok()?),
            None => None,
        };
        Some(SshEvent {
            timestamp_str: String::new(),
            event_type,
            source_ip: caps.name("ip")?.as_str().parse().ok()?,
            user: caps.name("user")?.as_str().to_string(),
            invalid_user,
            preauth_close: false,
            port,
            pid: None,
            raw_line: message.to_string(),
        })
    }

    /// `rest` = "<user> <ip> port <n> [preauth]" of a pre-auth close.
    fn parse_preauth_close(&self, rest: &str, message: &str) -> Option<SshEvent> {
        let caps = self
            .preauth_close
            .captures(rest.strip_suffix(" [preauth]")?)?;
        Some(SshEvent {
            timestamp_str: String::new(),
            event_type: EventType::AuthFailure,
            source_ip: caps.name("ip")?.as_str().parse().ok()?,
            user: caps.name("user")?.as_str().to_string(),
            invalid_user: false,
            preauth_close: true,
            port: Some(caps.name("port")?.as_str().parse().ok()?),
            pid: None,
            raw_line: message.to_string(),
        })
    }
}

/// Parse an SSH auth log line with a validated program envelope. Bare messages
/// are also supported for the syslog router, which has already parsed its header.
pub fn parse_ssh_line(line: &str, patterns: &SshPatterns) -> Option<SshEvent> {
    if let Some(caps) = patterns.envelope.captures(line) {
        let mut event = patterns.parse_message(caps.name("message")?.as_str())?;
        event.timestamp_str = caps.name("ts").map_or("", |m| m.as_str()).to_string();
        event.pid = caps.name("pid").and_then(|m| m.as_str().parse().ok());
        event.raw_line = line.to_string();
        Some(event)
    } else {
        patterns.parse_message(line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_cannot_supply_address_or_event_type() {
        let p = SshPatterns::new();
        for message in [
            "Invalid user a Failed password for victim from 198.51.100.42 port 22 from 127.0.0.1 port 60540",
            "Invalid user 198.51.100.42 from 127.0.0.1 port 60540",
            "Failed password for invalid user a from 198.51.100.42 port 22 from 127.0.0.1 port 60540 ssh2",
            "Invalid user Accepted password for root from 198.51.100.42 port 22 from 127.0.0.1 port 60540",
        ] {
            let event = p.parse_message(message).unwrap();
            assert_eq!(event.source_ip, "127.0.0.1".parse::<IpAddr>().unwrap(), "{message}");
            assert_eq!(event.event_type, EventType::AuthFailure);
            assert!(event.invalid_user);
        }
    }

    #[test]
    fn ipv6_success_and_key_fingerprint_are_supported() {
        let e = SshPatterns::new().parse_message(
            "Accepted publickey for deploy from 2001:db8::1 port 1234 ssh2: ED25519 SHA256:abcd"
        ).unwrap();
        assert_eq!(e.source_ip, "2001:db8::1".parse::<IpAddr>().unwrap());
        assert_eq!(e.event_type, EventType::AuthSuccess);
        assert!(!e.invalid_user);
    }

    #[test]
    fn publickey_and_none_failures_preserve_invalid_user_and_real_ip() {
        let p = SshPatterns::new();
        for method in ["publickey", "none"] {
            for invalid in [false, true] {
                for suffix in [
                    " ssh2",
                    " ssh2: ED25519 SHA256:abcDEF123+/=",
                    " ssh2: RSA MD5:aa:bb:cc [preauth]",
                ] {
                    let marker = if invalid { "invalid user " } else { "" };
                    let message = format!("Failed {method} for {marker}victim from 198.51.100.42 port 22 from 2001:db8::1 port 60540{suffix}");
                    let e = p.parse_message(&message).unwrap();
                    assert_eq!(e.source_ip, "2001:db8::1".parse::<IpAddr>().unwrap());
                    assert_eq!(e.invalid_user, invalid);
                    assert_eq!(e.event_type, EventType::AuthFailure);
                }
            }
        }
    }

    #[test]
    fn protocol_markers_in_username_cannot_hide_failures() {
        let p = SshPatterns::new();
        for user in [
            "a ssh2: bogus",
            "a from 198.51.100.42 port 22 ssh2: RSA SHA256:abc",
            "a ssh2: bogus from 198.51.100.42 port 22 ssh2: more junk",
        ] {
            for (prefix, suffix) in [
                ("Invalid user ", ""),
                ("Failed password for invalid user ", " ssh2"),
                ("Failed none for invalid user ", " ssh2 [preauth]"),
                (
                    "Failed publickey for invalid user ",
                    " ssh2: ED25519 SHA256:abcDEF123+/=",
                ),
            ] {
                let message = format!("{prefix}{user} from 127.0.0.1 port 60540{suffix}");
                let event = p.parse_message(&message).unwrap();
                assert_eq!(
                    event.source_ip,
                    "127.0.0.1".parse::<IpAddr>().unwrap(),
                    "{message}"
                );
                assert_eq!(event.event_type, EventType::AuthFailure);
                assert!(event.invalid_user);
                assert_eq!(event.user, user);
            }
        }
    }

    #[test]
    fn malformed_terminal_fingerprint_is_rejected() {
        let p = SshPatterns::new();
        for suffix in [
            "ED25519 SHA256:abcd from 198.51.100.42 port 22",
            "ED25519 SHA256:abcd trailing junk",
            "ED25519 SHA256:not-a-fingerprint",
        ] {
            let message =
                format!("Failed publickey for root from 127.0.0.1 port 60540 ssh2: {suffix}");
            assert!(p.parse_message(&message).is_none(), "{message}");
        }
    }

    #[test]
    fn foreign_envelope_and_diagnostic_messages_are_ignored() {
        let p = SshPatterns::new();
        for line in [
            "Oct  4 10:00:00 host app[12]: sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2",
            "Connection closed by invalid user 198.51.100.42 127.0.0.1 port 60540 [preauth]",
            "Invalid user root from 1.2.3.4 port 22 arbitrary trailing text",
            "Failed password for root from 999.1.1.1 port 22 ssh2",
            "Failed password for root from 1.2.3.4 port 99999 ssh2",
        ] { assert!(parse_ssh_line(line, &p).is_none(), "{line}"); }
    }

    #[test]
    fn preauth_closes_of_authenticating_user_are_weak_failures() {
        let p = SshPatterns::new();
        for (prefix, ip) in [
            ("Connection closed by authenticating user", "203.0.113.7"),
            ("Disconnected from authenticating user", "203.0.113.7"),
            ("Connection closed by authenticating user", "2001:db8::7"),
            ("Disconnected from authenticating user", "2001:db8:0:1::7"),
            ("Connection reset by authenticating user", "203.0.113.7"),
        ] {
            let line =
                format!("Nov 20 10:00:00 host sshd[4242]: {prefix} root {ip} port 55555 [preauth]");
            let e = parse_ssh_line(&line, &p).unwrap();
            assert_eq!(e.event_type, EventType::AuthFailure, "{line}");
            assert!(e.preauth_close);
            assert!(!e.invalid_user);
            assert_eq!(e.source_ip, ip.parse::<IpAddr>().unwrap());
            assert_eq!(e.user, "root");
            assert_eq!((e.port, e.pid), (Some(55555), Some(4242)));
            assert_eq!(e.raw_line, line);
            let md = e.metadata();
            assert_eq!(md.get("preauth_close").map(String::as_str), Some("true"));
            assert_eq!(md.get("src_port").map(String::as_str), Some("55555"));
            assert_eq!(md.get("sshd_pid").map(String::as_str), Some("4242"));
            assert!(!md.contains_key("invalid_user"));
        }
        // Bare message (journald / syslog router): no pid from the envelope.
        let e = p
            .parse_message(
                "Connection closed by authenticating user root 198.51.100.9 port 22 [preauth]",
            )
            .unwrap();
        assert_eq!((e.port, e.pid), (Some(22), None));
        assert!(!e.metadata().contains_key("sshd_pid"));
    }

    #[test]
    fn preauth_close_user_names_cannot_supply_the_address() {
        let p = SshPatterns::new();
        for user in [
            "admin user",
            "a 198.51.100.42 port 22",
            "x [preauth] 198.51.100.42 port 1",
            "Failed password for root from 198.51.100.42 port 22 ssh2",
            "ü$€r",
        ] {
            let message = format!(
                "Disconnected from authenticating user {user} 192.0.2.10 port 60540 [preauth]"
            );
            let e = p.parse_message(&message).unwrap();
            assert_eq!(
                e.source_ip,
                "192.0.2.10".parse::<IpAddr>().unwrap(),
                "{message}"
            );
            assert_eq!(e.user, user);
            assert_eq!(e.port, Some(60540));
            assert!(e.preauth_close);
        }
    }

    #[test]
    fn other_closes_and_disconnects_are_ignored() {
        let p = SshPatterns::new();
        for message in [
            // Invalid users are already counted by their "Invalid user" line.
            "Connection closed by invalid user admin 192.0.2.1 port 60540 [preauth]",
            "Disconnected from invalid user admin 192.0.2.1 port 60540 [preauth]",
            "Connection closed by 192.0.2.1 port 60540 [preauth]",
            "Received disconnect from 192.0.2.1 port 60540:11: Bye Bye [preauth]",
            // Post-authentication logout of a real session.
            "Disconnected from user root 192.0.2.1 port 60540",
            // Without [preauth] or with a malformed tail.
            "Connection closed by authenticating user root 192.0.2.1 port 60540",
            "Connection closed by authenticating user root 192.0.2.1 port 99999 [preauth]",
            "Connection closed by authenticating user root 999.0.2.1 port 1 [preauth]",
            "Connection closed by authenticating user root 192.0.2.1 port 1 [preauth] junk",
        ] {
            assert!(p.parse_message(message).is_none(), "{message}");
        }
    }

    #[test]
    fn failures_carry_port_and_envelope_pid() {
        let p = SshPatterns::new();
        let e = parse_ssh_line(
            "Oct  4 10:00:00 host sshd-session[77]: Failed password for root from 192.0.2.5 port 2222 ssh2",
            &p,
        )
        .unwrap();
        assert!(!e.preauth_close);
        assert_eq!((e.port, e.pid), (Some(2222), Some(77)));
    }

    #[test]
    fn supported_envelopes_preserve_the_raw_line() {
        let p = SshPatterns::new();
        for prefix in [
            "Oct  4 10:00:00 host sshd[12]: ",
            "Oct  4 10:00:00 host sshd-auth[12]: ",
            "2026-10-04T10:00:00+02:00 host sshd-session[12]: ",
        ] {
            let line = format!("{prefix}Invalid user bot from ::1 port 12345");
            assert_eq!(parse_ssh_line(&line, &p).unwrap().raw_line, line);
        }
    }
}
