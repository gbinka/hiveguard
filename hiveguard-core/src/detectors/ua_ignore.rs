//! User-Agent exemption lists shared by `campaign` and `webshell_probe`.
//!
//! A User-Agent is free text chosen by the client, so a bare substring match
//! (`Googlebot`, `Jetpack`, …) lets anybody opt out of a detector by copying
//! the string. [`UaIgnore`] therefore exempts a request only when the source
//! is *verified*: the event carries the GeoIP `geo_asn` metadata (set by the
//! pipeline when `cti.geoip` is enabled) and that ASN is one of the
//! operators listed in `asns`.
//!
//! Without ASN information (GeoIP disabled) nothing can be verified; the
//! `unverified` flag then decides: `true` keeps the old substring-only
//! behaviour (no false positives on real crawlers, but the list stays a
//! bypass), `false` exempts nothing.
//!
//! An empty `asns` list disables verification (legacy substring-only match).

use crate::models::NormalizedEvent;

/// Default operator ASNs of the crawlers / services in the default lists:
/// Google (Googlebot), Microsoft (bingbot, DuckDuckBot), Yandex, Apple
/// (Applebot), Automattic (Jetpack, WordPress.com).
pub fn default_ignore_user_agent_asns() -> Vec<u32> {
    vec![15169, 8075, 13238, 714, 2635]
}

/// Compiled exemption list (see the module documentation).
#[derive(Debug, Clone)]
pub struct UaIgnore {
    patterns_lower: Vec<String>,
    asns: Vec<u32>,
    unverified: bool,
}

impl UaIgnore {
    pub fn new(patterns: &[String], asns: &[u32], unverified: bool) -> Self {
        Self {
            patterns_lower: patterns
                .iter()
                .map(|u| u.to_ascii_lowercase())
                .filter(|u| !u.is_empty())
                .collect(),
            asns: asns.to_vec(),
            unverified,
        }
    }

    /// `true` when `event` (whose User-Agent is `ua`) must be skipped.
    pub fn exempt(&self, ua: &str, event: &NormalizedEvent) -> bool {
        if self.patterns_lower.is_empty() {
            return false;
        }
        let lower = ua.to_ascii_lowercase();
        if !self
            .patterns_lower
            .iter()
            .any(|u| lower.contains(u.as_str()))
        {
            return false;
        }
        if self.asns.is_empty() {
            return true;
        }
        match event
            .metadata
            .get("geo_asn")
            .and_then(|a| a.trim().parse::<u32>().ok())
        {
            Some(asn) => self.asns.contains(&asn),
            None => self.unverified,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::EventType;
    use std::collections::HashMap;

    fn ev(asn: Option<&str>) -> NormalizedEvent {
        let mut metadata = HashMap::new();
        if let Some(a) = asn {
            metadata.insert("geo_asn".to_string(), a.to_string());
        }
        NormalizedEvent {
            timestamp: chrono::Utc::now(),
            source_ip: "100.64.0.1".parse().unwrap(),
            event_type: EventType::HttpRequest,
            source_name: "nginx".into(),
            raw_line: String::new(),
            metadata,
        }
    }

    #[test]
    fn spoofed_ua_from_foreign_asn_is_not_exempt() {
        let ig = UaIgnore::new(
            &["Googlebot".into()],
            &default_ignore_user_agent_asns(),
            true,
        );
        let ua = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
        assert!(ig.exempt(ua, &ev(Some("15169"))));
        assert!(!ig.exempt(ua, &ev(Some("64496"))));
        assert!(!ig.exempt("curl/8.0", &ev(Some("15169"))));
    }

    #[test]
    fn missing_asn_follows_unverified_flag() {
        let pats = vec!["Jetpack".to_string()];
        let asns = default_ignore_user_agent_asns();
        assert!(UaIgnore::new(&pats, &asns, true).exempt("Jetpack by WordPress.com", &ev(None)));
        assert!(!UaIgnore::new(&pats, &asns, false).exempt("Jetpack by WordPress.com", &ev(None)));
        // Unparsable ASN = no information.
        assert!(!UaIgnore::new(&pats, &asns, false).exempt("Jetpack", &ev(Some("n/a"))));
    }

    #[test]
    fn empty_asn_list_is_legacy_substring_match() {
        let ig = UaIgnore::new(&["Jetpack".into()], &[], false);
        assert!(ig.exempt("Jetpack by WordPress.com", &ev(Some("64496"))));
        assert!(!UaIgnore::new(&[], &[], true).exempt("anything", &ev(None)));
    }
}
