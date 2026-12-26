//! nginx access-log helpers shared by `source-file` and `source-syslog`.

/// Regex of the nginx `combined` format (optionally followed by more
/// fields, e.g. a trailing `"$host"`). Groups: 1 `$remote_addr`,
/// 2 `$remote_user`, 3 `$time_local`, 4 `$request`, 5 `$status`,
/// 6 `$body_bytes_sent`, 7 `$http_referer`, 8 `$http_user_agent`
/// (see [`referer_field`] for turning group 7 into an `Option`).
///
/// `$remote_user` is whatever the client put into a Basic `Authorization`
/// header: nginx escapes `"`, `\` and control bytes (`\x22`…) but not
/// spaces, `[` or `]`. The field is therefore matched lazily up to the
/// first ` [<time>] "` (the time itself contains no brackets) — since the
/// user cannot contain a raw `"`, only the real timestamp is followed by the
/// quoted request. A stricter `\S+` made every line with a spaced username
/// (`"a b:pw"`) unparseable, i.e. invisible to all HTTP detectors.
pub const COMBINED_PATTERN: &str =
    r#"^([0-9a-fA-F.:]+) - (.*?) \[([^\[\]]+)\] "([^"]*)" (\d{3}) (\d+) "([^"]*)" "([^"]*)""#;

/// The logged `$http_referer` as an `Option` (`-` and empty = none).
pub fn referer_field(raw: &str) -> Option<String> {
    (!raw.is_empty() && raw != "-").then(|| raw.to_string())
}

/// Extract the virtual host from the text that follows the `combined` part
/// of an nginx access-log line.
///
/// Many deployments append `"$host"` (or `"$server_name"`) as the **last**
/// quoted field, e.g.
/// `... "GET /x HTTP/1.1" 200 5 "-" "UA" "site-a.example.org"`. `rest` is the part of
/// the line after the user-agent field. Returns `None` when there is no
/// trailing quoted field or it does not look like a host name (empty, `-`,
/// whitespace inside, longer than 253 bytes).
pub fn trailing_vhost(rest: &str) -> Option<String> {
    let rest = rest.trim_end();
    let body = rest.strip_suffix('"')?;
    let start = body.rfind('"')?;
    let host = &body[start + 1..];
    if host.is_empty()
        || host == "-"
        || host.len() > 253
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

/// Method placeholder for a request line that could not be split (`""`,
/// `"-"`, TLS/binary garbage).
pub const MALFORMED_METHOD: &str = "-";

/// Split an access-log `$request` field into `(method, target, protocol)`.
///
/// Never fails: nginx logs connections that never sent a valid request line
/// (`"" 400`, `"-" 400`, a TLS ClientHello on the plain-HTTP port escaped as
/// `\x16\x03\x01…`) and those are exactly what connection floods look
/// like, so they must still become events for the rate / 4xx detectors.
/// Such lines yield `("-", "", "")` — an empty target that no path-based
/// detector matches. A line is malformed when it has fewer than two
/// space-separated parts or its first part is not an HTTP token (RFC 9110
/// `tchar`), which rejects escaped binary garbage that happens to contain a
/// space.
///
/// The target is everything between the method and the protocol, spaces
/// included: nginx before 1.21.1 accepts a space inside the request target
/// and serves the whole of it (`GET /a.php /../b.html HTTP/1.1` is
/// `/b.html`), so the first word alone would be a path the server never
/// answered for. Without a protocol at the end (HTTP/0.9, or a line nginx
/// refused) the target is the second word, as before.
pub fn split_request_line(request: &str) -> (String, String, String) {
    fn is_protocol(p: &str) -> bool {
        matches!(p.strip_prefix("HTTP/").map(str::as_bytes),
                 Some([major, b'.', minor]) if major.is_ascii_digit() && minor.is_ascii_digit())
    }
    let malformed = || (MALFORMED_METHOD.to_string(), String::new(), String::new());
    let Some((method, rest)) = request.split_once(' ') else {
        return malformed();
    };
    let is_token = !method.is_empty()
        && method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    if !is_token {
        return malformed();
    }
    let (target, protocol) = match rest.rsplit_once(' ') {
        Some((target, protocol)) if is_protocol(protocol) => (target, protocol),
        _ => rest.split_once(' ').unwrap_or((rest, "")),
    };
    (method.to_string(), target.to_string(), protocol.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn combined(line: &str) -> Option<(String, String, String, String)> {
        let re = regex::Regex::new(COMBINED_PATTERN).unwrap();
        let c = re.captures(line)?;
        Some((
            c[2].to_string(),
            c[3].to_string(),
            c[4].to_string(),
            c[8].to_string(),
        ))
    }

    #[test]
    fn combined_pattern_tolerates_odd_remote_users() {
        let tail =
            r#" [20/Nov/2026:10:00:00 +0000] "GET /admin/ HTTP/1.1" 401 179 "-" "Mozilla/5.0""#;
        for user in [
            "-",
            "admin",
            "a b",
            "John Smith  jr",
            r"x\x22y",                                   // escaped quote
            "a]b [c",                                    // brackets
            "u [01/Jan/2026:00:00:00 +0000] q",          // fake timestamp
            "u [01/Jan/2026:00:00:00 +0000] \\x22GET /", // fake request start
        ] {
            let line = format!("100.64.90.1 - {user}{tail}");
            let (u, ts, req, ua) = combined(&line).unwrap_or_else(|| panic!("{line}"));
            assert_eq!(u, user);
            assert_eq!(ts, "20/Nov/2026:10:00:00 +0000");
            assert_eq!(req, "GET /admin/ HTTP/1.1");
            assert_eq!(ua, "Mozilla/5.0");
        }
        // IPv6 and a trailing vhost field.
        let line = r#"2001:db8::7 - a b [20/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 401 0 "-" "UA" "panel.node-a.example.org""#;
        assert_eq!(combined(line).unwrap().0, "a b");
        assert!(combined("garbage").is_none());
    }

    #[test]
    fn splits_normal_request_lines() {
        assert_eq!(
            split_request_line("POST //xmlrpc.php HTTP/1.1"),
            ("POST".into(), "//xmlrpc.php".into(), "HTTP/1.1".into())
        );
        assert_eq!(
            split_request_line("GET /x"),
            ("GET".into(), "/x".into(), String::new())
        );
        assert_eq!(
            split_request_line("CONNECT node-a.example.org:443 HTTP/1.1").0,
            "CONNECT"
        );
        assert_eq!(split_request_line("GET / HTTP/2.0"), ("GET".into(), "/".into(), "HTTP/2.0".into()));
        assert_eq!(split_request_line("GET "), ("GET".into(), String::new(), String::new()));
    }

    #[test]
    fn a_space_inside_the_target_stays_in_the_target() {
        // nginx before 1.21.1 serves this as /readme.html.
        assert_eq!(
            split_request_line("GET /wp-admin/post.php /../../readme.html HTTP/1.1"),
            ("GET".into(), "/wp-admin/post.php /../../readme.html".into(), "HTTP/1.1".into())
        );
        assert_eq!(
            split_request_line("GET /a b c?d=e f HTTP/1.0"),
            ("GET".into(), "/a b c?d=e f".into(), "HTTP/1.0".into())
        );
        // No protocol at the end: the second word, as before.
        assert_eq!(split_request_line("GET /a b"), ("GET".into(), "/a".into(), "b".into()));
        assert_eq!(
            split_request_line("GET /a HTTP/1.1 x"),
            ("GET".into(), "/a".into(), "HTTP/1.1 x".into())
        );
        assert_eq!(split_request_line("GET /a HTTP/11"), ("GET".into(), "/a".into(), "HTTP/11".into()));
    }

    #[test]
    fn malformed_request_lines_become_placeholders() {
        let empty = ("-".to_string(), String::new(), String::new());
        for raw in [
            "",
            "-",
            "GET",
            "\\x16\\x03\\x01\\x00\\xF7\\x01\\x00\\x00\\xF3\\x03\\x03",
            "\\x16\\x03\\x01 \\x00\\xF7 garbage",
            " /leading-space HTTP/1.1",
        ] {
            assert_eq!(split_request_line(raw), empty, "{raw:?}");
        }
    }

    #[test]
    fn extracts_last_quoted_field() {
        assert_eq!(
            trailing_vhost(r#" "site-a.example.org""#).as_deref(),
            Some("site-a.example.org")
        );
        assert_eq!(
            trailing_vhost(r#" "x" "Shop.Example.ORG"  "#).as_deref(),
            Some("shop.example.org")
        );
        assert_eq!(trailing_vhost(r#" 0.123 "a.b""#).as_deref(), Some("a.b"));
    }

    #[test]
    fn rejects_missing_or_bogus() {
        assert!(trailing_vhost("").is_none());
        assert!(trailing_vhost(" 0.123").is_none());
        assert!(trailing_vhost(r#" "-""#).is_none());
        assert!(trailing_vhost(r#" """#).is_none());
        assert!(trailing_vhost(r#" "a b""#).is_none());
    }
}
