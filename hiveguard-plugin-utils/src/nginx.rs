//! nginx access-log helpers shared by `source-file` and `source-syslog`.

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
pub fn split_request_line(request: &str) -> (String, String, String) {
    let mut parts = request.splitn(3, ' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next();
    let is_token = !method.is_empty()
        && method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    match target {
        Some(target) if is_token => (
            method.to_string(),
            target.to_string(),
            parts.next().unwrap_or("").to_string(),
        ),
        _ => (MALFORMED_METHOD.to_string(), String::new(), String::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
