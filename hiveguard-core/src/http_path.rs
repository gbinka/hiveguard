//! HTTP request-target normalisation shared by the HTTP detectors.
//!
//! Detectors used to compare the raw request target from the access log
//! with `starts_with`, so trivially rewritten forms of the same request
//! slipped through: `POST //xmlrpc.php` (nginx merges slashes and hands it to
//! WordPress), `/%78mlrpc.php`, `/./xmlrpc.php`, `/%2egitconfig`,
//! `/..%2f.claude%2f.credentials.json`. The web server decodes and resolves
//! all of these before routing, so the detectors must look at the same
//! canonical path.
//!
//! [`normalize_path`] returns that path: query and fragment cut off, one
//! percent-decode, an absolute-form target (`http://host/x`) reduced to its
//! path, runs of `/` merged, `.` segments dropped and `..` resolved without
//! ever climbing above the root. Attack patterns should additionally be
//! checked after a second decode ([`normalize_path_full`] with 2 rounds) to
//! catch double encoding (`%252e%252e%252f`). [`decode_query`] decodes a
//! query string (`+` → space, then percent-decode) and [`sql_canonical`]
//! folds case, SQL comments and whitespace so that `UNION/**/SELECT`,
//! `union+select` and `UNION%20%20SELECT` all read `union select`.
//!
//! The raw target stays in the event (`metadata["path"]`, `raw_line`) for
//! logs and evidence; these helpers are for matching only.

use std::borrow::Cow;

/// Decode `%XX` escapes once (invalid escapes are kept verbatim, `+` is left
/// alone, invalid UTF-8 is replaced lossily).
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |b: u8| (b as char).to_digit(16);
            if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Split a raw request target into `(path, query)`. The fragment is dropped
/// from both; the query is empty when there is no `?`.
pub fn split_target(target: &str) -> (&str, &str) {
    let without_fragment = target.split('#').next().unwrap_or(target);
    match without_fragment.split_once('?') {
        Some((p, q)) => (p, q),
        None => (without_fragment, ""),
    }
}

/// Reduce an absolute-form target (`http://host:80/x`, used by proxies and
/// proxy probes) to its path; anything else is returned unchanged.
fn strip_absolute_form(path: &str) -> &str {
    let lower_prefix = |p: &str| {
        path.len() >= p.len() && path.as_bytes()[..p.len()].eq_ignore_ascii_case(p.as_bytes())
    };
    let rest = if lower_prefix("http://") {
        &path[7..]
    } else if lower_prefix("https://") {
        &path[8..]
    } else {
        return path;
    };
    match rest.find('/') {
        Some(i) => &rest[i..],
        None => "/",
    }
}

/// `true` when the path needs the slow path (decode / merge / resolve).
fn needs_work(path: &str) -> bool {
    !path.starts_with('/')
        || path.contains('%')
        || path.contains("//")
        || path.contains("/./")
        || path.contains("/../")
        || path.ends_with("/.")
        || path.ends_with("/..")
}

/// Result of [`normalize_path_full`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedPath {
    /// The canonical path (always starts with `/` unless the input did not).
    pub path: String,
    /// A `..` segment tried to climb above the root (`/../x`,
    /// `/cgi-bin/.%2e/.%2e/bin/sh`). Browsers and ordinary HTTP clients
    /// resolve dot segments before sending, so this is a traversal attempt.
    pub escapes_root: bool,
}

/// Merge `/`, drop `.` segments and resolve `..` (clamped at the root) in an
/// already decoded path. A trailing `/` (also from a final `.`/`..`) is kept.
fn resolve_segments(decoded: &str) -> NormalizedPath {
    if !decoded.starts_with('/') {
        return NormalizedPath {
            path: decoded.to_string(),
            escapes_root: false,
        };
    }
    let trailing = decoded.len() > 1
        && (decoded.ends_with('/') || decoded.ends_with("/.") || decoded.ends_with("/.."));
    let mut segs: Vec<&str> = Vec::new();
    let mut escapes_root = false;
    for seg in decoded.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if segs.pop().is_none() {
                    escapes_root = true;
                }
            }
            s => segs.push(s),
        }
    }
    let mut path = String::with_capacity(decoded.len());
    for s in &segs {
        path.push('/');
        path.push_str(s);
    }
    if path.is_empty() || trailing {
        path.push('/');
    }
    NormalizedPath { path, escapes_root }
}

/// Canonical path of a raw request target after `rounds` percent-decodes
/// (1 = what the web server routes on; 2 = also undo double encoding).
/// See the module documentation.
pub fn normalize_path_full(target: &str, rounds: u8) -> NormalizedPath {
    let (path, _) = split_target(target);
    let path = strip_absolute_form(path);
    let mut decoded = Cow::Borrowed(path);
    for _ in 0..rounds {
        if !decoded.contains('%') {
            break;
        }
        decoded = Cow::Owned(percent_decode(&decoded));
    }
    resolve_segments(&decoded)
}

/// Canonical path after one percent-decode (see the module documentation).
/// Borrows from `target` when it is already canonical (the common case).
pub fn normalize_path(target: &str) -> Cow<'_, str> {
    let (path, _) = split_target(target);
    if path.is_empty() || !needs_work(path) {
        return Cow::Borrowed(path);
    }
    if !path.starts_with('/') && strip_absolute_form(path).len() == path.len() {
        // Not origin-form and not absolute-form (`*`, `-`, garbage): decode
        // only, nothing to resolve.
        return if path.contains('%') {
            Cow::Owned(percent_decode(path))
        } else {
            Cow::Borrowed(path)
        };
    }
    Cow::Owned(normalize_path_full(target, 1).path)
}

/// Decode a query string the way form data is decoded: `+` → space, then one
/// percent-decode.
pub fn decode_query(query: &str) -> String {
    if !query.contains(['+', '%']) {
        return query.to_string();
    }
    percent_decode(&query.replace('+', " "))
}

/// Fold text for SQL/XSS payload matching: lower-case, SQL comments removed
/// (`/* … */` becomes a space, but the body of MySQL versioned comments
/// `/*!50000select*/` is kept), and every run of whitespace collapsed into a
/// single space. `UNION/**/ALL%0aSELECT` (after decoding) → `union all select`.
pub fn sql_canonical(s: &str) -> String {
    let lower = s.to_lowercase();
    let mut out = String::with_capacity(lower.len());
    let mut rest = lower.as_str();
    let mut last_space = false;
    let mut push = |out: &mut String, c: char, last_space: &mut bool| {
        if c.is_whitespace() {
            if !*last_space {
                out.push(' ');
            }
            *last_space = true;
        } else {
            out.push(c);
            *last_space = false;
        }
    };
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("/*") {
            if let Some(body) = after.strip_prefix('!') {
                // Versioned comment: keep the body, drop the version digits.
                let body = body.trim_start_matches(|c: char| c.is_ascii_digit());
                push(&mut out, ' ', &mut last_space);
                rest = body;
                continue;
            }
            push(&mut out, ' ', &mut last_space);
            rest = match after.find("*/") {
                Some(end) => &after[end + 2..],
                None => "",
            };
            continue;
        }
        if let Some(after) = rest.strip_prefix("*/") {
            push(&mut out, ' ', &mut last_space);
            rest = after;
            continue;
        }
        let c = rest.chars().next().unwrap_or(' ');
        push(&mut out, c, &mut last_space);
        rest = &rest[c.len_utf8()..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_bypasses_normalise_to_the_real_path() {
        for (raw, want) in [
            ("//xmlrpc.php", "/xmlrpc.php"),
            ("///wp-login.php?redirect_to=x", "/wp-login.php"),
            ("/%78mlrpc.php", "/xmlrpc.php"),
            ("/./xmlrpc.php", "/xmlrpc.php"),
            ("/a/../xmlrpc.php", "/xmlrpc.php"),
            ("/%2egitconfig", "/.gitconfig"),
            (
                "/..%2f.claude%2f.credentials.json",
                "/.claude/.credentials.json",
            ),
            (
                "/%2e%2e%2f.claude%2f.credentials.json",
                "/.claude/.credentials.json",
            ),
            ("/../../.claude/settings.json", "/.claude/settings.json"),
            ("//wp-json/wp/v2/users/", "/wp-json/wp/v2/users/"),
            ("/.%65%6e%76.%70%72%6f%64", "/.env.prod"),
            ("http://node-a.example.org/xmlrpc.php", "/xmlrpc.php"),
            ("HTTPS://node-a.example.org", "/"),
            ("/wp-admin/.", "/wp-admin/"),
            ("/x/..", "/"),
            ("/", "/"),
            ("/kontakt/#top", "/kontakt/"),
        ] {
            assert_eq!(normalize_path(raw), want, "{raw}");
            assert_eq!(normalize_path_full(raw, 1).path, want, "{raw}");
        }
    }

    #[test]
    fn clean_paths_are_borrowed() {
        assert!(matches!(
            normalize_path("/index.php?p=1"),
            Cow::Borrowed("/index.php")
        ));
        assert!(matches!(
            normalize_path("/a/b.c/"),
            Cow::Borrowed("/a/b.c/")
        ));
        assert!(matches!(normalize_path(""), Cow::Borrowed("")));
        assert!(matches!(normalize_path("-"), Cow::Borrowed("-")));
        assert!(matches!(normalize_path("*"), Cow::Borrowed("*")));
        // `.hidden` and `..x` are ordinary names, not dot segments.
        assert_eq!(normalize_path("/a/.hidden/..x"), "/a/.hidden/..x");
    }

    #[test]
    fn plus_in_path_is_literal_and_query_is_cut_before_decoding() {
        assert_eq!(normalize_path("/a+b"), "/a+b");
        // `%3F` is part of the path, not a query separator.
        assert_eq!(normalize_path("/shell.php%3Fx"), "/shell.php?x");
    }

    #[test]
    fn double_encoding_needs_the_second_round() {
        let raw = "/%252e%252e%252f%252e%252e%252fetc/passwd";
        let once = normalize_path_full(raw, 1);
        assert_eq!(once.path, "/%2e%2e%2f%2e%2e%2fetc/passwd");
        assert!(!once.escapes_root);
        let twice = normalize_path_full(raw, 2);
        assert_eq!(twice.path, "/etc/passwd");
        assert!(twice.escapes_root);
    }

    #[test]
    fn escaping_the_root_is_reported() {
        assert!(normalize_path_full("/cgi-bin/.%2e/.%2e/.%2e/bin/sh", 1).escapes_root);
        assert!(normalize_path_full("/../.claude/.credentials.json", 1).escapes_root);
        assert!(!normalize_path_full("/a/b/../c", 1).escapes_root);
        assert!(!normalize_path_full("/a/..", 1).escapes_root);
    }

    #[test]
    fn split_target_handles_fragment_and_query() {
        assert_eq!(split_target("/a?b=1#c"), ("/a", "b=1"));
        assert_eq!(split_target("/a#c?d"), ("/a", ""));
        assert_eq!(split_target("/a"), ("/a", ""));
    }

    #[test]
    fn query_decoding_and_sql_folding() {
        assert_eq!(decode_query("q=union+all+select"), "q=union all select");
        assert_eq!(decode_query("q=%27%20OR%20%271%27%3D%271"), "q=' OR '1'='1");
        assert_eq!(
            sql_canonical("1 UNION/**/ALL\n\tSELECT NULL"),
            "1 union all select null"
        );
        assert_eq!(sql_canonical("UNION/*foo*/SELECT"), "union select");
        assert_eq!(
            sql_canonical("/*!50000UNION*/ /*!50000SELECT*/ 1"),
            " union select 1"
        );
        assert_eq!(sql_canonical("a/*unterminated"), "a ");
        assert_eq!(sql_canonical("Zażółć  GĘŚLĄ"), "zażółć gęślą");
    }

    #[test]
    fn percent_decode_edge_cases() {
        assert_eq!(percent_decode("%2e%2E%2f"), "../");
        assert_eq!(percent_decode("%"), "%");
        assert_eq!(percent_decode("%zz%4"), "%zz%4");
        assert_eq!(percent_decode("a%252fb"), "a%2fb");
        assert_eq!(percent_decode("%ff"), "\u{fffd}");
    }
}
