//! Path traversal / local file inclusion detector (`detector.traversal_lfi`).
//!
//! A web server rule that refuses `../` is walked around with an encoded dot:
//! `/wp-content/uploads/%2e%2e/index.php` was answered 200 where the plain
//! form was blocked. `path_probe` reports a `..` that climbs above the root;
//! this one also stays inside it. Neither browsers nor HTTP libraries ever
//! send an encoded dot segment (they resolve it first), so the encoding is
//! evidence by itself and is looked for in the text as sent; everything else
//! is matched after two percent-decodes, lower-cased, with `\` read as `/`.
//!
//! Beside traversal: system files, PHP stream wrappers, `wp-config` in any
//! spelling, editor / backup copies of source files, `.env` and `.git`.
//! A single plain `../` is only a weak mark: careless crawlers do not resolve
//! relative links.

use crate::detectors::payload_inspect::{
    payload_detector, Field, Profile, Rule, ANYWHERE, TARGET,
};
use crate::http_path::percent_decode;

/// Name in `DetectionSignal::detector_name` / ban sources.
pub const DETECTOR_NAME: &str = "traversal_lfi";
const PATH: &[Field] = &[Field::Path];
const QUERY: &[Field] = &[Field::Query];

/// Signatures (see the module documentation for the text they run on).
pub const RULES: &[Rule] = &[
    Rule::strong(
        "encoded_traversal",
        TARGET,
        concat!(
            // a `..` segment with at least one encoded dot
            r"(?:^|[/\\=]|%(?:25)*(?:2f|5c))",
            r"(?:%(?:25)*2e(?:%(?:25)*2e|\.)|\.%(?:25)*2e)",
            r"(?:$|[/\\&;]|%(?:25)*(?:2f|5c))",
            // overlong UTF-8 and `%u` dots, overlong slash
            r"|%c0%(?:ae|2e)|%e0%80%ae|%u002e|%uff0e|\.\.%c0%af",
        ),
    )
    .on_raw(),
    Rule::strong("traversal", ANYWHERE, r"(?:\.\./+){2,}|\.\.;/|\.{4}//"),
    Rule::strong(
        "system_file",
        ANYWHERE,
        concat!(
            r"/etc/(?:passwd|shadow|master\.passwd|sudoers)\b|/proc/(?:self|version|cmdline|\d+)\b",
            r"|/var/log/(?:nginx|apache2?|httpd|auth)|/(?:root|home/[^/]+)/\.(?:ssh|bash_history)",
            r"|\b(?:boot|win)\.ini\b|/windows/system32",
        ),
    ),
    Rule::strong(
        "stream_wrapper",
        ANYWHERE,
        r"\b(?:php|phar|expect|glob|compress\.(?:zlib|bzip2))://|\bfile:///(?:etc|proc|var|root|home)\b",
    ),
    // `/wp-config-sample.php` ships with WordPress and is left out.
    Rule::strong(
        "wp_config",
        TARGET,
        r"/\.?wp-config(?:\.[a-z]|~|_|-(?:bak|backup|old|copy)\b)",
    ),
    Rule::strong(
        "backup_file",
        PATH,
        concat!(
            r"\.(?:php\d?|phtml|inc|conf|config|ini|ya?ml|sql|env|htaccess|htpasswd|jsp|aspx?)",
            r"(?:\.(?:bak|backup|old|orig|save|sav|sw[op]|copy|tmp)\d*|~|_)/?$",
            r"|\.(?:php\d?|inc)\.txt$",
        ),
    ),
    Rule::strong(
        "dotfile",
        TARGET,
        r"[/=]\.(?:env(?:$|[/._~&-])|git(?:$|[/&]|-credentials|config))",
    ),
    Rule::weak("parent_directory", TARGET, r"(?:^|[/=])\.\.(?:/|$|&)"),
    Rule::weak("encoded_dot", PATH, r"%(?:25)*2e").on_raw(),
    Rule::weak("backup_copy", PATH, r"\.[a-z0-9]{1,5}(?:\.(?:bak|old|orig|save|swp)|~)$"),
    Rule::weak("file_uri", QUERY, r"\bfile://"),
    Rule::weak("wp_config_name", QUERY, r"=wp-config\.php\b"),
];

fn forms(_field: Field, text: &str) -> Vec<String> {
    let canon = |s: &str| s.to_lowercase().replace('\\', "/");
    let once = percent_decode(text);
    let mut out = vec![canon(&once)];
    if once.contains('%') {
        out.push(canon(&percent_decode(&once)));
    }
    out
}

pub static PROFILE: Profile = Profile {
    name: DETECTOR_NAME,
    title: "Path traversal / LFI",
    rules: RULES,
    forms,
};

payload_detector!(TraversalLfiDetector, &PROFILE);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detector::Detector;
    use crate::detectors::payload_inspect::test_support::*;
    use crate::detectors::{FULL_STRENGTH, PARTIAL_STRENGTH};

    fn sev(target: &str) -> Option<(u8, String)> {
        TraversalLfiDetector::new().process(&get(target)).map(|s| (s.severity, s.reason))
    }

    fn assert_strong(target: &str, rule: &str) {
        let (s, reason) = sev(target).unwrap_or_else(|| panic!("no signal: {target}"));
        assert_eq!(s, FULL_STRENGTH, "{target}: {reason}");
        assert!(reason.contains(&format!("rule '{rule}'")), "{target}: {reason}");
    }

    #[test]
    fn encoded_dot_segments() {
        for t in [
            // answered 200 in the lab run
            "/wp-content/uploads/%2e%2e/index.php",
            "/wp-content/uploads/%2e%2e/wp-config.php",
            "/wp-content/uploads/2026/%2E%2E/2026/12/index.php",
            "/a/.%2e/b",
            "/a/%2e./b",
            "/a/%252e%252e/b",
            "/a%2f%2e%2e%2fb",
            "/a/%2e%2e",
            "/?f=%2e%2e%2fx",
            "/a/%c0%ae%c0%ae/b",
            "/a/..%c0%af..%c0%afreadme.html",
        ] {
            assert_strong(t, "encoded_traversal");
        }
    }

    #[test]
    fn traversal_and_sensitive_files() {
        for (t, rule) in [
            ("/?f=../../x", "traversal"),
            ("/?f=..%2f..%2fx", "traversal"),
            ("/?f=..%252f..%252fx", "traversal"),
            ("/?f=..%5C..%5Cx", "traversal"),
            ("/?f=..\\x5C..\\x5Cx", "traversal"),
            ("/a/..;/manager/html", "traversal"),
            ("/etc/passwd", "system_file"),
            ("/wp-json/x/v1/f?path=/ETC/passwd", "system_file"),
            ("/?f=/proc/self/environ", "system_file"),
            ("/?f=PHP://filter/convert.base64-encode/resource=index", "stream_wrapper"),
            ("/?url=file:///etc/hostname", "stream_wrapper"),
            ("/wp-config.php", "wp_config"),
            ("/wp-config.php.bak", "wp_config"),
            ("/wp-config.php.old", "wp_config"),
            ("/wp-config.php.save", "wp_config"),
            ("/wp-config.php.save1", "wp_config"),
            ("/wp-config.php~", "wp_config"),
            ("/.wp-config.php.swp", "wp_config"),
            ("/wp%2Dconfig%2Ephp", "wp_config"),
            ("/?file=./wp-config.php", "wp_config"),
            ("/wp-content/themes/x/functions.php.bak", "backup_file"),
            ("/wp-includes/wp-db.php~", "backup_file"),
            ("/index.php.txt", "backup_file"),
            ("/.env", "dotfile"),
            ("/app/.env.production", "dotfile"),
            ("/.git/HEAD", "dotfile"),
            ("/?file=.env", "dotfile"),
        ] {
            assert_strong(t, rule);
        }
        // Traversal to a backup copy: any of the strong rules.
        let (s, _) = sev("/wp-content/uploads/2026/../../wp-config.php.bak").unwrap();
        assert_eq!(s, FULL_STRENGTH);
    }

    #[test]
    fn headers_are_inspected() {
        let d = TraversalLfiDetector::new();
        for h in ["user_agent", "referer"] {
            assert!(d.process(&with_header(h, "../../../../etc/passwd")).is_some(), "{h}");
        }
        for r in ["https://blog.example.org/a/../b", "https://git.example.org/x/.env", "file:///C:/Users/x/page.html"] {
            assert!(d.process(&with_header("referer", r)).is_none(), "{r}");
        }
    }

    #[test]
    fn weak_marks() {
        for t in [
            "/css/../img/a.png",
            "/?return=../index.php",
            "/wp-content/themes/x/readme%2etxt",
            "/wp-content/themes/x/style.css.bak",
            "/?url=file:///C:/Users/x/page.html",
            "/?s=wp-config.php",
        ] {
            let (s, reason) = sev(t).unwrap_or_else(|| panic!("{t}"));
            assert_eq!(s, PARTIAL_STRENGTH, "{t}: {reason}");
        }
    }

    #[test]
    fn ordinary_requests() {
        for t in [
            "/",
            "/index.php",
            "/wp-config-sample.php",
            "/blog/how-to-edit-wp-config-php/",
            "/a..b/c",
            "/file...pdf",
            "/?q=wait...+what",
            "/?q=1..10",
            "/?file=2026/01/report.pdf",
            "/.well-known/security.txt",
            "/environment/.environment-list",
            "/gitara/.gitarre",
            "/download/data.txt",
            "/wp-content/uploads/2026/01/plik.tar.gz",
            "/za%C5%BC%C3%B3%C5%82%C4%87/",
            "/~kowalski/",
            "/photo.php?old=1",
        ] {
            assert_eq!(sev(t), None, "{t}");
        }
    }
}
