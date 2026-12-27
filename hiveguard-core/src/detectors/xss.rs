//! Cross-site scripting detector (`detector.xss`).
//!
//! Looks for script injection in the query, the path, and — where path-based
//! detectors are blind — the `User-Agent` and `Referer` headers, which end up
//! in admin panels and log viewers (`User-Agent: <img src=x onerror=…>`).
//! The text is percent-decoded twice, lower-cased and has its whitespace
//! folded; a second form drops tabs and newlines altogether, as a browser
//! does inside `java%0ascript:`.
//!
//! Rules about bare JavaScript and embedded frames do not run on the path,
//! nor on the path of the `Referer` that follows: browsers and crawlers
//! resolve `href="javascript:alert('…')"`, inline handlers and an `<iframe …>`
//! pasted into a link field into paths and request them. A tag with a handler
//! counts there only when the handler calls something an attack calls.

use crate::detectors::payload_inspect::{
    payload_detector, Field, Profile, Rule, ANYWHERE, NOT_PATH,
};
use crate::http_path::{decode_query, percent_decode};

/// Name in `DetectionSignal::detector_name` / ban sources.
pub const DETECTOR_NAME: &str = "xss";
const QUERY: &[Field] = &[Field::Query];

/// Signatures (on folded text, see the module documentation).
pub const RULES: &[Rule] = &[
    Rule::strong("script_tag", ANYWHERE, r"<[ /]*script\b"),
    Rule::strong("event_handler", NOT_PATH, r#"<[a-z][^<>]*[ /"'`]on[a-z]{3,25} ?="#),
    Rule::strong(
        "event_handler_call",
        &[Field::Path, Field::Referer],
        // … or the tag breaks out of an attribute (`"><x on…=`)
        r#"["'] ?/?> ?<[a-z][^<>]*[ /"'`]on[a-z]{3,25} ?=|<[a-z][^<>]*[ /"'`]on[a-z]{3,25} ?=[^<>]*(?:\b(?:alert|confirm|prompt|eval|fetch|atob|import) ?[(`]|document\.|console\.|fromcharcode)"#,
    ),
    Rule::strong(
        "event_attribute",
        NOT_PATH,
        concat!(
            r#"["'`/ ]on(?:error|load|click|dblclick|mouse(?:over|enter|move|down|up|out)"#,
            r"|pointer(?:over|enter|down|up)|focus(?:in)?|blur|toggle|begin|animation(?:start|end)",
            r"|wheel|scroll|key(?:down|up|press)|resize|hashchange|pageshow|(?:before)?unload) ?=",
        ),
    ),
    Rule::strong(
        "script_uri",
        NOT_PATH,
        r"javascript: ?[^&]*(?:alert|confirm|prompt|eval|atob|fetch|import|document\.|window\.|fromcharcode)|data: ?text/html",
    ),
    Rule::strong(
        "dialog_call",
        NOT_PATH,
        r#"\b(?:alert|confirm|prompt)(?:`|\((?:\d|['"`/]|document|window|origin|string|xss))"#,
    ),
    Rule::strong(
        "dom_access",
        NOT_PATH,
        r"document\.(?:cookie|domain|write|location)|string\.fromcharcode",
    ),
    Rule::strong(
        "embedded_frame",
        NOT_PATH,
        r"<(?:iframe|embed|object)\b[^<>]*(?:src|srcdoc|data) ?=|\bsrcdoc ?=",
    ),
    Rule::weak(
        "html_tag",
        QUERY,
        r"</?(?:img|svg|a|b|i|mark|iframe|body|input|video|audio|details|math|style|link|base|form|object|embed|marquee)(?:[ /][^<>]*)?>",
    ),
    Rule::weak("metacharacters", QUERY, r#"["'`][^&a-z0-9]{0,4}(?:<>|><)|(?:<>|><)["'`]"#),
    Rule::weak("script_scheme", QUERY, r"\bjavascript:"),
];

fn forms(field: Field, text: &str) -> Vec<String> {
    let decoded = match field {
        Field::Query => decode_query(&decode_query(text)),
        _ => percent_decode(&percent_decode(text)),
    }
    .to_lowercase();
    let mut out = vec![decoded.split_whitespace().collect::<Vec<_>>().join(" ")];
    if decoded.contains(char::is_control) {
        out.push(decoded.chars().filter(|c| !c.is_control()).collect());
    }
    out
}

pub static PROFILE: Profile = Profile {
    name: DETECTOR_NAME,
    title: "Cross-site scripting",
    rules: RULES,
    forms,
};

payload_detector!(XssDetector, &PROFILE);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detector::Detector;
    use crate::detectors::payload_inspect::test_support::*;
    use crate::detectors::{FULL_STRENGTH, PARTIAL_STRENGTH};

    fn sev(target: &str) -> Option<(u8, String)> {
        XssDetector::new().process(&get(target)).map(|s| (s.severity, s.reason))
    }

    fn assert_strong(target: &str, rule: &str) {
        let (s, reason) = sev(target).unwrap_or_else(|| panic!("no signal: {target}"));
        assert_eq!(s, FULL_STRENGTH, "{target}: {reason}");
        assert!(reason.contains(&format!("rule '{rule}'")), "{target}: {reason}");
    }

    #[test]
    fn query_payloads() {
        for (t, rule) in [
            ("/?s=%3Cscript%3E1%3C%2Fscript%3E", "script_tag"),
            ("/?s=%3CScRiPt%3E1%3C%2FScRiPt%3E", "script_tag"),
            ("/?s=%253Cscript%253E1", "script_tag"),
            ("/?s=%3C%0ascript%3E1", "script_tag"),
            ("/?s=x%3C/script%3E", "script_tag"),
            ("/?s=alert(1)", "dialog_call"),
            ("/?s=alert%0a(1)", "dialog_call"),
            ("/wp-login.php?redirect_to=javascript%3Aalert(1)", "script_uri"),
            ("/?u=java%0ascript:alert(1)", "script_uri"),
            (
                "/wp-login.php?redirect_to=%2522%253E%253Cimg%2520src%253Dx%2520onerror%253Dconsole.log(1)%253E",
                "event_handler",
            ),
            ("/wp-login.php?redirect_to=%22%3E%3Cqtag%20onfoo%3D1%3E", "event_handler"),
            ("/?s=%3Csvg/onload=1%3E", "event_handler"),
            ("/?s=%22+onmouseover=x", "event_attribute"),
            ("/?s=document.cookie", "dom_access"),
            ("/?s=%3Ciframe+src=//x%3E", "embedded_frame"),
            (
                "/wp-json/wp/v2/block-renderer/core/html?attributes%5Bcontent%5D=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E",
                "event_handler",
            ),
        ] {
            assert_strong(t, rule);
        }
    }

    #[test]
    fn path_payloads() {
        assert_strong("/search/%3Cscript%3E1/", "script_tag");
        assert_strong("/wp-login.php/qq148c%22%3E%3Cqtag%20onfoo%3D1%3E", "event_handler_call");
        assert_strong("/a/%3Cimg%20src=x%20onerror=alert(1)%3E", "event_handler_call");
    }

    #[test]
    fn header_payloads() {
        let d = XssDetector::new();
        for (h, v, field) in [
            ("user_agent", "<img src=x onerror=alert(1)>", "User-Agent"),
            ("user_agent", "<ImG SrC=x OnErRoR=alert(1)>", "User-Agent"),
            ("referer", "http://blog.example.org/?a=alert(1)", "Referer"),
            ("referer", "https://blog.example.org/?s=%3Cscript%3E1", "Referer"),
            ("referer", "\\x22><script>1</script>", "Referer"),
            ("referer", "https://blog.example.org/a/%3Cscript%3E1", "Referer"),
            ("referer", "<img src=x onerror=x>", "Referer"),
        ] {
            let s = d.process(&with_header(h, v)).unwrap_or_else(|| panic!("{h}: {v}"));
            assert_eq!(s.severity, FULL_STRENGTH, "{v}");
            assert!(s.reason.contains(&format!("in {field} ")), "{}", s.reason);
        }
    }

    #[test]
    fn weak_marks() {
        for t in ["/?s=artex7%27%22%3C%3E", "/?s=%3Cb%3Ex%3C/b%3E", "/?u=javascript:void(0)"] {
            let (s, reason) = sev(t).unwrap_or_else(|| panic!("{t}"));
            assert_eq!(s, PARTIAL_STRENGTH, "{t}: {reason}");
        }
    }

    #[test]
    fn ordinary_requests() {
        for t in [
            "/",
            "/?s=red+alert+(2)",
            "/?q=prompt+(poetry)",
            "/?q=5+%3C+7+and+9+%3E+3",
            "/?q=javascript+onload+event",
            "/recaptcha/api.js?onload=ready&render=explicit",
            "/?a=1&onclick=2",
            "/javascript:void(0)",
            "/javascript:alert('Zaloguj')",
            "/kontakt/%22onclick=%22return",
            "/galeria/%3Cimg%20src=x%20onerror=this.src='a.png'%3E",
            "/film/%3Ciframe%20width=%22560%22%20src=%22https:/video.example/embed/x%22%3E%3C/iframe%3E",
            "/wp-includes/js/jquery/jquery.min.js?ver=3.7.1",
            "/manuscripts/?type=descriptions",
        ] {
            assert_eq!(sev(t), None, "{t}");
            // … nor are the style sheets of the page it led to.
            let page = with_header("referer", &format!("https://blog.example.org{t}"));
            assert!(XssDetector::new().process(&page).is_none(), "Referer {t}");
        }
        assert!(XssDetector::new().process(&with_header("user_agent", BROWSER)).is_none());
    }
}
