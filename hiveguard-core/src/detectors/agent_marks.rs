//! Marks left by autonomous (LLM-driven) attack frameworks and by the tools
//! they drive.
//!
//! Used by `scanner_fingerprint` (User-Agent) and `path_probe` (request
//! target). Everything here is a *built-in* set that a host's own
//! `scanners:` / `paths:` override does not replace, because these marks
//! change with every release of the frameworks and a host that pinned its
//! lists months ago must still get them with a new binary.
//!
//! What is deliberately not here: the reduced desktop browser User-Agents
//! such frameworks draw per request. Real visitors send the very same
//! strings; rotation is a behaviour (`ua_rotation`), not a signature.

use std::borrow::Cow;

/// Brand tokens the frameworks put into User-Agents, canary paths, temp
/// files and SQL markers. Matched as tokens (see [`agent_token`]), because
/// the bare substrings occur in ordinary words and product names.
const AGENT_TOKENS: &[&str] = &["artex", "artx"];

/// Case-insensitive User-Agent substrings of agentic attack tooling
/// (framework probes, their forks, and the fuzzers they spawn).
pub fn default_agent_signatures() -> Vec<String> {
    [
        // Reader / probe clients hard-coded in the frameworks.
        "norma/0.",
        "spa-api-recon",
        "enricher/1.0",
        "artexverify",
        "artxprobe",
        // Forks and operator packs.
        "scopeweaver",
        "pojun",
        "antifox",
        "autosrcscan",
        "authorized-security-testing",
        "forang-dirscan",
        "ycode-recon/",
        "reconprobe/",
        // Other autonomous frameworks.
        "hexstrike",
        "(compatible exploit)",
        "redamon",
        "xalgorix",
        "pentestswarm",
        "cyberstrikeai",
        "redam0n",
        "(advanced security testing)",
        "(security testing)",
        "pentagi/",
        "neurosploit",
        "nyxstrike",
        "decepticon/",
        "pentestcopilot",
        "pentest-ai/",
        "ptai-api-discovery",
        "vigilo-greybox",
        "vigilo-preflight",
        "raptor security scanner",
        "aria-x/",
        "clearwing",
        "guardian-cli/",
        "hackerx webrequestframework",
        "lazyown",
        "clpz-",
        "pensarbot",
        "waf-response-analyzer",
        "bug-bounty-research",
        "intigriti-mcp",
        "vibe-pentest",
        "deepseek-harness",
        "agentic-bug-hunter",
        "pentesterflow",
        "(recon-agent)",
        "(compatible; aiscan/",
        "azure-toolkit/",
        "rex_enrich",
        "infra-hunt",
        "verify-911-probe",
        // Default client of a webshell tunnel (a 2015 browser nobody runs).
        "rv:38.0) gecko/20100101 firefox/38.0",
        // ffuf's real User-Agent (it does not contain "ffuf").
        "fuzz faster u fool",
        "feroxbuster",
        // A typo no browser makes.
        "mozlila",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// Framework markers in a request target (lower-case). Their presence means
/// the framework produced the request, whatever the User-Agent says. The bare
/// brand name is not one of them: it is also a product and company name, so
/// a product page or a catalogue search for it is ordinary traffic.
///
/// Matched as words (see [`agent_target_marker`]).
pub const TARGET_MARKERS: &[&str] = &[
    "artex-canary",
    "artex_control_marker",
    "artex_write_probe",
    "artex-exec-",
    "artx_persist_ok",
    "artxprobe",
];

/// Markers that are the start of a longer value (`nonce=artex9f3a`,
/// `/tmp/artexa/o`, `zzartx123.php`): anything may follow them.
pub const TARGET_MARKER_PREFIXES: &[&str] = &["/tmp/artex", "zzartx", "nonce=artex"];

/// Names the frameworks use that a shop could also give a file
/// (`artex_out.jpg`): reconnaissance where the site refused the request,
/// nothing where it served it.
pub const WEAK_TARGET_MARKERS: &[&str] = &["artex-probe-", "artex_probe", "artex_out"];

/// What a marker in a request target is worth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetMark {
    /// Only the framework writes this: enough on its own.
    Strong(&'static str),
    /// A name of the framework's that ordinary content can carry too.
    Weak(&'static str),
}

/// `marker` occurs in `text_lc` as a word: no letter or digit right before a
/// marker that starts with one and, with `guard_right`, no letter right after
/// a marker that ends with one.
fn marker_in(text_lc: &str, marker: &str, guard_right: bool) -> bool {
    let b = text_lc.as_bytes();
    let m = marker.as_bytes();
    let guard_left = m.first().is_some_and(u8::is_ascii_alphanumeric);
    let guard_right = guard_right && m.last().is_some_and(u8::is_ascii_alphabetic);
    let mut from = 0;
    while let Some(i) = text_lc[from..].find(marker) {
        let start = from + i;
        let end = start + m.len();
        let left_ok = !guard_left || start == 0 || !b[start - 1].is_ascii_alphanumeric();
        let right_ok = !guard_right || end >= b.len() || !b[end].is_ascii_alphabetic();
        if left_ok && right_ok {
            return true;
        }
        from = start + 1;
    }
    false
}

/// File extensions of server-side scripts.
const SCRIPT_EXTENSIONS: &[&str] = &[
    "php", "php3", "php4", "php5", "php7", "php8", "phtml", "pht", "phar", "jsp", "jspx", "asp", "aspx", "cgi",
];

/// One path segment names a server-side script: `shell.php`, also with a
/// path parameter behind it (`shell.php;x`).
fn is_script_name(seg_lc: &str) -> bool {
    let name = seg_lc.split(';').next().unwrap_or(seg_lc);
    name.rsplit_once('.').is_some_and(|(stem, ext)| !stem.is_empty() && SCRIPT_EXTENSIONS.contains(&ext))
}

/// A segment of `path_lc` names a server-side script. Not only the last
/// one: `/a/shell.php/x` runs `shell.php` with path info.
fn is_script_path(path_lc: &str) -> bool {
    path_lc.split('/').any(is_script_name)
}

/// The short brand token as part of a name: `artx-…`, `artx_…`,
/// `artx<digit>…`. The bare word is left alone: people type it into search
/// boxes.
fn has_artx_compound(seg_lc: &str) -> bool {
    let b = seg_lc.as_bytes();
    let mut from = 0;
    while let Some(i) = seg_lc[from..].find("artx") {
        let start = from + i;
        let end = start + 4;
        from = start + 1;
        let left_ok = start == 0 || !b[start - 1].is_ascii_alphanumeric();
        if left_ok && end < b.len() && (b[end] == b'-' || b[end] == b'_' || b[end].is_ascii_digit()) {
            return true;
        }
    }
    false
}

/// The compound brand token in a path. `Some(true)` for what the frameworks
/// plant, a script **file** of that name (`/uploads/artx_9f3a1c.php`);
/// `Some(false)` for the rest, which a product called so would also give:
/// a page (`/artx-2000.html`), an image (`/artx_123456.jpg`), a script in a
/// directory of that name (`/artx-polska/index.php`).
fn artx_compound(path_lc: &str) -> Option<bool> {
    let mut found = None;
    for seg in path_lc.split('/') {
        if !has_artx_compound(seg) {
            continue;
        }
        if is_script_name(seg) {
            return Some(true);
        }
        found = Some(false);
    }
    found
}

/// The framework marker found in a lower-cased, decoded request path
/// (`in_path`) or query, if any. Compound forms of the short brand token
/// count in the path only.
pub fn agent_target_marker(text_lc: &str, in_path: bool) -> Option<TargetMark> {
    if let Some(m) = TARGET_MARKERS.iter().find(|m| marker_in(text_lc, m, true)) {
        return Some(TargetMark::Strong(m));
    }
    if let Some(m) = TARGET_MARKER_PREFIXES.iter().find(|m| marker_in(text_lc, m, false)) {
        return Some(TargetMark::Strong(m));
    }
    let compound = if in_path { artx_compound(text_lc) } else { None };
    if compound == Some(true) {
        return Some(TargetMark::Strong("artx"));
    }
    if let Some(m) = WEAK_TARGET_MARKERS.iter().find(|m| marker_in(text_lc, m, true)) {
        return Some(TargetMark::Weak(m));
    }
    compound.map(|_| TargetMark::Weak("artx"))
}

/// A script inside a first path segment used as a staging directory by a
/// documented intrusion: `zz` + three or more digits + an optional task word
/// (`/zz9911b/c.php`). The directory name alone (`/zz2024`) is not enough.
pub fn staging_directory(path_lc: &str) -> bool {
    let mut parts = path_lc.trim_start_matches('/').splitn(2, '/');
    let seg = parts.next().unwrap_or("");
    let Some(rest) = seg.strip_prefix("zz") else {
        return false;
    };
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    digits >= 3
        && rest.len() <= 24
        && rest[digits..].bytes().all(|c| c.is_ascii_lowercase())
        && parts.next().is_some_and(is_script_path)
}

/// Rare words of the wordlists the frameworks ship. A request for one that
/// the site refuses is a sweep with such a list.
pub const WORDLIST_WORDS: &[&str] = &[
    "yield-api",
    "defect-api",
    "quality-api",
    "renewal-queue",
    "container-view",
    "ship-order",
];

/// The wordlist word that is a whole path segment of `path_lc` (an
/// extension is ignored: `/ship-order.json`), if any.
pub fn wordlist_word(path_lc: &str) -> Option<&'static str> {
    path_lc.split('/').find_map(|seg| {
        let stem = seg.split('.').next().unwrap_or(seg);
        WORDLIST_WORDS.iter().find(|w| **w == stem).copied()
    })
}

/// Path stems of the "does a missing page answer 404" control request the
/// agents send before a sweep (lower-case). Made-up strings nobody names a
/// page after: a hit whatever the site answered.
pub const CONTROL_PATH_STEMS: &[&str] = &[
    "zzz-nonexistent",
    "zzz_nonexistent",
    "zzz-nonsense",
    "notexist-xyz",
    "nonexistent-path-",
    "nonexistent-probe",
    "zz-notexist",
    "zznotexist-",
    // Other frameworks' control requests.
    "nrsplt_baseline_404",
    "does-not-exist-ptai",
    "does-not-exist-raptor",
    "bs-nonexistent-",
    "numasec_404_check",
    "xalgorix-nonexistent",
];

/// Control-request stems built from words a real page could carry
/// (`/raptor-probe-x200.html`): a hit only where the site refused the
/// request.
pub const CONTROL_PATH_STEMS_REFUSED: &[&str] = &[
    "ptai-ssrf-control",
    "raptor-probe",
    "raptor-clzero",
    "xalgorix-missing",
    "clpz-probe",
    "clpz-waf-probe",
];

/// The control-request stem in `path_lc`, if any. A stem counts at the start
/// of a word (`/velociraptor-probe.html` is not `raptor-probe`); without
/// `refused` (the site answered with a client error) only the made-up ones
/// count.
pub fn control_stem(path_lc: &str, refused: bool) -> Option<&'static str> {
    let b = path_lc.as_bytes();
    let at_word_start = |stem: &str| {
        path_lc.match_indices(stem).any(|(i, _)| i == 0 || !b[i - 1].is_ascii_alphanumeric())
    };
    CONTROL_PATH_STEMS
        .iter()
        .chain(CONTROL_PATH_STEMS_REFUSED.iter().filter(|_| refused))
        .find(|s| at_word_start(s))
        .copied()
}

/// Words of a control request no framework owns. On their own they are
/// reconnaissance, not proof: scored, not banned. (`should-not-exist`, which
/// browsers ask under `/.well-known/` to test a site's 404, is not here.)
const CONTROL_LIKE_WORDS: &[&str] = &[
    "nonexistent",
    "non_existent",
    "non-existent",
    "does-not-exist",
    "does_not_exist",
    "doesnotexist",
    "404_check",
    "404-check",
];

/// `path_lc` looks like a generic "does a missing page answer 404" request.
pub fn control_like_path(path_lc: &str) -> bool {
    CONTROL_LIKE_WORDS.iter().any(|w| path_lc.contains(w))
}

/// Hosts that open-proxy checkers ask a server to fetch (lower-case; a
/// request for the host itself or for any subdomain matches).
pub const PROXY_JUDGE_HOSTS: &[&str] = &[
    "httpbin.org",
    "azenv.net",
    "cypher.rest",
    "zennolab.com",
    "ipify.org",
    "ifconfig.me",
    "ifconfig.co",
    "icanhazip.com",
    "ip-api.com",
    "ipinfo.io",
    "checkip.amazonaws.com",
    "proxyjudge.us",
    "example.com",
    "google.com",
    "bing.com",
    "yandex.ru",
    "baidu.com",
];

/// The brand token found in `text_lc` (already lower-cased), if any.
///
/// A token counts when the character before it is not an ASCII letter or
/// digit and the character after it is not an ASCII letter: `artex-enrich`,
/// `(artex)`, `/tmp/artex`, `artx_1a2b3c4d` and `artex2` match; `smartex`,
/// `cartex/1.0` and `artexpo` do not.
pub fn agent_token(text_lc: &str) -> Option<&'static str> {
    AGENT_TOKENS.iter().find(|tok| token_in(text_lc, tok)).copied()
}

/// `tok` (ASCII) occurs in `text_lc` with the boundaries of [`agent_token`].
fn token_in(text_lc: &str, tok: &str) -> bool {
    let b = text_lc.as_bytes();
    let mut from = 0;
    while let Some(i) = text_lc[from..].find(tok) {
        let start = from + i;
        let end = start + tok.len();
        let left_ok = start == 0 || !b[start - 1].is_ascii_alphanumeric();
        let right_ok = end >= b.len() || !b[end].is_ascii_alphabetic();
        if left_ok && right_ok {
            return true;
        }
        // `start` is an ASCII byte, so `start + 1` is a char boundary.
        from = start + 1;
    }
    false
}

/// A browser User-Agent cut off after the engine token: the whole string is
/// `Mozilla/5.0 (<platform>) AppleWebKit/<n>`. No browser sends it; it is
/// what a hand-written or truncated header looks like. Mostly scanners, but
/// some desktop apps fetch a single page or document with it, so the
/// callers score it instead of banning on sight.
pub fn is_truncated_browser_ua(ua_lc: &str) -> bool {
    let ua_lc = ua_lc.trim_end();
    if !ua_lc.starts_with("mozilla/5.0 (") {
        return false;
    }
    // The platform part may itself contain parentheses (`moto g(30)`).
    let Some(pos) = ua_lc.rfind(") applewebkit/") else {
        return false;
    };
    let engine = &ua_lc[pos + ") applewebkit/".len()..];
    !engine.is_empty() && engine.bytes().all(|c| c.is_ascii_digit() || c == b'.')
}

/// Why `ua` is agent tooling by shape rather than by a listed signature:
/// a brand token or a `recon/<digit>` client.
pub fn agent_user_agent(ua_lc: &str) -> Option<String> {
    if let Some(tok) = agent_token(ua_lc) {
        return Some(format!("{tok} (token)"));
    }
    if let Some(rest) = ua_lc.strip_prefix("recon/") {
        if rest.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            return Some("recon/<n>".to_string());
        }
    }
    None
}

/// An absolute-form request target (`scheme://authority/path?query`, the
/// form a client uses towards a proxy) split into scheme, authority and the
/// origin-form rest (always starting with `/`).
///
/// nginx serves absolute-form targets like origin-form ones, so every
/// path rule must look at the rest, or `GET http://host/.env` walks past it.
pub fn split_absolute_target(target: &str) -> Option<(&str, &str, Cow<'_, str>)> {
    let colon = target.find("://")?;
    let scheme = &target[..colon];
    let sb = scheme.as_bytes();
    if sb.is_empty()
        || sb.len() > 16
        || !sb[0].is_ascii_alphabetic()
        || !sb.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let rest = &target[colon + 3..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() {
        return None;
    }
    let tail = &rest[end..];
    let path = if tail.starts_with('/') {
        Cow::Borrowed(tail)
    } else {
        Cow::Owned(format!("/{tail}"))
    };
    Some((scheme, authority, path))
}

/// Host of an authority without userinfo and port, lower-cased.
pub fn authority_host(authority: &str) -> String {
    let a = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(stripped) = a.strip_prefix('[') {
        stripped.split(']').next().unwrap_or(stripped)
    } else {
        a.split(':').next().unwrap_or(a)
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// Whether `host` (see [`authority_host`]) is one a proxy checker asks for.
pub fn is_proxy_judge_host(host: &str) -> bool {
    PROXY_JUDGE_HOSTS.iter().any(|j| {
        host == *j || host.strip_suffix(j).is_some_and(|p| p.ends_with('.'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_need_boundaries() {
        for hit in [
            "artex-enrich/1.0",
            "mozilla/5.0 (artex-recon)",
            "mozilla/5.0 (artex)",
            "artex-assessment/1.0 (engagement=x)",
            "mozilla/5.0 (compatible; artx-census)",
            "/tmp/artex",
            "/uploads/artx_1a2b3c4d.php",
            "artex-canary-k3j2h1g0",
            "nonce=artex2",
            "curl/8.0 artex",
        ] {
            assert!(agent_token(hit).is_some(), "{hit}");
        }
        for miss in [
            "smartex-crawler/2.0",
            "cartex/1.0",
            "nartex-bot",
            "/sklep/artexpo-2026",
            "/produkty/martex-farba",
            "partx",
            "mozilla/5.0 (windows nt 10.0; win64; x64)",
            "",
        ] {
            assert!(agent_token(miss).is_none(), "{miss}");
        }
    }

    #[test]
    fn target_markers_never_match_the_bare_brand_name() {
        let strong = |t: &str, in_path| matches!(agent_target_marker(t, in_path), Some(TargetMark::Strong(_)));
        let weak = |t: &str, in_path| matches!(agent_target_marker(t, in_path), Some(TargetMark::Weak(_)));
        for hit in [
            "/artex-canary-k3j2h1g0",
            "/uploads/artx_1a2b3c4d.php",
            // Run with path info, with a path parameter, as .pht.
            "/uploads/artx_1a2b3c4d.php/x",
            "/uploads/artx-shell.php;x",
            "/uploads/artx-shell.pht",
            "/zzartx123.php",
            "/zzartxabc.php",
            "/wp-content/artx-shell.php",
            "/artx2909.jsp",
        ] {
            assert!(strong(hit, true), "{hit}");
        }
        for hit in [
            "f=/tmp/artex/out.txt",
            "f=/tmp/artexa/o",
            "marker=artx_persist_ok",
            "cmd=id;echo nonce=artex9f3a",
            // A value that starts with a letter is still the marker.
            "cmd=id;echo nonce=artexa3f9",
            "v=artex_control_marker_zz9q",
        ] {
            assert!(strong(hit, false), "{hit}");
        }
        // Names a shop could give a file as well: weak, never enough alone.
        for hit in [
            "/artx-2000.html",
            "/artx2000.html",
            "/producent/artx-polska",
            "/sklep/artx-toner/artx-2000-czarny",
            "/catalog/product/view/id/12/s/artx-2000/",
            "/media/catalog/product/cache/1/image/a/r/artx_1.jpg",
            "/media/catalog/product/a/r/artex_out.jpg",
            "/artx-nonexistent",
            "/artx-decade.html",
            // Not a script file of that name: a page, an image, a stock
            // number, a script in a directory called so.
            "/uploads/artx_1a2b3c4d.txt",
            "/artx-200500-toner.html",
            "/media/catalog/product/a/r/artx_123456.jpg",
            "/artx-20261225-promocja",
            "/producent/artx-polska/index.php",
            "/artx-2000/index.php",
            "/sklep/artx_toner/koszyk.php",
        ] {
            assert!(weak(hit, true), "{hit}");
        }
        for hit in ["q=1;copy artex_out from program 'id'", "x=%artex_probe_unset%"] {
            assert!(weak(hit, false), "{hit}");
        }
        // A product page and a search for the name are ordinary traffic.
        for miss in [
            "/artex-farba-biala-10l.html",
            "/producent/artex",
            "/producent/artx",
            "/artx.html",
            "q=artex",
            "q=artex+farba",
            "/sklep/smartx-pro",
            "/partx/1",
            // The marker inside an ordinary word.
            "/media/catalog/product/k/a/kartex_outlet_1.jpg",
            "/media/artex_outlet.jpg",
        ] {
            assert!(agent_target_marker(miss, true).is_none(), "{miss}");
        }
        for miss in [
            "utm_campaign=smartex_outdoor_2027",
            // The short token typed into a search box.
            "q=artx",
            "q=artx+2000",
            "q=artx-2000",
            "q=artex",
        ] {
            assert!(agent_target_marker(miss, false).is_none(), "{miss}");
        }
    }

    #[test]
    fn staging_directories_wordlist_words_and_control_like_paths() {
        for hit in ["/zz9911b/c.php", "/zz9977b/c.php", "zz123/x.jsp", "/zz2024/a/b/shell.phtml"] {
            assert!(staging_directory(hit), "{hit}");
        }
        for miss in [
            "/zz12/c.php",
            "/zz/1",
            "/zzz9911/c.php",
            "/a/zz9911b/c.php",
            "/zz9911_b/c.php",
            "/zz9911B2/c.php",
            // The name alone, or a page under it, is a directory somebody made.
            "/zz2024",
            "/zz2024/",
            "/zz2024/index.html",
            "/zz2024/.php",
            "/",
        ] {
            assert!(!staging_directory(miss), "{miss}");
        }
        assert_eq!(wordlist_word("/ship-order"), Some("ship-order"));
        assert_eq!(wordlist_word("/api/yield-api/"), Some("yield-api"));
        assert_eq!(wordlist_word("/quality-api.json"), Some("quality-api"));
        for miss in ["/blog/ship-order-status", "/my-ship-order", "/container-viewer", "/"] {
            assert_eq!(wordlist_word(miss), None, "{miss}");
        }
        for hit in ["/this-path-definitely-does-not-exist", "/non_existent_1798200000", "/numa_404_check_1", "/a/nonexistent.php"] {
            assert!(control_like_path(hit), "{hit}");
        }
        // What browsers ask to learn how a site answers a missing page.
        assert!(!control_like_path(
            "/.well-known/resource-that-should-not-exist-whose-status-code-should-not-be-200/"
        ));
        assert!(!control_like_path("/aktualnosci/wystawa"));
    }

    #[test]
    fn control_stems_start_a_word_and_plain_word_stems_need_a_refusal() {
        for (path, refused) in [
            ("/zzz-nonexistent-7731", false),
            ("/api/zzz_nonexistent_abc.txt", false),
            ("/notexist-xyz", true),
            ("/nonexistent-path-298770924.php", false),
            ("/this-path-does-not-exist-raptor-probe", false),
            ("/raptor-probe-1", true),
            ("/x/clpz-waf-probe", true),
        ] {
            assert!(control_stem(path, refused).is_some(), "{path} refused={refused}");
        }
        for (path, refused) in [
            // Inside another word.
            ("/velociraptor-probe.html", true),
            ("/xzzz-nonexistent", true),
            // A page the site serves or redirects under that name.
            ("/raptor-probe-x200.html", false),
            ("/sklep/clpz-probe-zestaw", false),
            ("/aktualnosci", true),
        ] {
            assert_eq!(control_stem(path, refused), None, "{path} refused={refused}");
        }
    }

    #[test]
    fn token_after_a_rejected_occurrence_is_still_found() {
        assert_eq!(agent_token("smartex artex-agent"), Some("artex"));
        assert_eq!(agent_token("zażółć/artx"), Some("artx"));
    }

    #[test]
    fn truncated_browser_user_agent() {
        // A trailing space does not make it a complete identity.
        assert!(is_truncated_browser_ua("mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 "));
        assert!(is_truncated_browser_ua(
            "mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36"
        ));
        assert!(!is_truncated_browser_ua(
            "mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 (khtml, like gecko) chrome/157.0.0.0 safari/537.36"
        ));
        assert!(!is_truncated_browser_ua("mozilla/5.0"));
        assert!(!is_truncated_browser_ua("mozilla/5.0 (x11; linux x86_64) applewebkit/"));
        assert!(!is_truncated_browser_ua("curl/8.7.1"));
        // Parentheses inside the platform part.
        assert!(is_truncated_browser_ua(
            "mozilla/5.0 (linux; android 12; moto g(30)) applewebkit/537.36"
        ));
        // What an embedded web view sends by default is complete.
        assert!(!is_truncated_browser_ua(
            "mozilla/5.0 (macintosh; intel mac os x 10_15_7) applewebkit/605.1.15 (khtml, like gecko)"
        ));
    }

    #[test]
    fn agent_user_agent_shapes() {
        assert!(agent_user_agent("recon/1.2").is_some());
        assert!(agent_user_agent("reconnaissance-free/1.0").is_none());
        assert!(agent_user_agent("recon/x").is_none());
        assert!(agent_user_agent("mozilla/5.0 (artex)").is_some());
        // A cut-off browser string is scored by the caller, not a mark.
        assert!(agent_user_agent("mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36").is_none());
    }

    #[test]
    fn signatures_of_other_frameworks() {
        let sigs = default_agent_signatures();
        let hit = |ua: &str| sigs.iter().any(|s| ua.to_lowercase().contains(s.as_str()));
        for ua in [
            "Security-HTTP-Framework/1.0 (Advanced Security Testing)",
            "Mozilla/5.0 (compatible; NeuroSploit-WebShell/1.0)",
            "RAPTOR Security Scanner (Authorized Testing)",
            "CLPZ-IDOR/1.0",
            "Mozilla/5.0 (recon-agent)",
            "rEdAm0n1337XsS",
            "Mozilla/5.0 (X11; Linux x86_64; rv:38.0) Gecko/20100101 Firefox/38.0",
        ] {
            assert!(hit(ua), "{ua}");
        }
        for ua in [
            "Mozilla/5.0 (X11; Linux x86_64; rv:138.0) Gecko/20100101 Firefox/138.0",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36",
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            "velociraptor/0.7",
        ] {
            assert!(!hit(ua), "{ua}");
        }
    }

    #[test]
    fn absolute_targets_are_split() {
        let (s, a, p) = split_absolute_target("http://httpbin.org/get?x=1").unwrap();
        assert_eq!((s, a, p.as_ref()), ("http", "httpbin.org", "/get?x=1"));
        let (_, a, p) = split_absolute_target("https://shop.example.org:8443").unwrap();
        assert_eq!((a, p.as_ref()), ("shop.example.org:8443", "/"));
        let (_, _, p) = split_absolute_target("http://example.org?a=b").unwrap();
        assert_eq!(p.as_ref(), "/?a=b");
        let (s, _, _) = split_absolute_target("icap://icap-server.net/server?arg=87").unwrap();
        assert_eq!(s, "icap");
        for origin in ["/a?next=http://x.example/", "/", "", "*", "host.example:443", "://x/", "1http://x/"] {
            assert!(split_absolute_target(origin).is_none(), "{origin}");
        }
    }

    #[test]
    fn authority_hosts_and_proxy_judges() {
        assert_eq!(authority_host("user:pw@HttpBin.org:80"), "httpbin.org");
        assert_eq!(authority_host("[2001:db8::1]:443"), "2001:db8::1");
        assert_eq!(authority_host("ip.cypher.rest:443"), "ip.cypher.rest");
        assert!(is_proxy_judge_host("httpbin.org"));
        assert!(is_proxy_judge_host("ip.cypher.rest"));
        assert!(is_proxy_judge_host("www.google.com"));
        assert!(!is_proxy_judge_host("nothttpbin.org"));
        assert!(!is_proxy_judge_host("shop.example.org"));
    }
}
