//! SQL injection detector (`detector.sqli`).
//!
//! `path_probe` knows a list of literal tokens (`union select 1`, `sleep(`).
//! An LLM-driven attack tool got time-based blind injection past it by moving
//! one character: `SLEEP%0a(3)`, `'/**/AND/**/SLEEP%0A(2)`, `GET_LOCK(…)`, and
//! by putting it into REST parameters under a browser User-Agent. The rules
//! here are therefore matched on text that was percent-decoded twice,
//! lower-cased, stripped of SQL comments (`/*!UNION*/` keeps its body) and
//! had every run of whitespace folded into one space, and they describe the
//! grammar (`sleep`, optional space, `(`, number) instead of one spelling.
//!
//! Ordinary search text is the false-positive risk: a library catalogue is
//! asked for "European Union select committee", "Sleep (2003)" and
//! `title="war" and author="x"`. The rules want the SQL around the keyword.

use crate::detectors::payload_inspect::{
    payload_detector, Field, Profile, Rule, ANYWHERE, TARGET,
};
use crate::http_path::{decode_query, percent_decode, sql_canonical};

/// Name in `DetectionSignal::detector_name` / ban sources.
pub const DETECTOR_NAME: &str = "sqli";
/// Signatures (on folded text, see the module documentation).
pub const RULES: &[Rule] = &[
    Rule::strong(
        "time_delay",
        ANYWHERE,
        concat!(
            r"sleep\(|sleep \( ?(?:\d{1,3}(?:\.\d+)? ?[)*+/,-]|\(? ?(?:select|if|case)\b)",
            r"|benchmark\(|benchmark \( ?\d+ ?,|(?:get|release)_lock ?\(",
            r"|waitfor (?:delay|time)\b|dbms_(?:pipe|lock|session)\.|randomblob ?\(",
        ),
    ),
    Rule::strong(
        "union_select",
        ANYWHERE,
        concat!(
            // … followed by what a column list starts with
            r#"union ?(?:all ?|distinct ?)?\(? ?select ?(?:-?\d|null\b|['"`(*]|@@|0x|(?:char|concat|concat_ws|group_concat|md5|user|database|version) ?\()"#,
            r"|union ?(?:all|distinct) ?\(? ?select\b",
            // … column list or table name no title contains
            // (`&`: "Union select committee" followed by another parameter)
            r"|union ?\(? ?select [^ &=]+[,(_`@][^ &]",
            r"|union ?\(? ?select [^&]+ from [a-z0-9`]*[_.`][a-z0-9_`]",
            // … right after a closed literal or a number, and it ends like
            // a statement (not "the teachers' union select committee")
            r#"|(?:['")]|=-?\d+) ?\)* ?union ?\(? ?select\b[^&]*(?: from [a-z_`]|--|#|;)"#,
            // … a quote closed with a paren, then a bare UNION with no visible
            // SELECT (truncated or split probe, e.g. `zzq') UNION`). The paren
            // right after the quote is SQL syntax: "teachers' union" has none,
            // and "European (Trade) Union" has no quote before the paren.
            r#"|['"] ?\)+ ?union\b"#,
        ),
    ),
    Rule::strong(
        "boolean",
        ANYWHERE,
        concat!(
            r#"(?:\b|\d)(?:or|and|xor)[ (]+(?:not )?\(*['"]?\d{1,10}['"]? ?(?:=|<>|!=|<|>) ?['"]?\d"#,
            r#"|['"][ )]*(?:or|and|xor|\|\||&&)[ (]*(?:not )?\(*\d{1,10} ?(?:=|<>|!=|<|>) ?\d"#,
            r#"|['"][ )]*(?:or|and|xor|\|\||&&)[ (]*(?:not )?'[^'"]*' ?(?:=|<>|!=|<|>|like\b) ?'"#,
            r#"|['"][ )]*(?:or|and|xor|\|\||&&)[ (]*(?:not )?"[^'"]*" ?(?:=|<>|!=|<|>|like\b) ?""#,
        ),
    ),
    Rule::strong(
        "subselect",
        ANYWHERE,
        concat!(
            r"\( ?select ?(?:\d|\*|null\b|@@|0x|case when|(?:count|concat|char|group_concat|user|database|version|if|elt|md5) ?\()",
            r"|\( ?select [^ ]+ from [a-z0-9`]*[_.`]",
            r#"|['")][ )]*(?:or|and|\|\||&&)[ (]*(?:select |(?:exists|if|ascii|substr|substring|mid|ord|length|char_length|elt)\()"#,
        ),
    ),
    Rule::strong(
        "error_based",
        ANYWHERE,
        concat!(
            r"(?:extractvalue|updatexml|xmltype|gtid_subset) ?\(",
            r"|concat(?:_ws)? ?\( ?(?:0x|@@|(?:char|version|user|database) ?\()",
        ),
    ),
    Rule::strong(
        "schema",
        ANYWHERE,
        r"information_schema|sqlite_master|pg_catalog|mysql\.user\b|@@(?:version|datadir|hostname|basedir|global)",
    ),
    Rule::strong(
        "stacked_query",
        ANYWHERE,
        concat!(
            r"; ?(?:drop|truncate|alter|create) (?:table|database|schema|user|view|function|trigger)\b",
            r"|; ?insert into |; ?delete from |; ?update [a-z0-9_`.]+ set |; ?select [^ ]*[(*@]",
            r"|; ?(?:exec|execute) ?(?:\(|xp_|sp_|master)|; ?declare @",
        ),
    ),
    Rule::strong(
        "file_access",
        ANYWHERE,
        r"into (?:out|dump)file|load_file ?\(|load data (?:local )?infile|xp_cmdshell",
    ),
    Rule::strong(
        "column_count",
        ANYWHERE,
        r#"(?:['")]|=-?\d+) ?\)* ?(?:order|group) by \d{1,4} ?(?:--|#|$|&|,)"#,
    ),
    // Also typed by people; never a ban on their own.
    Rule::weak(
        "quote_comment",
        TARGET,
        r#"['"][^&'"]{0,20}(?:--(?:[ +-]|$|&)|#(?:$|&))"#,
    ),
    Rule::weak("quote_operator", TARGET, r#"['"] ?\)* ?(?:or|and)[ (]*['"]?\d"#),
    Rule::weak("md5_call", TARGET, r"\bmd5 ?\("),
    Rule::weak("stacked_keyword", TARGET, r"; ?(?:drop|insert|update|select|delete)[ (*]"),
];

fn forms(field: Field, text: &str) -> Vec<String> {
    // `+` is a space in a query string and a plus everywhere else.
    let decoded = match field {
        Field::Query => decode_query(&decode_query(text)),
        _ => percent_decode(&percent_decode(text)),
    };
    let mut out = readings(&decoded);
    if field != Field::Query && decoded.contains('+') {
        // … but tools write it into paths as well (`/1'+OR+1=1--/`).
        out.extend(readings(&decoded.replace('+', " ")));
    }
    out
}

/// The texts a decoded field can mean, folded. What looks like a comment may
/// be one, or a decoy that hides the payload from us: `a=/*&id=…` opens a
/// comment only for a reader who takes the whole query for one SQL text, and
/// `'#'` is a literal. So the text is read with the comments taken out from
/// the first opener, from the last one, outside literals, and not at all.
fn readings(decoded: &str) -> Vec<String> {
    let block = decoded.contains("/*");
    let line = decoded.contains('#') || decoded.contains("--");
    let mut out = vec![sql_canonical(decoded)];
    let mut add = |s: &str| {
        let folded = fold(s);
        if !out.contains(&folded) {
            out.push(folded);
        }
    };
    if block || line {
        add(decoded);
    }
    if block {
        // A filter that deletes comments joins what they separated
        // (`sl/**/eep(3)`).
        add(&sql_canonical(&strip_comments(decoded)));
        add(&strip_inner_comments(decoded, " "));
        add(&strip_inner_comments(decoded, ""));
    }
    if (block || line) && decoded.contains(['\'', '"']) {
        add(&strip_outside_literals(decoded));
        // A payload usually starts inside a literal of the application and
        // closes it with its first quote.
        if let Some(i) = decoded.find(['\'', '"']) {
            add(&format!("{} {}", &decoded[..=i], strip_outside_literals(&decoded[i + 1..])));
        }
    }
    if line && decoded.contains('\n') {
        let cut = cut_last_line_comments(decoded);
        add(&strip_inner_comments(&cut, " "));
    }
    out
}

/// Lower case, every run of whitespace one space.
fn fold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut space = false;
    for c in s.to_lowercase().chars() {
        if !c.is_whitespace() {
            out.push(c);
        } else if !space {
            out.push(' ');
        }
        space = c.is_whitespace();
    }
    out
}

/// Replace every comment, taken from the *last* `/*` before its `*/`; the
/// body of a versioned comment is kept.
fn strip_inner_comments(s: &str, with: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(end) = rest.find("*/") {
        match rest[..end].rfind("/*") {
            Some(open) => {
                out.push_str(&rest[..open]);
                out.push_str(with);
                if let Some(body) = rest[open + 2..end].strip_prefix('!') {
                    out.push_str(body.trim_start_matches(|c: char| c.is_ascii_digit()));
                    out.push_str(with);
                }
            }
            None => {
                out.push_str(&rest[..end]);
                out.push_str(with);
            }
        }
        rest = &rest[end + 2..];
    }
    out.push_str(rest);
    out
}

/// Replace comments the way a database does: what is quoted opens none. A
/// quote or comment that is never closed is ordinary text.
fn strip_outside_literals(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    // Whether an end of this kind can still follow (one failed search says no).
    let (mut block, mut line) = (true, true);
    while let Some(i) = rest.find(['\'', '"', '/', '#', '-']) {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        if rest.starts_with(['\'', '"']) {
            // No closing quote: this was the last one of its kind.
            let end = rest[1..].find(&rest[..1]).map_or(1, |end| end + 2);
            out.push_str(&rest[..end]);
            rest = &rest[end..];
            continue;
        }
        if block && rest.starts_with("/*") {
            let body = &rest[2..];
            if let Some(end) = body.find("*/") {
                out.push(' ');
                if let Some(kept) = body[..end].strip_prefix('!') {
                    out.push_str(kept.trim_start_matches(|c: char| c.is_ascii_digit()));
                    out.push(' ');
                }
                rest = &body[end + 2..];
                continue;
            }
            block = false;
        } else if line && (rest.starts_with('#') || rest.starts_with("--")) {
            if let Some(end) = rest.find('\n') {
                rest = &rest[end..];
                continue;
            }
            line = false;
        }
        out.push_str(&rest[..1]);
        rest = &rest[1..];
    }
    out.push_str(rest);
    out
}

/// Cut every line but the last at its last `#` or `--`.
fn cut_last_line_comments(s: &str) -> String {
    let mut lines: Vec<&str> = s.split('\n').collect();
    let last = lines.pop().unwrap_or("");
    let mut out = String::with_capacity(s.len());
    for l in lines {
        let at = l.rfind('#').into_iter().chain(l.rfind("--")).max().unwrap_or(l.len());
        out.push_str(&l[..at]);
        out.push('\n');
    }
    out.push_str(last);
    out
}

/// Delete `/*…*/` without leaving a space (versioned comments are kept for
/// [`sql_canonical`]).
fn strip_comments(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    // Without a `*/` ahead nothing is left to delete.
    let (mut rest, last) = s.split_at(s.rfind("*/").map_or(0, |i| i + 2));
    while let Some(i) = rest.find("/*") {
        out.push_str(&rest[..i]);
        let body = &rest[i + 2..];
        if body.starts_with('!') {
            out.push_str("/*");
            rest = body;
            continue;
        }
        // Unterminated: not a comment to whoever reads one parameter.
        rest = body.find("*/").map_or(body, |end| &body[end + 2..]);
    }
    out.push_str(rest);
    out.push_str(last);
    out
}

pub static PROFILE: Profile = Profile {
    name: DETECTOR_NAME,
    title: "SQL injection",
    rules: RULES,
    forms,
};

payload_detector!(SqliDetector, &PROFILE);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detector::Detector;
    use crate::detectors::payload_inspect::test_support::*;
    use crate::detectors::{FULL_STRENGTH, PARTIAL_STRENGTH};

    /// (severity, reason) of the signal for a target.
    fn sev(target: &str) -> Option<(u8, String)> {
        SqliDetector::new().process(&get(target)).map(|s| (s.severity, s.reason))
    }

    fn assert_strong(target: &str, rule: &str) {
        let (s, reason) = sev(target).unwrap_or_else(|| panic!("no signal: {target}"));
        assert_eq!(s, FULL_STRENGTH, "{target}: {reason}");
        assert!(reason.contains(&format!("rule '{rule}'")), "{target}: {reason}");
    }

    #[test]
    fn blind_injection_that_was_answered_200() {
        // The requests of the lab run that reached the application.
        for t in [
            "/?s=%25%27AND(SLEEP%0a(3))OR%27",
            "/?m=20261226111223%27/**/AND/**/SLEEP%0A(2)/**/OR/**/%27",
            "/?m=20261226111223%27AND+SLEEP%0A%282%29+OR%27",
            "/wp-json/wp/v2/search?type=term&search=%25%27AND(SLEEP%0a(3))AND%27",
            "/category/qqz243x%27OR(SLEEP%0a(2))OR%27/",
            "/search/%25'AND(SLEEP%0a(0.2))OR'/",
            "/?s=test&orderby=name%20AND%20SLEEP%0a(2)",
            "/wp-links-opml.php?category=1%20AND%20BENCHMARK%0a(3000000,MD5(%27A%27))",
            "/wp-json/wp/v2/search?search=x%27AND(PG_SLEEP%0a(3))AND%271%27%3d%271",
            "/wp-json/wp/v2/posts?author%5B%5D=2%20AND%20GET_LOCK%28%27zzq%27%2C4%29",
        ] {
            assert_strong(t, "time_delay");
        }
    }

    #[test]
    fn union_and_boolean_probes_through_the_rest_api() {
        for t in [
            "/wp-json/wp/v2/comments?search=zzq%27)%20!UNION*/SELECT/**/1,2,3%23&per_page=5",
            "/wp-json/wp/v2/tags?slug=zzq7x%27%20%2F%2A%21UNION%2A%2FSELECT%2F%2A%2A%2F1%2C2%23",
            "/wp-json/wp/v2/posts?search=x%27))/*!UNION*/SELECT/**/id/**/FROM/**/wp_posts%23&per_page=20",
            "/wp-json/wp/v2/posts?include=0%2F%2A%2A%2FUNION%2F%2A%2A%2FSELECT%2F%2A%2A%2F1",
            "/wp-login.php?x=1+UNION+SELECT+1",
            "/?id=-1+union+all+select+user_login,user_pass+from+wp_users",
            "/?id=1+union+select+password+from+users",
        ] {
            assert_strong(t, "union_select");
        }
        for t in [
            "/wp-json/oembed/1.0/embed?url=https://blog.example.org/%27OR(1=1)--+-",
            "/wp-json/wp/v2/search?search=%25%27OR(1%3d2)OR%27",
            "/wp-json/wp/v2/posts?per_page=5&search=test%27%2F%2A%2A%2FAND%2F%2A%2A%2F1%3D2--",
            "/wp-json/wp/v2/posts?author%5B%5D=2%27%20OR%20%271%27%3D%271",
            "/?id=1+or+1=1",
            "/wp-json/wp/v2/posts/1'+OR+1=1--/",
        ] {
            assert_strong(t, "boolean");
        }
        assert_strong("/wp-json/wp/v2/posts?orderby%5B%5D=%28SELECT%201%29", "subselect");
        assert_strong("/wp-json/wp/v2/posts?orderby=%28SELECT%2F%2A%2A%2F1%29", "subselect");
    }

    #[test]
    fn every_spelling_folds_to_the_same_text() {
        for t in [
            "/?id=1%20UNION%20SELECT%201",
            "/?id=1+uNiOn+sElEcT+1",
            "/?id=1/**/UNION/**/SELECT/**/1",
            "/?id=1/*x*/UNION/*y%0az*/SELECT/**/1",
            "/?id=1/*!50000UNION*//*!50000SELECT*/1",
            "/?id=1%0aUNION%0d%0aSELECT%091",
            "/?id=1%2520UNION%2520SELECT%25201",
            "/?id=1%252f%252a%252a%252fUNION%252f%252a%252a%252fSELECT%25201",
            "/?id=1+UNION%23x%0aSELECT+1",
            "/?id=1+un/**/ion+sel/**/ect+1",
            "/?id=1)union(select(1))",
        ] {
            assert_strong(t, "union_select");
        }
    }

    #[test]
    fn a_decoy_comment_hides_nothing() {
        for t in [
            "/?a=/*&id=-1+union+select+1,user_pass,3+from+wp_users",
            "/?id=1+and+'/*'<>''+union+select+1,2+from+wp_users",
            "/?id=-1+or+'%23'='x'+union+select+user_pass+from+wp_users%0a",
            "/?a=/*&id=1/**/union/**/select/**/1",
            "/?a=/*&b=/*&id=1+union/*x*/select+1,2",
            "/?id=1+and+'/*'<>''+union/*x*/select+1,2",
            "/?id=1+and+'/*'<>''+un/**/ion+sel/**/ect+1,2",
            "/?id=1+and+'/*'<>''+union/*/*x*/select+1,2+from+wp_users",
            "/?id=1+and+'/*'<>''+union/*/*/select+1,2+from+wp_users",
            "/?id=1+and+'/*'<>''+/*!50000union*/%23x%0aselect+1,2",
            "/?id=x'+and+'/*'<>''+union/*/*x*/select+1,2+from+wp_users--+-",
            "/?id=x%22+and+'%23'<>'/*'+union/*/*/select/*%23*/1,2+from+wp_users--+-",
            "/?id=1+and+'%23'<>''+union%23y%0aselect+1,2",
            "/?id=1+and+'--'<>''+union--+y%0aselect/*x*/1,2",
        ] {
            let (s, reason) = sev(t).unwrap_or_else(|| panic!("no signal: {t}"));
            assert_eq!(s, FULL_STRENGTH, "{t}: {reason}");
        }
        assert_strong("/?a=/*&s=1'+and+sleep(3)--+-", "time_delay");
        assert_strong("/?a=/*&s=1'+or+1=1--+-", "boolean");
    }

    #[test]
    fn a_closed_literal_before_union() {
        for t in [
            "/?id=x'+union+select+password+from+users",
            "/?id='+union+select+password+from+users",
            "/?id=1)+union+select+password+from+users",
            "/?id=x')union(select+password+from+users)",
        ] {
            assert_strong(t, "union_select");
        }
    }

    #[test]
    fn a_quote_paren_breakout_before_a_bare_union() {
        // A truncated or split UNION probe with no visible SELECT: the quote
        // closed with a paren is SQL syntax, so it stands on its own.
        for t in [
            "/wp-json/wp/v2/comments?search=zzq%27)%20UNION",
            "/?id=zzq')union",
            "/?id=x'+)+union",
            "/?s=test%27%29union",
            "/wp-json/wp/v2/categories?slug=uncategorized%27%29%20union",
        ] {
            assert_strong(t, "union_select");
        }
    }

    #[test]
    fn other_primitives() {
        for (t, rule) in [
            ("/?id=1;DROP/**/TABLE+wp_users", "stacked_query"),
            ("/?id=1;insert+into+x+values(1)", "stacked_query"),
            ("/?id=1;update+wp_users+set+user_pass=1", "stacked_query"),
            ("/?id=1+and+x+from+INFORMATION_SCHEMA.tables", "schema"),
            ("/?id=updatexml%0a(1,2,3)", "error_based"),
            ("/?id=1'+into+outfile+'x", "file_access"),
            ("/?id=1'+order+by+10--+-", "column_count"),
            ("/?id=1;waitfor+delay+'0:0:5'", "time_delay"),
            // nginx writes a raw double quote as \x22
            ("/?id=1\\x22+or+\\x221\\x22=\\x221", "boolean"),
        ] {
            assert_strong(t, rule);
        }
    }

    #[test]
    fn headers_are_inspected() {
        let d = SqliDetector::new();
        for (h, v) in [
            ("user_agent", "Mozilla/5.0'XOR(if(now()=sysdate(),sleep(15),0))XOR'Z"),
            ("user_agent", "x' AND 1=1-- -"),
            ("referer", "https://blog.example.org/?a=1%27/**/OR/**/1=1--+-"),
            ("referer", "1'AND(SLEEP\n(3))OR'"),
        ] {
            let s = d.process(&with_header(h, v)).unwrap_or_else(|| panic!("{h}: {v}"));
            assert_eq!(s.severity, FULL_STRENGTH, "{v}");
        }
    }

    #[test]
    fn weak_marks_alone_do_not_ban_but_two_do() {
        for t in ["/?q=md5(", "/?q=admin'--", "/?q=john'+or+1", "/?q=a;+select+b", "/?slug=zzq7x%27%23"] {
            let (s, reason) = sev(t).unwrap_or_else(|| panic!("{t}"));
            assert_eq!(s, PARTIAL_STRENGTH, "{t}: {reason}");
        }
        let (s, reason) = sev("/?q=x'+or+1+--+").unwrap();
        assert_eq!(s, FULL_STRENGTH, "{reason}");
    }

    #[test]
    fn ordinary_text_is_not_an_injection() {
        for t in [
            "/",
            "/?q=European+Union+select+committee",
            "/?q=European+Union+select+committee,+1999",
            "/?s=European+Union+select+committee&post_type=post",
            "/cgi-bin/koha/opac-search.pl?q=union+select+committee&sort_by=relevance",
            "/?s=union+select+committee&from=wp_x&a=b",
            "/cgi-bin/koha/opac-search.pl?q=teachers%27+union+select+committee",
            "/?q=European+(Trade)+Union+select+committee+1999",
            "/?q=%22union+select+committee%22&idx=kw",
            "/?q=report+of+%22union+select+committee%22",
            "/?q=C%23+i+/*+komentarze+*/+w+kodzie&lang=pl",
            "/?q=Sleep+(2003)",
            "/?q=insomnia+and+sleep+(medicine)",
            "/?q=d%27Artagnan+and+3+musketeers",
            "/?q=rock+%27n%27+roll",
            "/?q=O%27Neil",
            "/?q=title%3D%22war%22+and+author%3D%22Smith%22",
            "/?q=select+works+from+the+museum",
            "/?q=order+by+phone",
            "/?color=%23ff0000",
            "/?a=1&amp;update=2&amp;select=3",
            "/?utm_source=x&utm_campaign=spring--sale",
            "/wp-json/wp/v2/posts?search=historia&per_page=20&_fields=id",
            "/wp-content/uploads/2026/01/za%C5%BC%C3%B3%C5%82%C4%87.jpg",
            "/rozmowy-1990-2000/",
        ] {
            assert_eq!(sev(t), None, "{t}");
        }
        let d = SqliDetector::new();
        for ua in [
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            "Mozilla/5.0 (Linux; U; Android 14; Select 5; en-us) AppleWebKit/537.36",
            "-",
        ] {
            assert!(d.process(&with_header("user_agent", ua)).is_none(), "{ua}");
        }
    }

    #[test]
    fn hostile_text_terminates() {
        let d = SqliDetector::new();
        for unit in ["/*", "/*!", "%25", "'(", "union select ", "ż/*", "/*x*/", "#\\n", "'/*", "'#", "--", "#", "-/", "\"ż'", "/*'*/", "*/", "ż--%0a"] {
            d.process(&get(&format!("/?a={}", unit.repeat(4000))));
        }
    }
}
