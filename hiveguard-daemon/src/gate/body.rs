//! Reading request bodies for the request gate.
//!
//! A body is turned into named text fields ([`parse`]); [`Body::query`]
//! renders them as a query string, so that the payload detectors, which read
//! requests from an access log, can judge them unchanged. What only makes
//! sense in a body has its own rules in [`own_rule`]. Nothing here keeps or
//! logs a value: bodies carry passwords and personal data.
//!
//! A body of any size is judged: what is larger than [`SLICE`] goes through
//! [`Stream`] piece by piece, in constant memory.

use std::sync::OnceLock;

/// More fields than this are judged as one text (a field costs an event).
const MAX_FIELDS: usize = 2000;
/// Nesting of JSON texts inside field values that is unpacked.
const MAX_NESTED_JSON: usize = 2;
/// How far behind an opening PHP tag a dangerous call is looked for.
const PHP_WINDOW: usize = 4096;
/// Calls bundled in one `system.multicall` that make it password guessing.
const MULTICALL_MIN: usize = 5;

/// The largest body read in one piece, and the piece of larger ones.
pub const SLICE: usize = 1024 * 1024;
/// End of a slice judged again at the start of the next one, so that a
/// payload lying across the cut is seen whole.
const OVERLAP: usize = 128 * 1024;

/// One value of a body, percent-decoding undone.
#[derive(Debug, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Default)]
pub struct Body {
    pub fields: Vec<Field>,
    /// Uploaded files: name given by the client, content.
    files: Vec<(String, Vec<u8>)>,
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let (&first, rest) = needle.split_first()?;
    let mut from = 0;
    while let Some(i) = hay[from..].iter().position(|b| *b == first) {
        let at = from + i;
        if hay[at + 1..].starts_with(rest) {
            return Some(at);
        }
        from = at + 1;
    }
    None
}

fn form_decode(s: &[u8]) -> String {
    hiveguard_core::http_path::decode_query(&String::from_utf8_lossy(s))
}

fn urlencoded(body: &[u8], out: &mut Body) {
    for pair in body.split(|b| *b == b'&').filter(|p| !p.is_empty()) {
        let eq = pair.iter().position(|b| *b == b'=');
        let (name, value) = match eq {
            Some(i) => (&pair[..i], &pair[i + 1..]),
            None => (&pair[..0], pair),
        };
        out.fields.push(Field { name: form_decode(name), value: form_decode(value) });
    }
}

fn json(v: &serde_json::Value, name: &str, out: &mut Body) {
    match v {
        serde_json::Value::String(s) => {
            out.fields.push(Field { name: name.to_string(), value: s.clone() })
        }
        serde_json::Value::Array(a) => a.iter().for_each(|v| json(v, name, out)),
        serde_json::Value::Object(o) => {
            for (k, v) in o {
                // Keys reach SQL as column names; an odd one is text to judge.
                if !k.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.:/".contains(&b)) {
                    out.fields.push(Field { name: name.to_string(), value: k.clone() });
                }
                json(v, k, out);
            }
        }
        _ => {}
    }
}

fn parse_json(text: &[u8]) -> Option<serde_json::Value> {
    let start = text.iter().find(|b| !b.is_ascii_whitespace())?;
    matches!(start, b'{' | b'[').then(|| serde_json::from_slice(text).ok()).flatten()
}

/// Value of `key="…"` (or bare) in a `Content-Disposition` / `Content-Type`.
fn header_param(header: &str, key: &str) -> Option<String> {
    let lower = header.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = lower[from..].find(key) {
        let at = from + i;
        from = at + key.len();
        let before_ok = matches!(lower[..at].bytes().last(), Some(b';' | b' ' | b'\t'));
        let Some(rest) = header[from..].trim_start().strip_prefix('=') else { continue };
        if !before_ok {
            continue;
        }
        let rest = rest.trim_start();
        return Some(match rest.strip_prefix('"') {
            Some(q) => q.split('"').next().unwrap_or("").to_string(),
            None => rest.split([';', ' ', '\r', '\n']).next().unwrap_or("").to_string(),
        });
    }
    None
}

fn multipart(body: &[u8], boundary: &str, out: &mut Body) -> Option<()> {
    let delim = format!("--{boundary}").into_bytes();
    let mut rest = &body[find(body, &delim)? + delim.len()..];
    loop {
        if rest.starts_with(b"--") {
            return Some(());
        }
        // An unfinished last part (cut off, or sent so on purpose) counts too.
        let (part, next) = match find(rest, &delim) {
            Some(i) => (&rest[..i], Some(&rest[i + delim.len()..])),
            None => (rest, None),
        };
        let (head, content) = match find(part, b"\r\n\r\n") {
            Some(i) => (&part[..i], &part[i + 4..]),
            None => match find(part, b"\n\n") {
                Some(i) => (&part[..i], &part[i + 2..]),
                None => (&part[..0], part),
            },
        };
        let content = content.strip_suffix(b"\r\n").unwrap_or(content);
        let head = String::from_utf8_lossy(head);
        let name = header_param(&head, "name").unwrap_or_default();
        match header_param(&head, "filename") {
            Some(file) => {
                out.fields.push(Field { name, value: file.clone() });
                out.files.push((file, content.to_vec()));
            }
            None => out.fields.push(Field {
                name,
                value: String::from_utf8_lossy(content).into_owned(),
            }),
        }
        match next {
            Some(n) => rest = n,
            None => return Some(()),
        }
    }
}

/// Split a body into fields. Anything that is not what its `Content-Type`
/// says is still judged, as one text.
pub fn parse(content_type: &str, body: &[u8]) -> Body {
    let mut out = Body::default();
    let ct = content_type.trim().to_ascii_lowercase();
    let whole = |out: &mut Body| {
        out.fields.push(Field {
            name: String::new(),
            value: String::from_utf8_lossy(body).into_owned(),
        })
    };
    if ct.starts_with("multipart/") {
        let ok = header_param(content_type, "boundary")
            .filter(|b| !b.is_empty())
            .and_then(|b| multipart(body, &b, &mut out));
        if ok.is_none() {
            whole(&mut out);
        }
    } else if let Some(v) = parse_json(body) {
        json(&v, "", &mut out);
    } else if ct.is_empty() || ct.starts_with("application/x-www-form-urlencoded") {
        urlencoded(body, &mut out);
    } else {
        whole(&mut out);
    }
    // `data={"id":"1 \u0055NION …"}`: JSON inside a field hides its escapes.
    let mut from = 0;
    for _ in 0..MAX_NESTED_JSON {
        let mut inner = Body::default();
        for f in &out.fields[from..] {
            if let Some(v) = parse_json(f.value.as_bytes()) {
                json(&v, &f.name, &mut inner);
            }
        }
        if inner.fields.is_empty() {
            break;
        }
        from = out.fields.len();
        out.fields.append(&mut inner.fields);
    }
    fold(&mut out);
    out
}

fn fold(out: &mut Body) {
    if out.fields.len() > MAX_FIELDS {
        let tail: Vec<String> = out.fields.drain(MAX_FIELDS - 1..).map(|f| f.value).collect();
        out.fields.push(Field { name: "(rest)".into(), value: tail.join("\n") });
    }
}

/// Undo the escapes of a JSON string in a text that is not whole JSON.
fn json_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('u') => {
                let hex: String = it.clone().take(4).collect();
                match u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                    Some(c) if hex.len() == 4 => {
                        out.push(c);
                        it.nth(3);
                    }
                    _ => out.push_str("\\u"),
                }
            }
            Some('n' | 'r' | 't') => out.push(' '),
            Some(c) => out.push(c),
            None => {}
        }
    }
    out
}

enum Kind {
    /// `Some(name)`: we are inside the value of that field.
    Form(Option<String>),
    Multipart { delim: Vec<u8>, state: Part },
    Raw,
}

enum Part {
    /// Name of the field, name of the file.
    Inside(String, Option<String>),
    /// Behind a delimiter, before the headers of the next part.
    Head,
    /// Behind the last delimiter.
    End,
}

/// Splits a large body into slices of fields. Hits are looked for in each
/// [`Body`] on its own; a value longer than a slice comes in pieces.
pub struct Stream {
    kind: Kind,
    carry: Vec<u8>,
}

impl Stream {
    /// How much to read for the next [`Stream::feed`].
    pub const STEP: usize = SLICE - OVERLAP;

    pub fn new(content_type: &str, start: &[u8]) -> Self {
        let ct = content_type.trim().to_ascii_lowercase();
        let json = matches!(start.iter().find(|b| !b.is_ascii_whitespace()), Some(b'{' | b'['));
        let boundary = header_param(content_type, "boundary").filter(|b| !b.is_empty());
        let kind = match boundary {
            Some(b) if ct.starts_with("multipart/") => Kind::Multipart {
                delim: format!("--{b}").into_bytes(),
                state: Part::Inside(String::new(), None),
            },
            _ if !json && (ct.is_empty() || ct.starts_with("application/x-www-form-urlencoded")) => {
                Kind::Form(None)
            }
            _ => Kind::Raw,
        };
        Self { kind, carry: Vec::new() }
    }

    /// The next piece of the body; `last` = nothing comes after it.
    pub fn feed(&mut self, new: &[u8], last: bool) -> Body {
        let mut buf = std::mem::take(&mut self.carry);
        buf.extend_from_slice(new);
        let mut out = Body::default();
        // What an unfinished value leaves for the next slice.
        let tail = |b: &[u8]| b[b.len().saturating_sub(OVERLAP)..].to_vec();
        match &mut self.kind {
            Kind::Raw => {
                out.fields.push(Field {
                    name: String::new(),
                    value: String::from_utf8_lossy(&buf).into_owned(),
                });
                self.carry = tail(&buf);
            }
            Kind::Form(open) => {
                let mut rest = &buf[..];
                loop {
                    let cut = rest.iter().position(|b| *b == b'&');
                    if cut.is_none() && !last && rest.len() <= OVERLAP {
                        self.carry = rest.to_vec();
                        break;
                    }
                    let pair = &rest[..cut.unwrap_or(rest.len())];
                    match open {
                        Some(name) => out.fields.push(Field { name: name.clone(), value: form_decode(pair) }),
                        None => urlencoded(pair, &mut out),
                    }
                    match cut {
                        Some(i) => {
                            *open = None;
                            rest = &rest[i + 1..];
                        }
                        None => {
                            if open.is_none() {
                                *open = Some(out.fields.last().map_or(String::new(), |f| f.name.clone()));
                            }
                            self.carry = tail(rest);
                            break;
                        }
                    }
                }
            }
            Kind::Multipart { delim, state } => {
                let mut rest = &buf[..];
                loop {
                    match state {
                        Part::End => break,
                        Part::Head => {
                            if rest.starts_with(b"--") {
                                *state = Part::End;
                                break;
                            }
                            let end = find(rest, b"\r\n\r\n")
                                .map(|i| (i, 4))
                                .or_else(|| find(rest, b"\n\n").map(|i| (i, 2)));
                            match end {
                                Some((i, n)) => {
                                    let head = String::from_utf8_lossy(&rest[..i]);
                                    let name = header_param(&head, "name").unwrap_or_default();
                                    let file = header_param(&head, "filename");
                                    if let Some(f) = &file {
                                        out.fields.push(Field { name: name.clone(), value: f.clone() });
                                    }
                                    *state = Part::Inside(name, file);
                                    rest = &rest[i + n..];
                                }
                                None if last || rest.len() > OVERLAP => {
                                    *state = Part::Inside(String::new(), None);
                                }
                                None => {
                                    self.carry = rest.to_vec();
                                    break;
                                }
                            }
                        }
                        Part::Inside(name, file) => {
                            let cut = find(rest, delim);
                            if cut.is_none() && !last && rest.len() <= OVERLAP {
                                self.carry = rest.to_vec();
                                break;
                            }
                            let content = &rest[..cut.unwrap_or(rest.len())];
                            match file {
                                Some(f) => out.files.push((f.clone(), content.to_vec())),
                                None if content.is_empty() => {}
                                None => out.fields.push(Field {
                                    name: name.clone(),
                                    value: String::from_utf8_lossy(content).into_owned(),
                                }),
                            }
                            match cut {
                                Some(i) => {
                                    rest = &rest[i + delim.len()..];
                                    *state = Part::Head;
                                }
                                None => {
                                    self.carry = tail(rest);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
        let plain: Vec<Field> = out
            .fields
            .iter()
            .filter(|f| f.value.contains('\\'))
            .map(|f| Field { name: f.name.clone(), value: json_unescape(&f.value) })
            .collect();
        out.fields.extend(plain);
        fold(&mut out);
        out
    }
}

/// Encode a decoded value as query text that decodes to the same value.
fn push_encoded(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            ' ' => out.push('+'),
            '%' | '+' | '&' | '#' | '?' | '\\' => out.push_str(&format!("%{:02X}", c as u32)),
            c if c.is_ascii_control() => out.push_str(&format!("%{:02X}", c as u32)),
            c => out.push(c),
        }
    }
}

impl Field {
    pub fn query(&self) -> String {
        let mut q = String::with_capacity(self.value.len() + self.name.len() + 16);
        push_encoded(&mut q, &self.name);
        q.push('=');
        push_encoded(&mut q, &self.value);
        q
    }

    /// The name for people to read: chosen by the client, so only harmless
    /// characters and not many of them.
    pub fn label(&self) -> String {
        let l: String = self
            .name
            .chars()
            .take(40)
            .map(|c| if c.is_ascii_alphanumeric() || "_-.[]".contains(c) { c } else { '?' })
            .collect();
        if l.is_empty() { "(body)".into() } else { l }
    }
}

impl Body {
    /// All fields as one query string.
    pub fn query(&self) -> String {
        self.fields.iter().map(Field::query).collect::<Vec<_>>().join("&")
    }
}

/// PHP turns these characters of a parameter name into `_`.
fn php_name(name: &str) -> String {
    name.trim_start().replace(['.', ' ', '['], "_").to_ascii_lowercase()
}

fn runs_code(text: &[u8]) -> bool {
    static CALL: OnceLock<regex::bytes::Regex> = OnceLock::new();
    let call = CALL.get_or_init(|| {
        regex::bytes::Regex::new(
            r"(?i-u)\b(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|base64_decode|gzinflate|str_rot13|create_function|move_uploaded_file|file_put_contents)[ \t\r\n]*\(",
        )
        .expect("static pattern")
    });
    let mut rest = text;
    for _ in 0..64 {
        let Some(i) = find(rest, b"<?") else { return false };
        rest = &rest[i + 2..];
        let tag = rest.starts_with(b"=") || rest.get(..3).is_some_and(|t| t.eq_ignore_ascii_case(b"php"));
        if tag && call.is_match(&rest[..rest.len().min(PHP_WINDOW)]) {
            return true;
        }
    }
    false
}

/// A name the web server may hand to PHP.
fn is_script_name(name: &str) -> bool {
    let name = name.split('\0').next().unwrap_or("").trim_end_matches(['.', ' ', '/']);
    let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    name.contains('.')
        && (matches!(ext.as_str(), "phtml" | "phar" | "pht" | "phps")
            || ext.strip_prefix("php").is_some_and(|v| v.len() <= 1 && v.bytes().all(|b| b.is_ascii_digit())))
}

/// Attacks that exist only in bodies: `(what, field)`.
pub fn own_rule(path: &str, body: &Body) -> Option<(&'static str, String)> {
    for f in &body.fields {
        // WordPress takes the route from here before the URL, past every rule
        // that looks at the URL. Its own code never sends it this way.
        if php_name(&f.name) == "rest_route" && !f.value.trim().is_empty() {
            return Some(("WordPress REST route hidden in the body", f.label()));
        }
        if runs_code(f.value.as_bytes()) {
            return Some(("PHP code", f.label()));
        }
    }
    for (name, content) in &body.files {
        if is_script_name(name) {
            return Some(("upload of a PHP script", "(file name)".into()));
        }
        if runs_code(content) {
            return Some(("PHP code in an uploaded file", "(file)".into()));
        }
    }
    if path.to_ascii_lowercase().ends_with("/xmlrpc.php") {
        for f in &body.fields {
            let v = f.value.to_ascii_lowercase();
            if v.contains("system.multicall") && v.matches("methodname").count() > MULTICALL_MIN {
                return Some(("password guessing through system.multicall", f.label()));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(b: &Body) -> Vec<(&str, &str)> {
        b.fields.iter().map(|f| (f.name.as_str(), f.value.as_str())).collect()
    }

    fn rule(ct: &str, path: &str, body: &[u8]) -> Option<&'static str> {
        own_rule(path, &parse(ct, body)).map(|r| r.0)
    }

    const FORM: &str = "application/x-www-form-urlencoded";

    #[test]
    fn splits_the_common_formats() {
        assert_eq!(values(&parse(FORM, b"a=1+2&b=%27x&c")), [("a", "1 2"), ("b", "'x"), ("", "c")]);
        assert_eq!(
            values(&parse("application/json", br#"{"q":{"id":"1 \u0055NION"},"n":3,"l":["x"]}"#)),
            [("l", "x"), ("id", "1 UNION")]
        );
        let mp = b"--XX\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\nhello\r\n--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n\xff\xd8\r\n--XX--\r\n";
        let b = parse("multipart/form-data; boundary=XX", mp);
        assert_eq!(values(&b), [("t", "hello"), ("f", "a.jpg")]);
        assert_eq!(b.files, [("a.jpg".to_string(), vec![0xff, 0xd8])]);
        assert_eq!(values(&parse("text/xml", b"<a>b</a>")), [("", "<a>b</a>")]);
    }

    #[test]
    fn a_body_that_lies_about_its_type_is_still_read() {
        assert_eq!(values(&parse(FORM, br#" {"id":"x"}"#)), [("id", "x")]);
        assert_eq!(values(&parse("multipart/form-data", b"a=1")), [("", "a=1")]);
        assert_eq!(values(&parse("multipart/form-data; boundary=Z", b"a=1")), [("", "a=1")]);
        let cut = parse("multipart/form-data; boundary=X", b"--X\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nevil");
        assert_eq!(values(&cut), [("q", "evil")]);
        let nested = parse(FORM, b"data=%7B%22id%22%3A%22%5Cu0055NION%22%7D");
        assert!(values(&nested).contains(&("id", "UNION")));
    }

    #[test]
    fn filename_is_not_taken_for_name() {
        let h = "Content-Disposition: form-data; filename=\"x.php\"; name=\"f\"";
        assert_eq!(header_param(h, "name").as_deref(), Some("f"));
        assert_eq!(header_param(h, "filename").as_deref(), Some("x.php"));
    }

    #[test]
    fn query_round_trips() {
        for v in ["100% 'a' + b & c", "x\u{0}\n\\x41?#", "zażółć"] {
            let f = Field { name: "n".into(), value: v.into() };
            assert_eq!(values(&parse(FORM, f.query().as_bytes())), [("n", v)]);
        }
    }

    #[test]
    fn many_fields_are_folded_not_dropped() {
        let mut b = "a=1&".repeat(MAX_FIELDS * 2);
        b.push_str("last=needle");
        let p = parse(FORM, b.as_bytes());
        assert_eq!(p.fields.len(), MAX_FIELDS);
        assert!(p.query().contains("needle"));
    }

    #[test]
    fn hidden_rest_route() {
        for b in [&b"rest_route=/batch/v1"[..], b"rest.route=%2Fwp%2Fv2%2Fusers", b"x=1&rest%5Froute=/x", br#"{"rest_route":"/batch/v1"}"#] {
            assert!(rule(FORM, "/", b).is_some(), "{}", String::from_utf8_lossy(b));
        }
        assert!(rule(FORM, "/", b"route=/batch/v1&rest_route=").is_none());
    }

    #[test]
    fn php_in_fields_and_files() {
        assert!(rule(FORM, "/", b"c=%3C%3Fphp+%40eval(%24_POST[1])%3B").is_some());
        assert!(rule(FORM, "/", b"c=%3C%3F%3Dsystem(%27id%27)%3F%3E").is_some());
        assert!(rule(FORM, "/", b"c=how+does+eval(x)+work+in+%3C%3Fxml+version").is_none());
        let up = |name: &str, content: &str| {
            let b = format!("--X\r\nContent-Disposition: form-data; name=\"f\"; filename=\"{name}\"\r\n\r\n{content}\r\n--X--\r\n");
            rule("multipart/form-data; boundary=X", "/upload", b.as_bytes())
        };
        for n in ["s.php", "s.PHP7", "a.jpg.phtml", "s.php.", "s.phar"] {
            assert!(up(n, "x").is_some(), "{n}");
        }
        assert!(up("a.jpg", "GIF89a<?php system($_GET['c']);").is_some());
        for n in ["photo.jpg", "php", "about.php.jpg", "notes.phpx1", "raport.pdf"] {
            assert!(up(n, "\u{1}\u{2}<?=zz").is_none(), "{n}");
        }
    }

    #[test]
    fn multicall_only_when_it_bundles_many_calls() {
        let call = "<member><name>methodName</name><value>wp.getUsersBlogs</value></member>";
        let doc = |n| format!("<methodCall><methodName>system.multicall</methodName>{}</methodCall>", call.repeat(n));
        assert!(rule("text/xml", "/xmlrpc.php", doc(200).as_bytes()).is_some());
        assert!(rule("text/xml", "/xmlrpc.php", doc(1).as_bytes()).is_none());
        assert!(rule("text/xml", "/other", doc(200).as_bytes()).is_none());
    }

    /// Every slicing of a body has to show what the body holds.
    #[test]
    fn a_stream_finds_what_lies_anywhere() {
        let needle = "1 UNION ALL SELECT 1,2,3";
        let enc = "1+UNION+ALL+SELECT+1%2C2%2C3";
        let esc = "1 \\u0055NION ALL SELECT 1,2,3";
        for at in [10, OVERLAP + 1, Stream::STEP - 12, SLICE - 9] {
            let pad = "x".repeat(at);
            let end = "y".repeat(2 * OVERLAP);
            let bodies = [
                (FORM, format!("p={pad}&id={enc}&z={end}"), Some("id")),
                (FORM, format!("id={pad}{enc}{end}"), Some("id")),
                ("multipart/form-data; boundary=BB", format!("--BB\r\nContent-Disposition: form-data; name=\"p\"\r\n\r\n{pad}\r\n--BB\r\nContent-Disposition: form-data; name=\"id\"\r\n\r\n{needle}\r\n--BB\r\nContent-Disposition: form-data; name=\"z\"\r\n\r\n{end}\r\n--BB--"), Some("id")),
                ("application/json", format!("{{\"p\":\"{pad}\",\"id\":\"{esc}\",\"z\":\"{end}\"}}"), None),
            ];
            for (ct, body, name) in bodies {
                for step in [Stream::STEP, 300_007] {
                    let mut s = Stream::new(ct, body.as_bytes());
                    let mut found = false;
                    let mut pieces = body.as_bytes().chunks(step).peekable();
                    while let Some(p) = pieces.next() {
                        let b = s.feed(p, pieces.peek().is_none());
                        assert!(s.carry.len() <= OVERLAP);
                        found |= b.fields.iter().any(|f| f.value.contains(needle) && name.is_none_or(|n| n == f.name));
                    }
                    assert!(found, "{ct} at {at} step {step} name {name:?}");
                }
            }
        }
    }

    #[test]
    fn a_stream_finds_code_deep_in_a_file() {
        let mut body = b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.jpg\"\r\n\r\n".to_vec();
        body.extend(vec![0xAAu8; 3 * SLICE - 20]);
        body.extend(b"<?php @eval($_POST[1]);");
        body.extend(vec![0xAAu8; SLICE]);
        body.extend(b"\r\n--B--\r\n");
        let mut s = Stream::new("multipart/form-data; boundary=B", &body);
        let hits = body.chunks(Stream::STEP).filter(|p| own_rule("/", &s.feed(p, false)).is_some()).count();
        assert!(hits >= 1);
    }

    #[test]
    fn json_escapes() {
        assert_eq!(json_unescape(r#"a\u0055\"\/\\ \uZZ \u12"#), "aU\"/\\ \\uZZ \\u12");
    }
}
