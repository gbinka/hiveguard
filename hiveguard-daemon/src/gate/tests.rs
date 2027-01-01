use super::*;
use hiveguard_core::whitelist::WhitelistManager;
use tokio::io::AsyncReadExt;
// Link the plugins into this test binary (`plugin_links.rs` belongs to the daemon's).
use {
    hiveguard_plugin_detector_path_probe as _, hiveguard_plugin_detector_scanner_fingerprint as _,
    hiveguard_plugin_detector_sqli as _, hiveguard_plugin_detector_ssh_bruteforce as _,
    hiveguard_plugin_detector_traversal_lfi as _,
};

fn config(yaml: &str) -> GateConfig {
    let full = format!("node:\n  name: t\n  data_dir: /tmp\ngate:\n{yaml}");
    let c: HiveGuardConfig = serde_yaml::from_str(&full).unwrap();
    c.validate().unwrap();
    c.gate
}

/// Real plugins, as the daemon loads them.
async fn detectors() -> Vec<Box<dyn DetectorPlugin>> {
    let loader = Loader::new(
        Arc::new(hiveguard_plugin_api::secrets::SecretResolver::new()),
        std::env::temp_dir(),
        Arc::new(Default::default()),
        CancellationToken::new(),
    );
    let yaml = "node:\n  name: t\n  data_dir: /tmp\ngate:\n  mode: block\nplugins:\n\
        - id: detector.path_probe\n  config:\n    paths: [\"/.env\"]\n    payload_wave: {flag_file: /nonexistent/never}\n\
        - id: detector.scanner_fingerprint\n- id: detector.sqli\n- id: detector.traversal_lfi\n- id: detector.ssh_bruteforce\n";
    let c: HiveGuardConfig = serde_yaml::from_str(yaml).unwrap();
    let g = Gate::prepare(&c, &loader).await.expect("gate on");
    assert_eq!(g.judge.detectors.len(), 4, "only gate detectors, only those configured");
    g.judge.detectors
}

struct Running {
    socket: std::path::PathBuf,
    events: mpsc::Receiver<NormalizedEvent>,
    relay: GateRelay,
    metrics: SharedMetrics,
    stop: CancellationToken,
    _dir: tempfile::TempDir,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

async fn start(yaml: &str) -> Running {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(yaml);
    cfg.socket = dir.path().join("g.sock");
    let wl = SharedWhitelist::new();
    let mut m = WhitelistManager::new();
    m.add("100.64.9.9/32".parse().unwrap());
    wl.publish(&m);
    let gate = Gate::with_detectors(cfg.clone(), detectors().await, wl);
    let relay = gate.relay();
    let (tx, events) = mpsc::channel(16);
    let (metrics, stop) = (crate::metrics::create_metrics(), CancellationToken::new());
    gate.spawn(tx, metrics.clone(), stop.clone()).unwrap();
    Running { socket: cfg.socket, events, relay, metrics, stop, _dir: dir }
}

struct Q<'a> {
    ip: &'a str,
    uri: &'a str,
    ua: &'a str,
    body: Option<(&'a str, &'a [u8])>,
}

const Q0: Q = Q { ip: "100.64.1.1", uri: "/", ua: "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0", body: None };

async fn ask(r: &Running, q: Q<'_>) -> String {
    let mut s = UnixStream::connect(&r.socket).await.unwrap();
    let (end, ct, body) = match q.body {
        Some((ct, b)) => ("/body", ct, b),
        None => ("/url", "", &b""[..]),
    };
    let head = format!(
        "POST {end} HTTP/1.1\r\nX-HG-IP: {}\r\nX-HG-Method: POST\r\nX-HG-URI: {}\r\nX-HG-Host: a.example\r\nUser-Agent: {}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n",
        q.ip, q.uri, q.ua, body.len()
    );
    s.write_all(head.as_bytes()).await.unwrap();
    s.write_all(body).await.unwrap();
    let mut buf = vec![0; 1000];
    let n = s.read(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

/// The gate answers first and counts later: wait for the count.
async fn counted(r: &Running, line: &str) {
    for _ in 0..200 {
        if r.metrics.render().contains(line) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("no `{line}` in\n{}", r.metrics.render());
}

fn refused(answer: &str) -> bool {
    assert!(
        answer.starts_with("HTTP/1.1 403") || answer.starts_with("HTTP/1.1 204") || answer.contains("X-Accel-Redirect: @hg_app"),
        "{answer}"
    );
    answer.starts_with("HTTP/1.1 403")
}

const FORM: &str = "application/x-www-form-urlencoded";
const SQLI: &[u8] = b"name=Jan&id=1%27+UNION+ALL+SELECT+1%2Cuser_pass+FROM+wp_users--+-&pass=tajne-haslo";

#[tokio::test]
async fn url_verdicts() {
    let r = start("  mode: block\n").await;
    for uri in ["/.env", "/?id=1%20UNION%20ALL%20SELECT%201,2,3--", "/?f=../../../../etc/passwd"] {
        assert!(refused(&ask(&r, Q { uri, ..Q0 }).await), "{uri}");
        assert!(!refused(&ask(&r, Q { uri, ip: "100.64.9.9", ..Q0 }).await), "whitelisted: {uri}");
    }
    assert!(refused(&ask(&r, Q { ua: "sqlmap/1.8\x01", ..Q0 }).await));
    for uri in ["/", "/kontakt?a=b", "/szukaj?q=select+committee+union", "/index.php?p=3"] {
        assert!(!refused(&ask(&r, Q { uri, ..Q0 }).await), "{uri}");
    }
    assert!(!refused(&ask(&r, Q { ip: "nonsense", uri: "/.env", ..Q0 }).await));
    counted(&r, r#"hiveguard_gate_requests_total{stage="url",verdict="blocked"} 4"#).await;
}

#[tokio::test]
async fn observing_lets_everything_through_and_counts() {
    let r = start("  mode: observe\n  body: {mode: observe}\n").await;
    assert!(!refused(&ask(&r, Q { uri: "/.env", ..Q0 }).await));
    assert!(!refused(&ask(&r, Q { body: Some((FORM, SQLI)), ..Q0 }).await));
    counted(&r, r#"{stage="url",verdict="would_block"} 1"#).await;
    counted(&r, r#"{stage="body",verdict="would_block"} 1"#).await;
    assert!(r.relay.0.lock().unwrap().is_empty(), "observing must not ban");
}

#[tokio::test]
async fn a_refused_body_reaches_the_pipeline_without_its_content() {
    let mut r = start("  mode: observe\n  body: {mode: block}\n").await;
    assert!(refused(&ask(&r, Q { uri: "/kontakt", body: Some((FORM, SQLI)), ..Q0 }).await));
    let wake = r.events.recv().await.unwrap();
    assert_eq!(wake.source_ip.to_string(), "100.64.1.1");
    let s = r.relay.process_multi(&wake);
    assert_eq!(s.len(), 1);
    assert_eq!((s[0].detector_name.as_str(), s[0].source_ip.to_string().as_str()), ("sqli", "100.64.1.1/32"));
    assert!(s[0].reason.contains("field 'id'"), "{}", s[0].reason);
    assert!(!s[0].reason.contains("tajne") && !s[0].reason.contains("wp_users"), "{}", s[0].reason);
    assert!(r.relay.process_multi(&wake).is_empty(), "handed over once");
}

#[tokio::test]
async fn body_formats_and_ordinary_bodies() {
    let r = start("  mode: observe\n  body: {mode: block}\n").await;
    let padded = [&b"a="[..], &vec![b'x'; 900_000], b"&", SQLI].concat();
    let bad: [(&str, &[u8]); 5] = [
        (FORM, &padded),
        ("application/json", br#"{"a":{"id":"1' \u0055NION ALL SELECT 1,2,3-- -"}}"#),
        ("multipart/form-data; boundary=X", b"--X\r\nContent-Disposition: form-data; name=\"id\"\r\n\r\n1' UNION ALL SELECT 1,2,3-- -\r\n--X--\r\n"),
        (FORM, b"file=../../../../../../etc/passwd"),
        (FORM, b"rest_route=/batch/v1"),
    ];
    for (ct, b) in bad {
        assert!(refused(&ask(&r, Q { body: Some((ct, b)), ..Q0 }).await), "{ct}");
    }
    let good: [(&str, &[u8]); 5] = [
        (FORM, "log=redaktor&pwd=P%40ss%27w0rd%23--&redirect_to=%2Fwp-admin%2F".as_bytes()),
        (FORM, "tresc=Dzie%C5%84+dobry%2C+prosz%C4%99+o+ofert%C4%99+-+Jan+O%27Brien+%2850%25+zni%C5%BCki%29".as_bytes()),
        // Only together do the two fields look like something.
        (FORM, b"a=1+union&b=select+1"),
        ("application/json", br#"{"cart":[{"sku":"A-1","qty":2}],"note":"select union delivery"}"#),
        ("", b""),
    ];
    for (ct, b) in good {
        assert!(!refused(&ask(&r, Q { body: Some((ct, b)), ..Q0 }).await), "{}", String::from_utf8_lossy(b));
    }
}

#[tokio::test]
async fn editors_are_only_observed_but_not_the_public_doors() {
    let r = start("  mode: observe\n  body: {mode: block}\n").await;
    let b = Some((FORM, SQLI));
    for uri in ["/wp-admin/post.php", "/wp-json/wp/v2/posts/5"] {
        assert!(!refused(&ask(&r, Q { uri, body: b, ..Q0 }).await), "{uri}");
    }
    for uri in ["/wp-admin/admin-ajax.php", "/wp-admin/admin-post.php?x=1", "/wp-admin/../index.php", "/index.php/wp-admin/"] {
        assert!(refused(&ask(&r, Q { uri, body: b, ..Q0 }).await), "{uri}");
    }
}

/// No size gets a body past the gate, and small ones do not wait for large.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_bodies_wait_their_turn_and_are_judged_to_the_end() {
    let r = Arc::new(start("  mode: observe\n  body: {mode: block}\n").await);
    let evil = Arc::new([&b"a="[..], &vec![b'x'; 3_000_000], b"&", SQLI].concat());
    let clean = Arc::new([&b"a="[..], &vec![b'x'; 3_000_000]].concat());
    let send = |b: &Arc<Vec<u8>>| {
        let (r, b) = (r.clone(), b.clone());
        tokio::spawn(async move { refused(&ask(&r, Q { body: Some((FORM, &b)), ..Q0 }).await) })
    };
    let large: Vec<_> = (0..4).map(|i| (i % 2 == 0, send(if i % 2 == 0 { &evil } else { &clean }))).collect();
    let mut small = 0;
    let mut slowest = Duration::ZERO;
    while !large.iter().all(|(_, h)| h.is_finished()) {
        let t = std::time::Instant::now();
        assert!(refused(&ask(&r, Q { body: Some((FORM, SQLI)), ..Q0 }).await));
        slowest = slowest.max(t.elapsed());
        small += 1;
    }
    assert!(small > 2 && slowest < Duration::from_secs(1), "{small} {slowest:?}");
    for (bad, h) in large {
        assert_eq!(h.await.unwrap(), bad);
    }
}

#[test]
fn config_is_strict() {
    let parse = |y: &str| -> Result<(), String> {
        let c: HiveGuardConfig =
            serde_yaml::from_str(&format!("node:\n  name: t\n  data_dir: /tmp\ngate:\n{y}")).map_err(|e| e.to_string())?;
        c.validate().map_err(|e| e.to_string())
    };
    assert!(parse("  mode: off\n").is_ok());
    for bad in ["  mode: enforce\n", "  mod: block\n", "  detectors: [detector.http_flood]\n", "  body: {detectors: [detector.honeypot]}\n",
        "  socket: gate.sock\n", "  workers: 0\n", "  block_score: 0\n", "  body: {max_bytes: 10}\n" /* no such limit */, "  body: {observe_paths: [wp-admin]}\n"] {
        assert!(parse(bad).is_err(), "{bad}");
    }
    let none: HiveGuardConfig = serde_yaml::from_str("node:\n  name: t\n  data_dir: /tmp\n").unwrap();
    assert_eq!(none.gate.mode, GateMode::Off);
}

#[test]
fn a_foreign_file_is_not_removed_a_stale_socket_is() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("x");
    std::fs::write(&p, "data").unwrap();
    assert!(bind(&p).is_err());
    assert_eq!(std::fs::read(&p).unwrap(), b"data");
    std::fs::remove_file(&p).unwrap();
    drop(bind(&p).unwrap());
    assert!(p.exists());
    bind(&p).unwrap();
}

#[test]
fn users_by_name_and_number() {
    let u = allowed_uids(&["root".into(), "4242".into(), "no-such-user-hg".into()]);
    assert!(u.contains(&0) && u.contains(&4242));
}
