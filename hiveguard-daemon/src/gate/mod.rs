//! Request gate: judging a request **before** the application sees it.
//!
//! The rest of HiveGuard reads access logs, so the request that gives an
//! attacker away has already been answered. With the gate nginx asks first:
//!
//! * `/url` (`auth_request`): method, URL, `User-Agent`, `Referer` → `204`
//!   pass, `403` refuse;
//! * `/body` (`proxy_pass` with the body): → `403`, or `200` with
//!   `X-Accel-Redirect: @hg_app`, on which nginx takes the request, body
//!   included, on to the application.
//!
//! The gate runs its **own** instances of the detectors, configured like those
//! under `plugins:`, on threads of its own: neither a busy pipeline nor a
//! request seen twice changes a verdict. It never bans for a URL — nginx logs
//! the refused request and the pipeline bans for it as always. A refused body
//! is not in any log, so that signal is handed to the pipeline ([`GateRelay`]).
//!
//! Whatever goes wrong here lets the request through (and is counted). See
//! `docs/REQUEST_GATE.md` for the nginx side.

mod body;
mod http;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hiveguard_cti::SharedGeoIpDb;
use hiveguard_core::config::{GateConfig, GateMode, HiveGuardConfig};
use hiveguard_core::detectors::recent_marks::RecentMarks;
use hiveguard_core::detector::Detector;
use hiveguard_core::http_path::normalize_path;
use hiveguard_core::models::{Action, DetectionSignal, EventType, NormalizedEvent};
use hiveguard_core::whitelist::SharedWhitelist;
use hiveguard_host::Loader;
use hiveguard_plugin_api::DetectorPlugin;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, Semaphore};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::metrics::{GateLabels, OperationLabels, SharedMetrics};

/// `DetectionSignal::detector_name` of the gate's own body rules.
pub const DETECTOR_NAME: &str = "request_gate";
/// Ban suggested for a hit of those rules (the scoring engine may change it).
const BODY_BAN: Duration = Duration::from_secs(6 * 3600);
/// Connections from nginx served at once (the default limit of open files is 1024).
const MAX_CONNECTIONS: usize = 512;
/// A body up to this size is judged at once, in a millisecond or two …
const SMALL_BODY: u64 = 100_000;
const SMALL_THREADS: usize = 2;
/// … with at most so many waiting; more are let through unjudged.
const MAX_SMALL: usize = 64;
/// Larger ones share **one** thread and take turns slice by slice: whoever
/// sends a hundred megabytes waits, others hardly notice.
const MAX_LARGE: usize = 16;
/// Longest wait of a large body for its turn. Then it is refused with `503`,
/// not let through: overload must not open the gate. Shorter than nginx's
/// `proxy_send_timeout` of `/_hg_body_large`.
const LARGE_WAIT: Duration = Duration::from_secs(15);
/// Signals waiting for the pipeline.
const MAX_RELAYED: usize = 1000;
/// A source and detector is logged once per this long.
const LOG_QUIET: Duration = Duration::from_secs(60);

const ALLOW_URL: &[u8] = b"HTTP/1.1 204 No Content\r\n\r\n";
const ALLOW_BODY: &[u8] =
    b"HTTP/1.1 200 OK\r\nX-Accel-Redirect: @hg_app\r\nContent-Length: 0\r\n\r\n";
const REFUSE: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 10\r\n\r\nForbidden\n";

const BUSY: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 30\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nBusy\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    /// A hit where hits are only observed.
    WouldBlock,
    Block,
    /// Not judged (overload, internal error): let through.
    Skipped,
    /// A large body whose turn did not come: to be sent again later.
    Busy,
}

impl Verdict {
    fn label(self) -> &'static str {
        match self {
            Verdict::Allow => "allow",
            Verdict::WouldBlock => "would_block",
            Verdict::Block => "blocked",
            Verdict::Skipped => "skipped",
            Verdict::Busy => "busy",
        }
    }
}

type Relayed = Arc<Mutex<VecDeque<DetectionSignal>>>;

/// Stands among the pipeline's detectors and hands it the signals of refused
/// bodies, whatever event comes by (the gate sends an empty one to be quick).
pub struct GateRelay(Relayed);

impl Detector for GateRelay {
    fn name(&self) -> &str {
        DETECTOR_NAME
    }

    fn process(&self, _: &NormalizedEvent) -> Option<DetectionSignal> {
        None
    }

    fn process_multi(&self, _: &NormalizedEvent) -> Vec<DetectionSignal> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).drain(..).collect()
    }
}

/// One question from nginx, without the body.
struct Asked {
    ip: IpAddr,
    method: String,
    uri: String,
    vhost: String,
    user_agent: String,
    referer: String,
}

impl Asked {
    fn from(req: &http::Request) -> Option<Self> {
        let ip = hiveguard_core::ip::canonical_ip(req.header("x-hg-ip").parse().ok()?);
        let get = |n: &str| req.header(n).to_string();
        Some(Self {
            ip,
            method: get("x-hg-method"),
            uri: get("x-hg-uri"),
            vhost: get("x-hg-host"),
            user_agent: get("user-agent"),
            referer: get("referer"),
        })
    }

    /// As the nginx log parser would have made it, except for the status.
    fn event(&self, target: &str, headers: bool) -> NormalizedEvent {
        let mut metadata = HashMap::with_capacity(8);
        let mut put = |k: &str, v: &str| {
            metadata.insert(k.to_string(), v.to_string());
        };
        put("method", &self.method);
        put("path", target);
        put("vhost", &self.vhost);
        if headers {
            put("user_agent", &self.user_agent);
            put("referer", &self.referer);
        }
        NormalizedEvent {
            timestamp: chrono::Utc::now(),
            source_ip: self.ip,
            event_type: EventType::HttpRequest,
            source_name: "gate".into(),
            raw_line: String::new(),
            metadata,
        }
    }
}

struct Judge {
    cfg: GateConfig,
    detectors: Vec<Box<dyn DetectorPlugin>>,
    whitelist: SharedWhitelist,
    trusted_asns: Option<(SharedGeoIpDb, HashSet<u32>)>,
    logged: RecentMarks,
}

impl Judge {
    fn exempt(&self, ip: IpAddr) -> bool {
        self.whitelist.contains(&ip)
            || self.trusted_asns.as_ref().is_some_and(|(db, trusted)| {
                let guard = db.load();
                (**guard).as_ref().and_then(|db| db.lookup(ip).asn).is_some_and(|a| trusted.contains(&a))
            })
    }

    /// The first full hit of the detectors (`only` = these plugin ids).
    fn hit(&self, event: &NormalizedEvent, only: Option<&[String]>) -> Option<DetectionSignal> {
        self.detectors
            .iter()
            .filter(|d| only.is_none_or(|ids| ids.iter().any(|i| i == d.manifest().id)))
            .filter_map(|d| d.process(event))
            .find(|s| f32::from(s.severity) * s.confidence >= self.cfg.block_score)
    }

    fn url(&self, a: &Asked) -> Option<DetectionSignal> {
        self.hit(&a.event(&a.uri, true), None)
    }

    fn body(&self, a: &Asked, parsed: &body::Body) -> Option<DetectionSignal> {
        let path = normalize_path(&a.uri);
        if let Some((what, field)) = body::own_rule(&path, parsed) {
            return Some(DetectionSignal {
                source_ip: a.ip.into(),
                severity: 200,
                confidence: 1.0,
                reason: format!("Request body: {what} (POST field '{field}')"),
                evidence_hash: [0; 32],
                suggested_action: Action::Ban(BODY_BAN),
                detector_name: DETECTOR_NAME.into(),
                timestamp: chrono::Utc::now(),
            });
        }
        // One pass over everything, then field by field: a phrase that only
        // exists across two fields is nobody's payload.
        let ids = Some(&self.cfg.body.detectors[..]);
        let target = |q: &str| a.event(&format!("{}?{q}", path.replace(['?', '#'], "_")), false);
        self.hit(&target(&parsed.query()), ids)?;
        parsed.fields.iter().find_map(|f| {
            let mut s = self.hit(&target(&f.query()), ids)?;
            s.reason = format!("{} [request body, field '{}']", s.reason, f.label());
            Some(s)
        })
    }

    fn body_mode(&self, a: &Asked) -> GateMode {
        let path = normalize_path(&a.uri);
        // The two doors of /wp-admin/ that are open to anonymous visitors.
        let public = path.ends_with("/admin-ajax.php") || path.ends_with("/admin-post.php");
        match self.cfg.body.mode {
            GateMode::Block
                if !public && self.cfg.body.observe_paths.iter().any(|p| path.starts_with(p.as_str())) =>
            {
                GateMode::Observe
            }
            m => m,
        }
    }

    fn verdict(&self, stage: &str, mode: GateMode, a: &Asked, hit: Option<&DetectionSignal>) -> Verdict {
        let Some(s) = hit else { return Verdict::Allow };
        let verdict = if mode == GateMode::Block { Verdict::Block } else { Verdict::WouldBlock };
        let mark = text_hash(&format!("{stage}{}", s.detector_name));
        if self.logged.first(a.ip.into(), mark, s.timestamp) {
            // No query and no body: they may hold what is nobody's business.
            let path: String = normalize_path(&a.uri).chars().take(120).collect();
            info!(
                stage, verdict = verdict.label(), ip = %a.ip, method = ?a.method, vhost = ?a.vhost,
                path = ?path, detector = %s.detector_name, reason = %s.reason, "Request gate hit"
            );
        }
        verdict
    }
}

fn text_hash(text: &str) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut h = DefaultHasher::new();
    text.hash(&mut h);
    h.finish()
}

/// A configured gate, not yet listening.
pub struct Gate {
    judge: Judge,
    relayed: Relayed,
}

impl Gate {
    /// `None` when the gate is off or cannot work; the daemon goes on either
    /// way. `loader` makes the gate's own detector instances.
    pub async fn prepare(config: &HiveGuardConfig, loader: &Loader) -> Option<Self> {
        let cfg = config.gate.clone();
        if cfg.mode == GateMode::Off {
            return None;
        }
        let mut lean = crate::plugin_bridge::to_loader_config(config);
        lean.plugins.retain(|p| cfg.detectors.contains(&p.id));
        for p in &mut lean.plugins {
            // The pipeline's instance owns the flag file of this one.
            if let Some(o) = p.config.as_object_mut() {
                o.remove("payload_wave");
            }
        }
        let detectors = match loader.load_categorized(&lean).await {
            Ok(l) => l.detectors,
            Err(e) => {
                error!("Request gate disabled: {e}");
                return None;
            }
        };
        if detectors.is_empty() {
            warn!("Request gate disabled: none of gate.detectors is configured under `plugins:`");
            return None;
        }
        Some(Self::with_detectors(cfg, detectors, SharedWhitelist::global().clone()))
    }

    pub fn with_detectors(
        cfg: GateConfig,
        detectors: Vec<Box<dyn DetectorPlugin>>,
        whitelist: SharedWhitelist,
    ) -> Self {
        Self {
            judge: Judge {
                cfg,
                detectors,
                whitelist,
                trusted_asns: None,
                logged: RecentMarks::new(LOG_QUIET, 10_000),
            },
            relayed: Relayed::default(),
        }
    }

    /// Addresses of these networks are never judged, as in the pipeline.
    pub fn with_trusted_asns(mut self, db: SharedGeoIpDb, asns: impl IntoIterator<Item = u32>) -> Self {
        let asns: HashSet<u32> = asns.into_iter().collect();
        self.judge.trusted_asns = (!asns.is_empty()).then_some((db, asns));
        self
    }

    /// To be added to the pipeline's detectors.
    pub fn relay(&self) -> GateRelay {
        GateRelay(self.relayed.clone())
    }

    /// Serve on threads of its own until `shutdown`.
    pub fn spawn(
        self,
        events: mpsc::Sender<NormalizedEvent>,
        metrics: SharedMetrics,
        shutdown: CancellationToken,
    ) -> std::io::Result<()> {
        let cfg = &self.judge.cfg;
        let listener = bind(&cfg.socket)?;
        let allowed = allowed_uids(&cfg.allowed_users);
        info!(
            socket = %cfg.socket.display(), mode = ?cfg.mode, body = ?cfg.body.mode,
            detectors = ?self.judge.detectors.iter().map(|d| d.manifest().id).collect::<Vec<_>>(),
            uids = ?allowed, "Request gate listening"
        );
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(cfg.workers)
            .max_blocking_threads(SMALL_THREADS + 1)
            .thread_name("hg-gate")
            .enable_all()
            .build()?;
        let server = Arc::new(Server {
            judge: self.judge,
            relayed: self.relayed,
            events,
            metrics,
            small: Arc::new(Semaphore::new(MAX_SMALL)),
            large: Semaphore::new(MAX_LARGE),
            large_turn: Arc::new(Semaphore::new(1)),
        });
        std::thread::Builder::new().name("hg-gate-main".into()).spawn(move || {
            runtime.block_on(async {
                tokio::select! {
                    _ = shutdown.cancelled() => {}
                    _ = server.serve(listener, allowed) => {}
                }
            });
            runtime.shutdown_timeout(Duration::from_secs(1));
        })?;
        Ok(())
    }
}

/// Bind outside any runtime. Everybody may connect: who is served is decided
/// by the peer's uid, because the daemon has no right to give the socket to
/// nginx's group.
fn bind(path: &std::path::Path) -> std::io::Result<std::os::unix::net::UnixListener> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => std::fs::remove_file(path)?,
        Ok(_) => return Err(std::io::Error::other(format!("{} exists and is not a socket", path.display()))),
        Err(_) => {}
    }
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    listener.set_nonblocking(true)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}

/// Uids of `users`, plus root and our own.
fn allowed_uids(users: &[String]) -> HashSet<u32> {
    use std::os::unix::fs::MetadataExt;
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let mut uids: HashSet<u32> = users
        .iter()
        .filter_map(|u| {
            u.parse().ok().or_else(|| {
                passwd.lines().find_map(|l| {
                    let mut f = l.split(':');
                    (f.next() == Some(u)).then(|| f.nth(1)?.parse().ok()).flatten()
                })
            })
        })
        .collect();
    if uids.is_empty() {
        warn!(?users, "Request gate: no user of gate.allowed_users exists here, nginx will be refused");
    }
    uids.insert(0);
    uids.extend(std::fs::metadata("/proc/self").map(|m| m.uid()));
    uids
}

struct Server {
    judge: Judge,
    relayed: Relayed,
    events: mpsc::Sender<NormalizedEvent>,
    metrics: SharedMetrics,
    small: Arc<Semaphore>,
    /// Large bodies being read …
    large: Semaphore,
    /// … and whose slice is judged; served in the order of asking.
    large_turn: Arc<Semaphore>,
}

impl Server {
    async fn serve(self: Arc<Self>, listener: std::os::unix::net::UnixListener, allowed: HashSet<u32>) {
        let listener = match UnixListener::from_std(listener) {
            Ok(l) => l,
            Err(e) => return error!("Request gate stopped: {e}"),
        };
        let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        loop {
            let Ok(permit) = connections.clone().acquire_owned().await else { return };
            let stream = match listener.accept().await {
                Ok((s, _)) => s,
                Err(e) => {
                    warn!("Request gate accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            match stream.peer_cred() {
                Ok(c) if allowed.contains(&c.uid()) => {}
                other => {
                    warn!(uid = ?other.map(|c| c.uid()).ok(), "Request gate: caller not in gate.allowed_users");
                    continue;
                }
            }
            let server = self.clone();
            tokio::spawn(async move {
                if let Err(e) = server.connection(stream).await {
                    debug!("Request gate connection: {e}");
                }
                drop(permit);
            });
        }
    }

    async fn connection(self: Arc<Self>, stream: UnixStream) -> std::io::Result<()> {
        let (r, mut w) = stream.into_split();
        let mut r = BufReader::with_capacity(16 * 1024, r);
        while let Some(mut req) = http::read_head(&mut r).await? {
            let started = std::time::Instant::now();
            let is_body = req.endpoint == "/body";
            let stage = if is_body { "body" } else { "url" };
            let verdict = if is_body {
                self.judge_body(&mut req, &mut r).await?
            } else {
                catch_unwind(AssertUnwindSafe(|| self.judge_url(&req))).unwrap_or(Verdict::Skipped)
            };
            req.drain(&mut r).await?;
            // Answer first, count later.
            w.write_all(match (verdict, is_body) {
                (Verdict::Block, _) => REFUSE,
                (Verdict::Busy, _) => BUSY,
                (_, true) => ALLOW_BODY,
                (_, false) => ALLOW_URL,
            })
            .await?;
            self.metrics
                .gate_duration_seconds
                .get_or_create(&OperationLabels { operation: stage.into() })
                .observe(started.elapsed().as_secs_f64());
            self.metrics
                .gate_requests_total
                .get_or_create(&GateLabels { stage: stage.into(), verdict: verdict.label().into() })
                .inc();
        }
        Ok(())
    }

    fn judge_url(&self, req: &http::Request) -> Verdict {
        let Some(a) = Asked::from(req) else { return Verdict::Skipped };
        if self.judge.exempt(a.ip) {
            return Verdict::Allow;
        }
        let hit = self.judge.url(&a);
        self.judge.verdict("url", self.judge.cfg.mode, &a, hit.as_ref())
    }

    async fn judge_body<R: tokio::io::AsyncBufRead + Unpin>(
        self: &Arc<Self>,
        req: &mut http::Request,
        r: &mut R,
    ) -> std::io::Result<Verdict> {
        if self.judge.cfg.body.mode == GateMode::Off {
            return Ok(Verdict::Allow);
        }
        let Some(a) = Asked::from(req).map(Arc::new) else { return Ok(Verdict::Skipped) };
        if self.judge.exempt(a.ip) {
            return Ok(Verdict::Allow);
        }
        let content_type = req.header("content-type").to_string();
        if req.body_left() <= SMALL_BODY {
            let mut raw = Vec::new();
            req.read_body(r, SMALL_BODY as usize, &mut raw).await?;
            let Ok(permit) = self.small.clone().try_acquire_owned() else {
                return Ok(Verdict::Skipped);
            };
            return Ok(self
                .judge_piece(&a, permit, move || (body::parse(&content_type, &raw), ()))
                .await
                .map_or(Verdict::Skipped, |(v, ())| v));
        }
        let mode = self.judge.body_mode(&a);
        let busy = if mode == GateMode::Block { Verdict::Busy } else { Verdict::Skipped };
        let Ok(Ok(_reading)) = tokio::time::timeout(LARGE_WAIT, self.large.acquire()).await else {
            return Ok(busy);
        };
        let whole = req.body_left() <= body::SLICE as u64;
        let mut stream: Option<body::Stream> = None;
        while req.body_left() > 0 {
            let mut raw = Vec::new();
            req.read_body(r, if whole { body::SLICE } else { body::Stream::STEP }, &mut raw).await?;
            let last = req.body_left() == 0;
            let turn = tokio::time::timeout(LARGE_WAIT, self.large_turn.clone().acquire_owned());
            let Ok(Ok(permit)) = turn.await else { return Ok(busy) };
            let (ct, state) = (content_type.clone(), stream.take());
            let judged = self
                .judge_piece(&a, permit, move || {
                    if whole {
                        return (body::parse(&ct, &raw), None);
                    }
                    let mut s = state.unwrap_or_else(|| body::Stream::new(&ct, &raw));
                    let piece = s.feed(&raw, last);
                    (piece, Some(s))
                })
                .await;
            match judged {
                Some((Verdict::Allow, s)) => stream = s,
                Some((v, _)) => return Ok(v),
                None => return Ok(Verdict::Skipped),
            }
        }
        Ok(Verdict::Allow)
    }

    /// Parse and judge on a thread for that; `None` when it panicked.
    async fn judge_piece<T: Send + 'static>(
        self: &Arc<Self>,
        a: &Arc<Asked>,
        permit: tokio::sync::OwnedSemaphorePermit,
        parse: impl FnOnce() -> (body::Body, T) + Send + 'static,
    ) -> Option<(Verdict, T)> {
        let (server, a) = (self.clone(), a.clone());
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let (parsed, state) = parse();
            let hit = server.judge.body(&a, &parsed);
            let mode = server.judge.body_mode(&a);
            let verdict = server.judge.verdict("body", mode, &a, hit.as_ref());
            if let (Verdict::Block, Some(signal)) = (verdict, hit) {
                server.relay(&a, signal);
            }
            (verdict, state)
        })
        .await
        .ok()
    }

    fn relay(&self, a: &Asked, signal: DetectionSignal) {
        {
            let mut q = self.relayed.lock().unwrap_or_else(|e| e.into_inner());
            if q.len() >= MAX_RELAYED {
                return;
            }
            q.push_back(signal);
        }
        // Only wakes the pipeline: no detector reads this type.
        let mut wake = a.event("", false);
        wake.event_type = EventType::Custom(DETECTOR_NAME.into());
        wake.metadata.clear();
        let _ = self.events.try_send(wake);
    }
}

#[cfg(all(test, feature = "distribution-standard"))]
mod tests;
