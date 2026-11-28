use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::Mutex;
use tracing::{error, info, warn};

use hiveguard_core::api::{check_mutation_prefix, ApiRequest, ApiResponse, BanInfo, ExportFormat};
use hiveguard_core::ban_store::BanStore;
use hiveguard_core::config::parse_duration_string;
use hiveguard_core::models::{BanRecord, BanSource};
use hiveguard_core::persistence::StateManager;
use hiveguard_enforce::Enforcer;

/// Upper bound for one request line. Every `ApiRequest` is a few hundred
/// bytes; the cap only stops a client from growing the line buffer forever.
const MAX_REQUEST_BYTES: u64 = 64 * 1024;
/// A client that does not finish its request line in this time is dropped,
/// so idle connections cannot pile up tasks.
const REQUEST_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Read one `\n`-terminated request line of at most `max` bytes within
/// `timeout`. `Ok(None)` = the client closed without sending anything.
async fn read_request_line<R>(
    reader: R,
    max: u64,
    timeout: std::time::Duration,
) -> Result<Option<String>, String>
where
    R: tokio::io::AsyncRead + Unpin,
{
    // `take(max + 1)` lets an over-long line be told apart from one of exactly `max` bytes.
    let mut limited = BufReader::new(reader.take(max + 1));
    let mut buf = Vec::new();
    let n = match tokio::time::timeout(timeout, limited.read_until(b'\n', &mut buf)).await {
        Err(_) => return Err(format!("request not received within {}s", timeout.as_secs())),
        Ok(Err(e)) => return Err(format!("failed to read request: {e}")),
        Ok(Ok(n)) => n,
    };
    if n == 0 {
        return Ok(None);
    }
    if buf.len() as u64 > max {
        return Err(format!("request exceeds {max} bytes"));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| "request is not valid UTF-8".to_string())
}

/// Hook invoked with a freshly-issued manual ban so it can be replicated to
/// cluster peers (wired to `ClusterHandle::announce_local_ban` in `main.rs`;
/// `None` in non-cluster builds).
pub type BanHook = Arc<dyn Fn(&BanRecord) + Send + Sync>;

/// Unix socket server handling CLI commands.
pub struct SocketServer {
    socket_path: PathBuf,
    state: Arc<Mutex<StateManager>>,
    start_time: Instant,
    enforcer: Option<Arc<Mutex<Box<dyn Enforcer>>>>,
    on_ban: Option<BanHook>,
}

impl SocketServer {
    pub fn new(socket_path: PathBuf, state: Arc<Mutex<StateManager>>) -> Self {
        Self {
            socket_path,
            state,
            start_time: Instant::now(),
            enforcer: None,
            on_ban: None,
        }
    }

    /// Apply manual bans/unbans to the firewall enforcer so they take effect
    /// immediately (previously manual bans only reached nftables at next restart).
    pub fn with_enforcer(mut self, enforcer: Arc<Mutex<Box<dyn Enforcer>>>) -> Self {
        self.enforcer = Some(enforcer);
        self
    }

    /// Replicate manual bans to cluster peers (live propagation).
    pub fn with_ban_hook(mut self, hook: BanHook) -> Self {
        self.on_ban = Some(hook);
        self
    }

    /// Start listening on the Unix socket. Runs until the shutdown signal fires.
    pub async fn run(&self, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        // Ensure parent directory exists
        if let Some(parent) = self.socket_path.parent() {
            if !parent.exists() {
                if let Err(e) = std::fs::create_dir_all(parent) {
                    error!("Failed to create socket directory {:?}: {}", parent, e);
                    return;
                }
            }
        }

        // Remove stale socket file
        if self.socket_path.exists() {
            let _ = std::fs::remove_file(&self.socket_path);
        }

        let listener = match UnixListener::bind(&self.socket_path) {
            Ok(l) => l,
            Err(e) => {
                error!("Failed to bind Unix socket {:?}: {}", self.socket_path, e);
                return;
            }
        };

        // Set restrictive permissions on socket file (F-14: owner + group only)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = std::fs::set_permissions(
                &self.socket_path,
                std::fs::Permissions::from_mode(0o660),
            ) {
                warn!("Failed to set socket permissions: {}", e);
            }
        }

        info!("Socket server listening on {:?}", self.socket_path);

        loop {
            tokio::select! {
                accept_result = listener.accept() => {
                    match accept_result {
                        Ok((stream, _addr)) => {
                            let state = Arc::clone(&self.state);
                            let start_time = self.start_time;
                            let enforcer = self.enforcer.clone();
                            let on_ban = self.on_ban.clone();
                            tokio::spawn(async move {
                                Self::handle_connection(stream, state, start_time, enforcer, on_ban)
                                    .await;
                            });
                        }
                        Err(e) => {
                            warn!("Failed to accept connection: {}", e);
                        }
                    }
                }
                _ = shutdown.changed() => {
                    info!("Socket server shutting down");
                    break;
                }
            }
        }

        // Cleanup socket file
        let _ = std::fs::remove_file(&self.socket_path);
    }

    async fn handle_connection(
        stream: tokio::net::UnixStream,
        state: Arc<Mutex<StateManager>>,
        start_time: Instant,
        enforcer: Option<Arc<Mutex<Box<dyn Enforcer>>>>,
        on_ban: Option<BanHook>,
    ) {
        let (reader, mut writer) = stream.into_split();
        let line = match read_request_line(reader, MAX_REQUEST_BYTES, REQUEST_READ_TIMEOUT).await {
            Ok(Some(line)) => line,
            Ok(None) => return, // EOF
            Err(e) => {
                warn!("Rejected socket request: {}", e);
                let resp = ApiResponse::Error { message: e };
                let _ = Self::send_response(&mut writer, &resp).await;
                return;
            }
        };

        let request: ApiRequest = match serde_json::from_str(line.trim()) {
            Ok(r) => r,
            Err(e) => {
                let resp = ApiResponse::Error {
                    message: format!("Invalid request: {}", e),
                };
                let _ = Self::send_response(&mut writer, &resp).await;
                return;
            }
        };

        let response =
            Self::process_request(request, &state, start_time, &enforcer, &on_ban).await;
        let _ = Self::send_response(&mut writer, &response).await;
    }

    async fn send_response(
        writer: &mut tokio::net::unix::OwnedWriteHalf,
        response: &ApiResponse,
    ) -> std::io::Result<()> {
        let mut json = match serde_json::to_string(response) {
            Ok(j) => j,
            Err(e) => format!("{{\"error\":\"serialization failed: {}\"}}", e),
        };
        json.push('\n');
        writer.write_all(json.as_bytes()).await?;
        writer.flush().await?;
        Ok(())
    }

    /// Process one request and write an audit record for every mutation
    /// (`target: "hiveguard::audit"`, `source=socket`, `token=unix-socket`:
    /// access is governed by the socket's file permissions, 0660).
    async fn process_request(
        request: ApiRequest,
        state: &Arc<Mutex<StateManager>>,
        start_time: Instant,
        enforcer: &Option<Arc<Mutex<Box<dyn Enforcer>>>>,
        on_ban: &Option<BanHook>,
    ) -> ApiResponse {
        let audit_op = match &request {
            ApiRequest::Ban { target, duration, .. } => {
                Some(("ban", target.clone(), duration.clone().unwrap_or_else(|| "24h".into())))
            }
            ApiRequest::Unban { target } => Some(("unban", target.clone(), String::new())),
            ApiRequest::WhitelistAdd { target } => Some(("whitelist_add", target.clone(), String::new())),
            ApiRequest::WhitelistRemove { target } => Some(("whitelist_remove", target.clone(), String::new())),
            _ => None,
        };
        let response = Self::process_request_inner(request, state, start_time, enforcer, on_ban).await;
        if let Some((op, subject, duration)) = audit_op {
            let (outcome, detail) = match &response {
                ApiResponse::Error { message } => ("error", message.as_str()),
                ApiResponse::Ok { message } => ("ok", message.as_str()),
                _ => ("ok", ""),
            };
            info!(
                target: "hiveguard::audit",
                op,
                subject = %subject,
                duration = %duration,
                source = "socket",
                token = "unix-socket",
                outcome,
                detail,
                "mutation"
            );
        }
        response
    }

    async fn process_request_inner(
        request: ApiRequest,
        state: &Arc<Mutex<StateManager>>,
        start_time: Instant,
        enforcer: &Option<Arc<Mutex<Box<dyn Enforcer>>>>,
        on_ban: &Option<BanHook>,
    ) -> ApiResponse {
        match request {
            ApiRequest::Status => {
                let st = state.lock().await;
                let total_bans = st.ban_store().get_all_bans().len();
                let total_whitelisted = st.whitelist().entries().len();
                ApiResponse::StatusInfo {
                    uptime_secs: start_time.elapsed().as_secs(),
                    total_bans,
                    total_whitelisted,
                    version: env!("CARGO_PKG_VERSION").to_string(),
                }
            }
            ApiRequest::Ban {
                target,
                duration,
                reason,
            } => {
                let net = match parse_target(&target) {
                    Ok(n) => n.trunc(),
                    Err(e) => {
                        return ApiResponse::Error { message: e };
                    }
                };
                if let Err(message) = check_mutation_prefix(&net, "ban") {
                    return ApiResponse::Error { message };
                }

                let ban_duration = match duration {
                    Some(ref d) => match parse_duration_string(d) {
                        Ok(hd) => hd.as_duration(),
                        Err(e) => {
                            return ApiResponse::Error {
                                message: format!("Invalid duration: {}", e),
                            };
                        }
                    },
                    None => Some(std::time::Duration::from_secs(86400)), // default 24h
                };

                let expires_at = ban_duration.and_then(|d| {
                    chrono::Duration::from_std(d)
                        .ok()
                        .map(|cd| chrono::Utc::now() + cd)
                });

                let reason_str = reason.unwrap_or_else(|| "manual admin ban".to_string());

                let record = BanRecord {
                    subject: net,
                    created_at: chrono::Utc::now(),
                    expires_at,
                    severity: 200,
                    reason: reason_str,
                    evidence_hash: [0u8; 32],
                    source: BanSource::ManualAdmin,
                    geo_info: None,
                };

                // Keep state and firewall updates serialized with reconciliation.
                let mut st = state.lock().await;
                {
                    if let Err(e) = st.add_ban(record.clone()) {
                        return ApiResponse::Error {
                            message: format!("Failed to ban: {}", e),
                        };
                    }
                }
                // 2) Replicate to cluster peers (live propagation), matching the
                //    detector-issued ban path. No-op in non-cluster builds.
                if let Some(hook) = on_ban {
                    hook(&record);
                }
                // 3) Apply to the firewall enforcer so the ban takes effect now
                //    (manual bans previously only reached nftables at next restart).
                if let Some(enf) = enforcer {
                    if let Err(e) = enf.lock().await.apply_ban(&net).await {
                        warn!(subject = %net, "manual ban: enforcer apply failed: {}", e);
                        return ApiResponse::Error { message: format!("Ban saved; firewall apply failed (pending retry): {e}") };
                    }
                }
                ApiResponse::Ok {
                    message: format!("Banned {}", net),
                }
            }
            ApiRequest::Unban { target } => {
                let net = match parse_target(&target) {
                    Ok(n) => n.trunc(),
                    Err(e) => {
                        return ApiResponse::Error { message: e };
                    }
                };

                let mut st = state.lock().await;
                let removed = {
                    match st.revoke_ban(&net) {
                        Ok(b) => b,
                        Err(e) => {
                            return ApiResponse::Error {
                                message: format!("Failed to unban: {}", e),
                            };
                        }
                    }
                };
                // Remove from the enforcer too (manual unban previously left the
                // nftables entry until next restart). Cluster peers are not
                // notified of manual unbans — no tombstone-announce hook exists.
                {
                    if let Some(enf) = enforcer {
                        if let Err(e) = enf.lock().await.remove_ban(&net).await {
                            warn!(subject = %net, "manual unban: enforcer remove failed: {}", e);
                            return ApiResponse::Error { message: format!("Unban saved; firewall removal failed (pending retry): {e}") };
                        }
                    }
                }
                if removed {
                    ApiResponse::Ok {
                        message: format!("Unbanned {}", net),
                    }
                } else {
                    ApiResponse::Ok {
                        message: format!("{} was not banned", net),
                    }
                }
            }
            ApiRequest::WhitelistAdd { target } => {
                let net = match parse_target(&target) {
                    Ok(n) => n.trunc(),
                    Err(e) => {
                        return ApiResponse::Error { message: e };
                    }
                };

                if let Err(message) = check_mutation_prefix(&net, "whitelist") {
                    return ApiResponse::Error { message };
                }

                // Adding to the whitelist must also revoke the bans it now
                // covers — both in the store and in the firewall — otherwise
                // the entry has no effect until those bans expire.
                let mut st = state.lock().await;
                let revoked = {
                    match st.add_whitelist(net) {
                        Ok(revoked) => revoked,
                        Err(e) => {
                            return ApiResponse::Error {
                                message: format!("Failed to add whitelist: {}", e),
                            };
                        }
                    }
                };
                if let Some(enf) = enforcer {
                    let now = chrono::Utc::now();
                    let desired: Vec<_> = st.ban_store().get_all_bans().into_iter()
                        .filter(|b| !st.whitelist().overlaps(&b.subject))
                        .filter(|b| b.expires_at.is_none_or(|expiry| expiry > now))
                        .map(|b| b.subject).collect();
                    if let Err(e) = enf.lock().await.sync_full(&desired).await {
                        return ApiResponse::Error { message: format!("Whitelist saved; firewall sync failed (pending retry): {e}") };
                    }
                }
                if revoked.is_empty() {
                    ApiResponse::Ok {
                        message: format!("Added {} to whitelist", net),
                    }
                } else {
                    info!(count = revoked.len(), entry = %net, "whitelist add revoked covered bans");
                    ApiResponse::Ok {
                        message: format!(
                            "Added {} to whitelist, revoked {} covered ban(s)",
                            net,
                            revoked.len()
                        ),
                    }
                }
            }
            ApiRequest::WhitelistRemove { target } => {
                let net = match parse_target(&target) {
                    Ok(n) => n.trunc(),
                    Err(e) => {
                        return ApiResponse::Error { message: e };
                    }
                };

                let mut st = state.lock().await;
                match st.remove_whitelist(&net) {
                    Ok(()) => ApiResponse::Ok {
                        message: format!("Removed {} from whitelist", net),
                    },
                    Err(e) => ApiResponse::Error {
                        message: format!("Failed to remove whitelist: {}", e),
                    },
                }
            }
            ApiRequest::ListBans { limit } => {
                let st = state.lock().await;
                let all_bans = st.ban_store().get_all_bans();
                let bans: Vec<BanInfo> = all_bans
                    .iter()
                    .take(limit.unwrap_or(usize::MAX))
                    .map(|b| ban_record_to_info(b))
                    .collect();
                ApiResponse::BanList { bans }
            }
            ApiRequest::ListWhitelist => {
                let st = state.lock().await;
                let entries: Vec<String> =
                    st.whitelist().entries().iter().map(|n| n.to_string()).collect();
                ApiResponse::WhitelistEntries { entries }
            }
            ApiRequest::TopThreats { limit } => {
                // Return top banned IPs sorted by severity
                let st = state.lock().await;
                let mut bans: Vec<&BanRecord> = st.ban_store().get_all_bans();
                bans.sort_by(|a, b| b.severity.cmp(&a.severity));
                let threats: Vec<hiveguard_core::api::ThreatInfo> = bans
                    .iter()
                    .take(limit)
                    .map(|b| hiveguard_core::api::ThreatInfo {
                        ip: b.subject.to_string(),
                        total_severity: b.severity as u32,
                        ban_count: 1,
                        last_seen: b.created_at.to_rfc3339(),
                    })
                    .collect();
                ApiResponse::ThreatList { threats }
            }
            ApiRequest::ExportBans { format } => {
                let st = state.lock().await;
                let all_bans = st.ban_store().get_all_bans();
                let ban_infos: Vec<BanInfo> = all_bans
                    .iter()
                    .map(|b| ban_record_to_info(b))
                    .collect();

                match format {
                    ExportFormat::Json => {
                        let data = serde_json::to_string_pretty(&ban_infos)
                            .unwrap_or_else(|e| format!("{{\"error\": \"{}\"}}", e));
                        ApiResponse::ExportData {
                            data,
                            format: ExportFormat::Json,
                        }
                    }
                    ExportFormat::Csv => {
                        let mut csv = String::new();
                        csv.push_str("subject,created_at,expires_at,severity,reason,source\n");
                        for ban in &ban_infos {
                            let expires = ban.expires_at.as_deref().unwrap_or("permanent");
                            // Escape CSV fields that may contain commas or quotes
                            csv.push_str(&format!(
                                "{},{},{},{},\"{}\",\"{}\"\n",
                                ban.subject,
                                ban.created_at,
                                expires,
                                ban.severity,
                                ban.reason.replace('"', "\"\""),
                                ban.source.replace('"', "\"\""),
                            ));
                        }
                        ApiResponse::ExportData {
                            data: csv,
                            format: ExportFormat::Csv,
                        }
                    }
                }
            }
            ApiRequest::Replay { duration } => {
                // Stub: replay is not yet implemented — requires an event journal
                ApiResponse::Error {
                    message: format!(
                        "Replay not yet implemented. Requested duration: {}. \
                         Future implementation requires persisted event journal.",
                        duration
                    ),
                }
            }
        }
    }
}

/// Parse a target string as an IP or CIDR network. IPv4-mapped input
/// (`::ffff:a.b.c.d`) becomes IPv4, so it reaches the IPv4 nftables set and
/// matches IPv4 bans and whitelist entries.
fn parse_target(target: &str) -> Result<ipnet::IpNet, String> {
    use hiveguard_core::ip::canonical_net;
    // Try CIDR first
    if let Ok(net) = target.parse::<ipnet::IpNet>() {
        return Ok(canonical_net(net));
    }
    // Try bare IP → /32 or /128
    if let Ok(ip) = target.parse::<std::net::IpAddr>() {
        return Ok(canonical_net(ipnet::IpNet::from(ip)));
    }
    Err(format!(
        "Invalid IP or CIDR: '{}'. Use format like 10.0.0.1 or 10.0.0.0/24",
        target
    ))
}

/// Convert a BanRecord to a BanInfo for API serialization.
fn ban_record_to_info(record: &BanRecord) -> BanInfo {
    BanInfo {
        subject: record.subject.to_string(),
        created_at: record.created_at.to_rfc3339(),
        expires_at: record.expires_at.map(|e| e.to_rfc3339()),
        severity: record.severity,
        reason: record.reason.clone(),
        source: format!("{:?}", record.source),
    }
}

/// Get the default socket path.
pub fn default_socket_path() -> PathBuf {
    PathBuf::from("/var/run/hiveguard/hiveguard.sock")
}

#[cfg(test)]
mod tests {
    use super::*;
    use hiveguard_core::persistence::wal::WalSyncMode;

    async fn run(req: ApiRequest, state: &Arc<Mutex<StateManager>>) -> ApiResponse {
        SocketServer::process_request(req, state, Instant::now(), &None, &None).await
    }

    #[tokio::test]
    async fn request_line_is_bounded_in_size_and_time() {
        use std::time::Duration;
        use tokio::io::AsyncWriteExt as _;

        // Normal request, with and without trailing newline.
        let r = read_request_line(&b"{\"Status\":null}\n"[..], 64, Duration::from_secs(1)).await;
        assert_eq!(r.unwrap().as_deref(), Some("{\"Status\":null}\n"));
        let r = read_request_line(&b"\"Status\""[..], 64, Duration::from_secs(1)).await;
        assert_eq!(r.unwrap().as_deref(), Some("\"Status\""));
        // Exactly at the limit is accepted, one byte more is refused.
        let exact = [b'a'; 64];
        assert!(read_request_line(&exact[..], 64, Duration::from_secs(1)).await.unwrap().is_some());
        let over = [b'a'; 10_000];
        let e = read_request_line(&over[..], 64, Duration::from_secs(1)).await.unwrap_err();
        assert!(e.contains("exceeds 64 bytes"), "{e}");
        // EOF without data.
        assert_eq!(read_request_line(&b""[..], 64, Duration::from_secs(1)).await.unwrap(), None);
        // Non-UTF-8.
        assert!(read_request_line(&[0xff, 0xfe, b'\n'][..], 64, Duration::from_secs(1)).await.is_err());

        // A client that connects and never finishes the line is dropped.
        let (mut client, server) = tokio::io::duplex(1024);
        client.write_all(b"{\"Sta").await.unwrap();
        let e = read_request_line(server, 64, Duration::from_millis(100)).await.unwrap_err();
        assert!(e.contains("not received"), "{e}");
    }

    #[tokio::test]
    async fn socket_refuses_too_wide_ban_and_whitelist() {
        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(Mutex::new(StateManager::new(dir.path(), WalSyncMode::None).unwrap()));
        for target in ["0.0.0.0/0", "100.0.0.0/8", "::/0", "2001:db8::/16"] {
            let r = run(ApiRequest::Ban { target: target.into(), duration: None, reason: None }, &state).await;
            assert!(matches!(&r, ApiResponse::Error { message } if message.contains("wider than")), "{target}: {r:?}");
            let r = run(ApiRequest::WhitelistAdd { target: target.into() }, &state).await;
            assert!(matches!(&r, ApiResponse::Error { message } if message.contains("wider than")), "{target}: {r:?}");
        }
        assert!(state.lock().await.ban_store().get_all_bans().is_empty());
        assert!(state.lock().await.whitelist().entries().iter().all(|n| n.prefix_len() >= 16));

        let r = run(ApiRequest::Ban { target: "100.64.0.0/16".into(), duration: Some("1h".into()), reason: None }, &state).await;
        assert!(matches!(r, ApiResponse::Ok { .. }), "{r:?}");
        let r = run(ApiRequest::WhitelistAdd { target: "100.65.1.0/24".into() }, &state).await;
        assert!(matches!(r, ApiResponse::Ok { .. }), "{r:?}");
        // Removing is never restricted.
        let r = run(ApiRequest::WhitelistRemove { target: "100.65.1.0/24".into() }, &state).await;
        assert!(matches!(r, ApiResponse::Ok { .. }), "{r:?}");
    }

    #[tokio::test]
    async fn socket_ipv4_mapped_target_is_handled_as_ipv4() {
        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(Mutex::new(StateManager::new(dir.path(), WalSyncMode::None).unwrap()));
        let r = run(ApiRequest::Ban { target: "::ffff:100.64.12.3".into(), duration: Some("1h".into()), reason: None }, &state).await;
        assert!(matches!(&r, ApiResponse::Ok { message } if message.contains("100.64.12.3/32")), "{r:?}");
        let subjects: Vec<String> =
            state.lock().await.ban_store().get_all_bans().iter().map(|b| b.subject.to_string()).collect();
        assert_eq!(subjects, ["100.64.12.3/32"]);
        // Either spelling removes it.
        let r = run(ApiRequest::Unban { target: "::ffff:100.64.12.3/128".into() }, &state).await;
        assert!(matches!(&r, ApiResponse::Ok { message } if !message.contains("not banned")), "{r:?}");
        assert!(state.lock().await.ban_store().get_all_bans().is_empty());
        // A mapped /120 is the IPv4 /24; a mapped /96 is not widened to 0.0.0.0/0.
        assert_eq!(parse_target("::ffff:100.64.12.0/120").unwrap().to_string(), "100.64.12.0/24");
        assert_eq!(parse_target("::ffff:0.0.0.0/96").unwrap().to_string(), "::ffff:0.0.0.0/96");
    }
}
