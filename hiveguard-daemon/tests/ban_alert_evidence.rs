//! A local detector ban reaches notifiers with the detector it is attributed
//! to and the signals it was built from (`AlertEvent::IpBanned::{detector,
//! evidence}`) — what `notifier.abuseipdb_report` classifies on.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use tempfile::TempDir;
use tokio::sync::{mpsc, watch, Mutex};

use hiveguard_core::detector::Detector;
use hiveguard_core::detectors::SshBruteforceDetector;
use hiveguard_core::models::{EventType, NormalizedEvent};
use hiveguard_core::persistence::wal::WalSyncMode;
use hiveguard_core::persistence::StateManager;
use hiveguard_daemon::pipeline::Pipeline;
use hiveguard_enforce::{Enforcer, ObserveOnlyEnforcer};
use hiveguard_plugin_api::context::parking_lot_compat::RegistryHandle;
use hiveguard_plugin_api::prelude::*;
use hiveguard_plugin_api::secrets::SecretResolver;

struct Capture {
    manifest: PluginManifest,
    seen: Arc<StdMutex<Vec<AlertEvent>>>,
}

#[async_trait]
impl Plugin for Capture {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }
    async fn init(&mut self, _cfg: serde_json::Value) -> PluginResult<()> {
        Ok(())
    }
}

#[async_trait]
impl NotifierPlugin for Capture {
    async fn notify(&self, event: &AlertEvent) -> PluginResult<()> {
        self.seen.lock().unwrap().push(event.clone());
        Ok(())
    }
}

async fn default_scoring() -> Box<dyn ScoringEnginePlugin> {
    let ctx = PluginContext::new(
        "scoring.default".to_string(),
        std::env::temp_dir(),
        Arc::new(SecretResolver::new()),
        PluginMetrics { registry: Arc::new(RegistryHandle::default()), plugin_id: "scoring.default".into() },
        CancellationToken::new(),
    );
    hiveguard_plugin_scoring_default::DefaultScoringPlugin::create(ctx, serde_json::json!({}))
        .await
        .unwrap()
}

#[tokio::test]
async fn ip_banned_alert_carries_detector_and_evidence() {
    let dir = TempDir::new().unwrap();
    let state = Arc::new(Mutex::new(StateManager::new(dir.path(), WalSyncMode::None).unwrap()));
    let enforcer: Arc<Mutex<Box<dyn Enforcer>>> = Arc::new(Mutex::new(Box::new(ObserveOnlyEnforcer::new())));

    let seen = Arc::new(StdMutex::new(Vec::new()));
    let capture = Capture {
        manifest: PluginManifest {
            id: "notifier.capture",
            version: "0",
            description: "test",
            kind: PluginKind::Notifier,
            author: "test",
            docs_url: None,
        },
        seen: seen.clone(),
    };
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let (alerts, _join) = hiveguard_host::AlertDispatcher::new(vec![Arc::new(capture)]).spawn(shutdown_rx);

    let (tx, rx) = mpsc::channel(100);
    let detectors: Vec<Box<dyn Detector>> = vec![Box::new(SshBruteforceDetector::new())];
    let mut pipeline = Pipeline::new(rx, detectors, default_scoring().await, state, enforcer)
        .with_alert_dispatcher(alerts);
    let handle = tokio::spawn(async move { pipeline.run().await });

    let attacker: IpAddr = "203.0.114.9".parse().unwrap();
    for i in 0..6 {
        tx.send(NormalizedEvent {
            timestamp: chrono::Utc::now(),
            source_ip: attacker,
            event_type: EventType::AuthFailure,
            source_name: "ssh".into(),
            raw_line: format!("Failed password for admin from {attacker} port {} ssh2", 22000 + i),
            metadata: HashMap::new(),
        })
        .await
        .unwrap();
    }

    let start = Instant::now();
    let banned = loop {
        let found = seen.lock().unwrap().iter().find_map(|e| match e {
            AlertEvent::IpBanned { ip, detector, evidence, .. } if ip.addr() == attacker => {
                Some((detector.clone(), evidence.clone()))
            }
            _ => None,
        });
        if let Some(f) = found {
            break f;
        }
        assert!(start.elapsed() < Duration::from_secs(3), "no IpBanned alert");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let (detector, evidence) = banned;
    assert_eq!(detector.as_deref(), Some("ssh_bruteforce"));
    assert!(!evidence.is_empty(), "evidence must list the contributing signals");
    assert!(evidence.iter().all(|e| e.detector == "ssh_bruteforce"));
    assert!(evidence.iter().any(|e| e.reason.contains("SSH")), "{evidence:?}");

    drop(tx);
    let _ = tokio::time::timeout(Duration::from_secs(1), handle).await;
}
