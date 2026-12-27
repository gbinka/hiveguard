pub mod ssh_bruteforce;
pub mod path_probe;
pub mod http_4xx_flood;
pub mod http_login_bruteforce;
pub mod http_auth_failure;
pub mod scanner_fingerprint;
pub mod smtp_bruteforce;
pub mod honeypot;
pub mod honeytoken;
pub mod entropy;
pub mod entropy_analysis;
pub mod timing;
pub mod port_scan;
pub mod distributed_slow;
pub mod http_flood;
pub mod campaign;
pub mod webshell_probe;
pub mod wp_batch;
pub mod ua_ignore;
pub mod agent_marks;
pub mod distributed_crawl;
pub mod distributed_scan;
pub mod ua_rotation;
pub mod attack_state;
pub mod payload_wave;
pub mod netkey;
pub mod payload_inspect;
pub mod recent_marks;
pub mod sqli;
pub mod traversal_lfi;
pub mod xss;
pub mod http_method_anomaly;
pub mod error_spike;
pub mod rest_enumeration;

/// `DetectionSignal::severity` of the detectors whose weights live in the
/// scoring engine (`scoring.default` → `detector_severities`: `sqli`,
/// `traversal_lfi`, `xss`, `http_method_anomaly`, `error_spike`,
/// `rest_enumeration`): they report how complete a hit is, the engine turns
/// it into points. 100 = a full hit; more is allowed (a growing series).
pub const FULL_STRENGTH: u8 = 100;
/// Strength of a partial hit (a weak rule, a merely unusual method).
pub const PARTIAL_STRENGTH: u8 = 20;
pub mod rate_tier;
pub mod subnet_tier;
pub mod factory;

pub use ssh_bruteforce::SshBruteforceDetector;
pub use path_probe::PathProbeDetector;
pub use http_4xx_flood::Http4xxFloodDetector;
pub use http_login_bruteforce::HttpLoginBruteforceDetector;
pub use http_auth_failure::{HttpAuthFailureConfig, HttpAuthFailureDetector};
pub use scanner_fingerprint::ScannerFingerprintDetector;
pub use smtp_bruteforce::SmtpBruteforceDetector;
pub use honeypot::HoneypotDetector;
pub use honeytoken::{HoneytokenConfig, HoneytokenDetector, HoneytokenStats};
pub use entropy::EntropyDetector;
pub use timing::TimingDetector;
pub use port_scan::PortScanDetector;
pub use distributed_slow::DistributedSlowDetector;
pub use http_flood::HttpFloodDetector;
pub use campaign::{CampaignConfig, CampaignDetector};
pub use webshell_probe::{WebshellProbeConfig, WebshellProbeDetector};
pub use distributed_crawl::{DistributedCrawlConfig, DistributedCrawlDetector};
pub use distributed_scan::{DistributedScanConfig, DistributedScanDetector};
pub use ua_rotation::{UaRotationConfig, UaRotationDetector};
pub use payload_inspect::PayloadConfig;
pub use sqli::SqliDetector;
pub use traversal_lfi::TraversalLfiDetector;
pub use xss::XssDetector;
pub use http_method_anomaly::{HttpMethodAnomalyConfig, HttpMethodAnomalyDetector};
pub use error_spike::{ErrorSpikeConfig, ErrorSpikeDetector};
pub use rest_enumeration::{RestEnumerationConfig, RestEnumerationDetector};
pub use factory::create_detectors;
