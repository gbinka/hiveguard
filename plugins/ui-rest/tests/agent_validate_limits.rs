//! Input limits of `POST /api/agent/config/validate` (security audit
//! 2026-11-20, A-15): content size cap. The concurrency cap lives in the
//! daemon (`ui_api.rs`, `run_agent_validation`) and is tested there.

mod common;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

use common::test_router;
use hiveguard_plugin_ui_rest::agent::VALIDATE_MAX_CONTENT_BYTES;

const TOKEN: &str = "agent-token";

fn validate(content: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/api/agent/config/validate")
        .header("Content-Type", "application/json")
        .header("Authorization", format!("Bearer {TOKEN}"))
        .body(Body::from(serde_json::json!({ "content": content }).to_string()))
        .unwrap()
}

#[tokio::test]
async fn validate_refuses_oversized_content() {
    let app = test_router(TOKEN);

    // At the limit: accepted.
    let ok = "#".repeat(VALIDATE_MAX_CONTENT_BYTES);
    let r = app.clone().oneshot(validate(&ok)).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    // One byte over: 413 with a JSON error.
    let r = app.clone().oneshot(validate(&format!("{ok}#"))).await.unwrap();
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let body = to_bytes(r.into_body(), usize::MAX).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(v["error"].as_str().unwrap().contains("exceeds"), "{v}");
    // A body far beyond the route's body limit is refused before parsing.
    let huge = "#".repeat(8 * VALIDATE_MAX_CONTENT_BYTES);
    let r = app.clone().oneshot(validate(&huge)).await.unwrap();
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
}
