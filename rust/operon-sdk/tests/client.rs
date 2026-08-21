use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use operon_sdk::models::{hash_bytes, Signature, TransactionRequest, Workstream};
use operon_sdk::{AccessToken, OperonClient, OperonConfig, OperonError, TokenProvider};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn build_token(claims: serde_json::Value) -> String {
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#.as_bytes());
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes());
    format!("{header}.{payload}.sig")
}

struct RotatingProvider {
    tokens: Mutex<VecDeque<AccessToken>>,
    calls: AtomicUsize,
}

impl RotatingProvider {
    fn new(tokens: Vec<AccessToken>) -> Self {
        assert!(!tokens.is_empty());
        Self {
            tokens: Mutex::new(tokens.into()),
            calls: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl TokenProvider for RotatingProvider {
    async fn token(&self) -> Result<AccessToken, OperonError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut tokens = self.tokens.lock().unwrap();
        let token = if tokens.len() > 1 {
            tokens.pop_front().unwrap()
        } else {
            tokens.front().unwrap().clone()
        };
        Ok(token)
    }
}

struct DeadlineProvider {
    token_calls: AtomicUsize,
    refresh_calls: AtomicUsize,
    stall_token_call: Option<usize>,
    stall_refresh_call: Option<usize>,
}

impl DeadlineProvider {
    fn new(stall_token_call: Option<usize>, stall_refresh_call: Option<usize>) -> Self {
        Self {
            token_calls: AtomicUsize::new(0),
            refresh_calls: AtomicUsize::new(0),
            stall_token_call,
            stall_refresh_call,
        }
    }

    fn token_calls(&self) -> usize {
        self.token_calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl TokenProvider for DeadlineProvider {
    async fn token(&self) -> Result<AccessToken, OperonError> {
        let call = self.token_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if self.stall_token_call == Some(call) {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        Ok(provider_token("heartbeat-bearer", Some("did:test:123")))
    }

    async fn force_refresh(&self) -> Result<AccessToken, OperonError> {
        let call = self.refresh_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if self.stall_refresh_call == Some(call) {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        Ok(provider_token("refreshed-bearer", Some("did:test:123")))
    }
}

fn provider_token(value: &str, participant_did: Option<&str>) -> AccessToken {
    provider_token_with_workstream(value, participant_did, Some("wrk-1"))
}

fn provider_token_with_workstream(
    value: &str,
    participant_did: Option<&str>,
    workstream_id: Option<&str>,
) -> AccessToken {
    AccessToken {
        value: value.to_string(),
        expires_at: None,
        participant_did: participant_did.map(str::to_string),
        participant_name: None,
        workstream_id: workstream_id.map(str::to_string),
        channel_id: None,
        customer_id: None,
        workspace_id: None,
        email: None,
        name: None,
        tenant_ids: None,
        roles: None,
        member_id: None,
        session_id: None,
        org_id: None,
        participant_id: None,
        client_id: None,
        authorized_party: None,
        exp: None,
    }
}

async fn mount_reference_catalogs(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/v1/interactions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": [{
                "id": "int-123",
                "workstreamId": "wrk-1",
                "sourceParticipantId": "part-1",
                "targetParticipantId": "part-2",
                "state": "triage"
            }]
        })))
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/participants"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": [
                { "id": "part-1", "did": "did:test:123" },
                { "id": "part-2", "did": "did:test:456" }
            ]
        })))
        .mount(server)
        .await;
}

fn transaction_response() -> serde_json::Value {
    serde_json::json!({
        "id": "txn-1",
        "correlationId": "corr-1",
        "workstreamId": "wrk-1",
        "interactionId": "int-123",
        "timestamp": "2026-02-09T00:00:00Z",
        "sourceDid": "did:test:123",
        "targetDid": "did:test:456",
        "signature": {
            "algorithm": "EdDSA",
            "value": "signed-value",
            "keyId": "did:test:123#keys-1"
        },
        "payloadHash": "hash",
        "status": "PENDING",
        "createdAt": "2026-02-09T00:00:00Z",
        "updatedAt": "2026-02-09T00:00:00Z"
    })
}

fn provider_config(server: &MockServer, provider: Arc<RotatingProvider>) -> OperonConfig {
    OperonConfig::builder()
        .token_provider(provider)
        .base_url(server.uri())
        .build()
        .unwrap()
}

fn assert_workstream_state_contract(workstream: &Workstream) {
    assert_eq!(workstream.states.len(), 3);
    assert_eq!(
        workstream.states[0].source_code.as_deref(),
        Some("clinical")
    );
    assert!(workstream.states[0].sla_clock_start);
    assert!(!workstream.states[0].sla_clock_stop);
    assert_eq!(workstream.find_state(" STATE-1 ").unwrap().id, "state-1");
    assert_eq!(
        workstream.find_state_by_name(" review ").unwrap().id,
        "state-1"
    );
    assert_eq!(
        workstream
            .find_state_by_source_code(" CLINICAL ")
            .unwrap()
            .id,
        "state-1"
    );
    assert!(workstream.find_state("  ").is_none());
    assert!(workstream.find_state("missing").is_none());
    assert_eq!(workstream.default_state().unwrap().id, "state-1");

    let mut active = workstream.active_states();
    assert_eq!(
        active
            .iter()
            .map(|state| state.id.as_str())
            .collect::<Vec<_>>(),
        vec!["state-1", "state-3"]
    );
    active[0].name = "mutated".to_string();
    assert_eq!(workstream.states[0].name, "Review");

    let mut missing_default = workstream.clone();
    missing_default.default_state_id = Some("missing".to_string());
    assert!(missing_default.default_state().is_none());
}

#[tokio::test]
async fn submit_transaction_uses_one_post_enrichment_bearer_for_sign_and_submit() {
    let server = MockServer::start().await;
    mount_reference_catalogs(&server).await;
    Mock::given(method("POST"))
        .and(path("/v1/dids/self/sign"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "signature": {"algorithm": "EdDSA", "value": "signed-value"}
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/transactions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(transaction_response()))
        .mount(&server)
        .await;

    let provider = Arc::new(RotatingProvider::new(vec![
        provider_token("bearer-init", Some("did:test:123")),
        provider_token("bearer-enrichment", Some("did:test:123")),
        provider_token("bearer-operation", Some("did:test:123")),
    ]));
    let client = OperonClient::new(provider_config(&server, provider)).unwrap();
    let request = TransactionRequest::new("corr-1", "int-123")
        .unwrap()
        .with_payload_bytes(br#"{"event":"complete"}"#);

    client.submit_transaction(request).await.unwrap();

    let requests = server.received_requests().await.unwrap();
    let bearers = ["/v1/dids/self/sign", "/v1/transactions"].map(|request_path| {
        requests
            .iter()
            .find(|request| request.url.path() == request_path)
            .unwrap()
            .headers
            .get("authorization")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string()
    });
    assert_eq!(bearers, ["Bearer bearer-operation"; 2]);
}

#[tokio::test]
async fn provider_scope_rotation_reloads_overlapping_interaction_catalog() {
    let server = MockServer::start().await;

    for (bearer, workstream, source_id, source_did, target_id, target_did) in [
        (
            "bearer-a",
            "wrk-a",
            "part-a-source",
            "did:test:a-source",
            "part-a-target",
            "did:test:a-target",
        ),
        (
            "bearer-b",
            "wrk-b",
            "part-b-source",
            "did:test:b-source",
            "part-b-target",
            "did:test:b-target",
        ),
    ] {
        Mock::given(method("GET"))
            .and(path("/v1/interactions"))
            .and(header("authorization", format!("Bearer {bearer}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [{
                    "id": "shared-interaction",
                    "workstreamId": workstream,
                    "sourceParticipantId": source_id,
                    "targetParticipantId": target_id
                }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/participants"))
            .and(header("authorization", format!("Bearer {bearer}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [
                    {"id": source_id, "did": source_did},
                    {"id": target_id, "did": target_did}
                ]
            })))
            .mount(&server)
            .await;
    }

    Mock::given(method("POST"))
        .and(path("/v1/dids/self/sign"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "signature": {"algorithm": "EdDSA", "value": "signed-value"}
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/transactions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(transaction_response()))
        .mount(&server)
        .await;

    let provider = Arc::new(RotatingProvider::new(vec![
        provider_token_with_workstream("bearer-a", Some("did:test:a-source"), Some(" wrk-a ")),
        provider_token_with_workstream("bearer-a", Some("did:test:a-source"), Some("wrk-a")),
        provider_token_with_workstream("bearer-a", Some("did:test:a-source"), Some("wrk-a")),
        provider_token_with_workstream("bearer-b", Some("did:test:b-source"), Some(" wrk-b ")),
        provider_token_with_workstream("bearer-b", Some("did:test:b-source"), Some("wrk-b")),
        provider_token_with_workstream("bearer-b", Some("did:test:b-source"), Some("wrk-b")),
    ]));
    let client = OperonClient::new(provider_config(&server, provider)).unwrap();

    for correlation_id in ["corr-a", "corr-b"] {
        let request = TransactionRequest::new(correlation_id, "shared-interaction")
            .unwrap()
            .with_payload_hash(hash_bytes(correlation_id.as_bytes()));
        client.submit_transaction(request).await.unwrap();
    }

    let requests = server.received_requests().await.unwrap();
    let submissions = requests
        .iter()
        .filter(|request| request.url.path() == "/v1/transactions")
        .map(|request| serde_json::from_slice::<serde_json::Value>(&request.body).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(submissions.len(), 2);
    assert_eq!(submissions[0]["workstreamId"], "wrk-a");
    assert_eq!(submissions[0]["sourceDid"], "did:test:a-source");
    assert_eq!(submissions[0]["targetDid"], "did:test:a-target");
    assert_eq!(submissions[1]["workstreamId"], "wrk-b");
    assert_eq!(submissions[1]["sourceDid"], "did:test:b-source");
    assert_eq!(submissions[1]["targetDid"], "did:test:b-target");
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.url.path() == "/v1/interactions")
            .count(),
        2
    );
}

#[tokio::test]
async fn unscoped_provider_rotation_reloads_overlapping_interaction_catalog() {
    let server = MockServer::start().await;

    for (bearer, source_id, source_did, target_id, target_did) in [
        (
            "opaque-a",
            "part-a-source",
            "did:test:a-source",
            "part-a-target",
            "did:test:a-target",
        ),
        (
            "opaque-b",
            "part-b-source",
            "did:test:b-source",
            "part-b-target",
            "did:test:b-target",
        ),
    ] {
        Mock::given(method("GET"))
            .and(path("/v1/interactions"))
            .and(header("authorization", format!("Bearer {bearer}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [{
                    "id": "shared-interaction",
                    "sourceParticipantId": source_id,
                    "targetParticipantId": target_id
                }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/participants"))
            .and(header("authorization", format!("Bearer {bearer}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [
                    {"id": source_id, "did": source_did},
                    {"id": target_id, "did": target_did}
                ]
            })))
            .mount(&server)
            .await;
    }

    Mock::given(method("POST"))
        .and(path("/v1/dids/self/sign"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "signature": {"algorithm": "EdDSA", "value": "signed-value"}
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/transactions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(transaction_response()))
        .mount(&server)
        .await;

    let provider = Arc::new(RotatingProvider::new(vec![
        provider_token_with_workstream("opaque-a", Some("did:test:a-source"), None),
        provider_token_with_workstream("opaque-a", Some("did:test:a-source"), None),
        provider_token_with_workstream("opaque-a", Some("did:test:a-source"), None),
        provider_token_with_workstream("opaque-b", Some("did:test:b-source"), None),
        provider_token_with_workstream("opaque-b", Some("did:test:b-source"), None),
        provider_token_with_workstream("opaque-b", Some("did:test:b-source"), None),
    ]));
    let client = OperonClient::new(provider_config(&server, provider)).unwrap();

    for (correlation_id, workstream_id) in [("corr-a", "wrk-a"), ("corr-b", "wrk-b")] {
        let request = TransactionRequest::new(correlation_id, "shared-interaction")
            .unwrap()
            .with_workstream_id(workstream_id)
            .with_payload_hash(hash_bytes(correlation_id.as_bytes()));
        client.submit_transaction(request).await.unwrap();
    }

    let requests = server.received_requests().await.unwrap();
    let submissions = requests
        .iter()
        .filter(|request| request.url.path() == "/v1/transactions")
        .map(|request| serde_json::from_slice::<serde_json::Value>(&request.body).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(submissions.len(), 2);
    assert_eq!(submissions[0]["sourceDid"], "did:test:a-source");
    assert_eq!(submissions[0]["targetDid"], "did:test:a-target");
    assert_eq!(submissions[1]["sourceDid"], "did:test:b-source");
    assert_eq!(submissions[1]["targetDid"], "did:test:b-target");
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.url.path() == "/v1/interactions")
            .count(),
        2
    );
}

#[tokio::test]
async fn submit_transaction_rejects_missing_did_on_current_operation_token() {
    let server = MockServer::start().await;
    mount_reference_catalogs(&server).await;
    let provider = Arc::new(RotatingProvider::new(vec![
        provider_token("bearer-init", Some("did:test:123")),
        provider_token("bearer-enrichment", Some("did:test:123")),
        provider_token("bearer-operation", None),
    ]));
    let client = OperonClient::new(provider_config(&server, provider)).unwrap();
    let request = TransactionRequest::new("corr-1", "int-123")
        .unwrap()
        .with_payload_bytes(br#"{"event":"complete"}"#);

    let err = client.submit_transaction(request).await.unwrap_err();

    assert!(matches!(
        err,
        OperonError::Validation(message)
            if message.contains("participant DID unavailable on access token")
    ));
    let requests = server.received_requests().await.unwrap();
    assert!(!requests
        .iter()
        .any(|request| request.url.path() == "/v1/dids/self/sign"));
}

#[tokio::test]
async fn heartbeat_unauthorized_uses_default_provider_refresh_without_retry() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/session/heartbeat"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    let provider = Arc::new(RotatingProvider::new(vec![provider_token(
        "heartbeat-bearer",
        Some("did:test:123"),
    )]));
    let config = OperonConfig::builder()
        .token_provider(provider.clone())
        .base_url(server.uri())
        .session_heartbeat_interval(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    let client = OperonClient::new(config).unwrap();

    client.init().await.unwrap();
    for _ in 0..40 {
        let heartbeat_count = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.url.path() == "/v1/session/heartbeat")
            .count();
        if heartbeat_count == 1 && provider.calls() >= 3 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    client.close().await;

    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.url.path() == "/v1/session/heartbeat")
            .count(),
        1
    );
    assert_eq!(provider.calls(), 3);
}

#[tokio::test]
async fn heartbeat_sends_once_immediately_before_long_interval() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/session/heartbeat"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let provider = Arc::new(RotatingProvider::new(vec![provider_token(
        "heartbeat-bearer",
        Some("did:test:123"),
    )]));
    let config = OperonConfig::builder()
        .token_provider(provider)
        .base_url(server.uri())
        .session_heartbeat_interval(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    let client = OperonClient::new(config).unwrap();

    client.init().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    client.close().await;

    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.url.path() == "/v1/session/heartbeat")
            .count(),
        1
    );
}

#[tokio::test]
async fn heartbeat_rejects_blank_token_before_http() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/session/heartbeat"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let provider = Arc::new(RotatingProvider::new(vec![
        provider_token("init-bearer", Some("did:test:123")),
        provider_token("   ", Some("did:test:123")),
    ]));
    let config = OperonConfig::builder()
        .token_provider(provider)
        .base_url(server.uri())
        .session_heartbeat_interval(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    let client = OperonClient::new(config).unwrap();

    client.init().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    client.close().await;

    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn heartbeat_normalizes_opaque_bearer() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/session/heartbeat"))
        .and(header("authorization", "Bearer opaque-heartbeat"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let provider = Arc::new(RotatingProvider::new(vec![
        provider_token("init-bearer", Some("did:test:123")),
        provider_token("  opaque-heartbeat  ", Some("did:test:123")),
    ]));
    let config = OperonConfig::builder()
        .token_provider(provider)
        .base_url(server.uri())
        .session_heartbeat_interval(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    let client = OperonClient::new(config).unwrap();

    client.init().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    client.close().await;

    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.url.path() == "/v1/session/heartbeat")
            .count(),
        1
    );
}

#[tokio::test]
async fn heartbeat_deadline_includes_provider_acquisition() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/session/heartbeat"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let provider = Arc::new(DeadlineProvider::new(Some(2), None));
    let config = OperonConfig::builder()
        .token_provider(provider.clone())
        .base_url(server.uri())
        .session_heartbeat_interval(Duration::from_millis(20))
        .session_heartbeat_timeout(Duration::from_millis(20))
        .build()
        .unwrap();
    let client = OperonClient::new(config).unwrap();

    client.init().await.unwrap();
    tokio::time::sleep(Duration::from_millis(140)).await;
    client.close().await;

    assert!(provider.token_calls() >= 3);
    assert!(!server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn heartbeat_deadline_includes_unauthorized_refresh() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/session/heartbeat"))
        .respond_with(ResponseTemplate::new(401))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/session/heartbeat"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let provider = Arc::new(DeadlineProvider::new(None, Some(1)));
    let config = OperonConfig::builder()
        .token_provider(provider)
        .base_url(server.uri())
        .session_heartbeat_interval(Duration::from_millis(20))
        .session_heartbeat_timeout(Duration::from_millis(20))
        .build()
        .unwrap();
    let client = OperonClient::new(config).unwrap();

    client.init().await.unwrap();
    tokio::time::sleep(Duration::from_millis(140)).await;
    client.close().await;

    assert!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.url.path() == "/v1/session/heartbeat")
            .count()
            >= 2
    );
}

#[tokio::test]
async fn interaction_miss_forces_reference_catalog_reload() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/interactions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": [{
                "id": "other-interaction",
                "workstreamId": "wrk-1",
                "sourceParticipantId": "part-1",
                "targetParticipantId": "part-2"
            }]
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/interactions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": [{
                "id": "int-123",
                "workstreamId": "wrk-1",
                "sourceParticipantId": "part-1",
                "targetParticipantId": "part-2"
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/participants"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": [
                {"id": "part-1", "did": "did:test:123"},
                {"id": "part-2", "did": "did:test:456"}
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/dids/self/sign"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "signature": {"algorithm": "EdDSA", "value": "signed-value"}
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/transactions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(transaction_response()))
        .mount(&server)
        .await;
    let provider = Arc::new(RotatingProvider::new(vec![provider_token(
        "operation-bearer",
        Some("did:test:123"),
    )]));
    let client = OperonClient::new(provider_config(&server, provider)).unwrap();
    let request = TransactionRequest::new("corr-1", "int-123")
        .unwrap()
        .with_payload_hash(hash_bytes(b"payload"));

    let transaction = client.submit_transaction(request).await.unwrap();

    assert_eq!(transaction.id, "txn-1");
    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.url.path() == "/v1/interactions")
            .count(),
        2
    );
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.url.path() == "/v1/participants")
            .count(),
        2
    );
}

#[tokio::test]
async fn manual_signature_submission_is_hash_only_omits_absent_fields_and_keeps_zero() {
    let server = MockServer::start().await;
    mount_reference_catalogs(&server).await;
    Mock::given(method("POST"))
        .and(path("/v1/transactions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(transaction_response()))
        .mount(&server)
        .await;
    let provider = Arc::new(RotatingProvider::new(vec![provider_token(
        "manual-bearer",
        Some("did:test:123"),
    )]));
    let client = OperonClient::new(provider_config(&server, provider)).unwrap();
    let payload = br#"{"z":1,"a":2}"#;
    let request = TransactionRequest::new("corr-1", "int-123")
        .unwrap()
        .with_payload_bytes(payload)
        .with_active_time_seconds(0)
        .with_state("triage")
        .with_state_id("state-1")
        .with_state_label("Triage")
        .with_signature(Signature {
            algorithm: "EdDSA".to_string(),
            key_id: Some("did:test:123#keys-1".to_string()),
            value: "manual-signature".to_string(),
        });

    client.submit_transaction(request).await.unwrap();

    let requests = server.received_requests().await.unwrap();
    assert!(!requests
        .iter()
        .any(|request| request.url.path() == "/v1/dids/self/sign"));
    let submission = requests
        .iter()
        .find(|request| request.url.path() == "/v1/transactions")
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&submission.body).unwrap();
    assert_eq!(body["payloadHash"], hash_bytes(payload));
    assert_eq!(body["interactionId"], "int-123");
    assert_eq!(body["activeTimeSeconds"], 0);
    assert_eq!(body["state"], "triage");
    assert_eq!(body["stateId"], "state-1");
    assert_eq!(body["stateLabel"], "Triage");
    for absent in [
        "payloadData",
        "sourceCode",
        "interactionSourceCode",
        "label",
        "tags",
        "roiClassification",
        "actorExternalId",
        "assigneeExternalId",
        "channelId",
    ] {
        assert!(body.get(absent).is_none(), "unexpected {absent}: {body}");
    }
}

#[tokio::test]
async fn negative_active_time_fails_before_sign_or_submit_transport() {
    let server = MockServer::start().await;
    mount_reference_catalogs(&server).await;
    Mock::given(method("POST"))
        .and(path("/v1/dids/self/sign"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "signature": {"algorithm": "EdDSA", "value": "signed-value"}
        })))
        .mount(&server)
        .await;
    let provider = Arc::new(RotatingProvider::new(vec![provider_token(
        "managed-bearer",
        Some("did:test:123"),
    )]));
    let client = OperonClient::new(provider_config(&server, provider.clone())).unwrap();
    let request = TransactionRequest::new("corr-1", "int-123")
        .unwrap()
        .with_payload_hash(hash_bytes(b"payload"))
        .with_active_time_seconds(-1);

    let err = client.submit_transaction(request).await.unwrap_err();

    assert!(
        matches!(err, OperonError::Validation(message) if message.contains("cannot be negative"))
    );
    assert_eq!(provider.calls(), 0);
    let requests = server.received_requests().await.unwrap();
    assert!(requests.is_empty());
}

#[tokio::test]
async fn transaction_api_error_preserves_status_code_and_details() {
    let server = MockServer::start().await;
    mount_reference_catalogs(&server).await;
    Mock::given(method("POST"))
        .and(path("/v1/transactions"))
        .respond_with(ResponseTemplate::new(422).set_body_json(serde_json::json!({
            "message": "invalid transaction",
            "code": "INVALID_TRANSACTION",
            "details": {"field": "stateId", "reason": "unknown"}
        })))
        .mount(&server)
        .await;
    let provider = Arc::new(RotatingProvider::new(vec![provider_token(
        "manual-bearer",
        Some("did:test:123"),
    )]));
    let client = OperonClient::new(provider_config(&server, provider)).unwrap();
    let request = TransactionRequest::new("corr-1", "int-123")
        .unwrap()
        .with_payload_hash(hash_bytes(b"payload"))
        .with_signature(Signature {
            algorithm: "EdDSA".to_string(),
            key_id: Some("did:test:123#keys-1".to_string()),
            value: "manual-signature".to_string(),
        });

    let err = client.submit_transaction(request).await.unwrap_err();

    assert!(matches!(
        err,
        OperonError::Api { status, code, message, details }
            if status.as_u16() == 422
                && code.as_deref() == Some("INVALID_TRANSACTION")
                && message == "invalid transaction"
                && details == Some(serde_json::json!({"field": "stateId", "reason": "unknown"}))
    ));
}

#[tokio::test]
async fn heartbeat_forces_refresh_on_unauthorized() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": build_token(serde_json::json!({"tenant":"one"})),
            "expires_in": 300
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/session/heartbeat"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;

    let config = OperonConfig::builder()
        .client_id("client")
        .client_secret("secret")
        .base_url(server.uri())
        .token_url(server.uri() + "/oauth/token")
        .session_heartbeat_interval(std::time::Duration::from_millis(50))
        .build()
        .unwrap();

    let client = OperonClient::new(config).unwrap();
    client.init().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    client.close().await;

    let requests = server.received_requests().await.unwrap();
    let token_hits = requests
        .iter()
        .filter(|req| req.url.path() == "/oauth/token")
        .count();
    assert!(token_hits >= 2);
}

#[tokio::test]
async fn submit_transaction_self_sign_uses_workstream_catalog_and_extended_fields() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": build_token(serde_json::json!({
                "participant_did":"did:test:123",
                "workstream_id":"wrk-1"
            })),
            "expires_in": 300
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/interactions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": [{
                "id": "int-123",
                "workstreamId": "wrk-1",
                "sourceParticipantId": "part-1",
                "targetParticipantId": "part-2",
                "state": "triage"
            }]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/participants"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": [
                { "id": "part-1", "did": "did:test:123" },
                { "id": "part-2", "did": "did:test:456" }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v1/dids/self/sign"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "signature": {
                "algorithm": "EdDSA",
                "value": "signed-value",
                "keyId": "did:test:123#keys-1"
            }
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v1/transactions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "txn-1",
            "correlationId": "corr-1",
            "workstreamId": "wrk-1",
            "interactionId": "int-123",
            "timestamp": "2026-02-09T00:00:00Z",
            "sourceDid": "did:test:123",
            "targetDid": "did:test:456",
            "state": "triage",
            "stateId": "state-1",
            "stateLabel": "Triage",
            "roiBaseCost": 100,
            "roiBaseTime": 20,
            "roiCostSaving": 15,
            "roiTimeSaving": 3,
            "signature": {
                "algorithm": "EdDSA",
                "value": "signed-value",
                "keyId": "did:test:123#keys-1"
            },
            "payloadHash": "hash",
            "actorExternalId": "actor-1",
            "actorExternalDisplayName": "Ops Agent",
            "actorExternalSource": "zendesk",
            "assigneeExternalId": "assignee-1",
            "assigneeExternalDisplayName": "Case Owner",
            "assigneeExternalSource": "jira",
            "status": "PENDING",
            "createdAt": "2026-02-09T00:00:00Z",
            "updatedAt": "2026-02-09T00:00:00Z"
        })))
        .mount(&server)
        .await;

    let config = OperonConfig::builder()
        .client_id("client")
        .client_secret("secret")
        .base_url(server.uri())
        .token_url(server.uri() + "/oauth/token")
        .build()
        .unwrap();

    let client = OperonClient::new(config).unwrap();
    client.init().await.unwrap();

    let mut request = TransactionRequest::new("corr-1", "int-123")
        .unwrap()
        .with_payload_bytes(br#"{"foo":"bar"}"#)
        .with_state("triage")
        .with_state_id("state-1")
        .with_state_label("Triage")
        .with_actor_external("zendesk", "actor-1", "Ops Agent")
        .with_assignee_external("jira", "assignee-1", "Case Owner")
        .with_customer_id("cust-1")
        .with_workspace_id("ws-1")
        .with_created_by("system")
        .with_active_time_seconds(42);
    request.roi_base_cost = Some(100);
    request.roi_base_time = Some(20);
    request.roi_cost_saving = Some(15);
    request.roi_time_saving = Some(3);

    let txn = client.submit_transaction(request).await.unwrap();
    assert_eq!(txn.id, "txn-1");
    assert_eq!(txn.workstream_id, "wrk-1");
    assert_eq!(txn.signature.value, "signed-value");

    let requests = server.received_requests().await.unwrap();
    let submission = requests
        .iter()
        .find(|entry| entry.url.path() == "/v1/transactions")
        .expect("transaction request exists");

    let body: serde_json::Value = serde_json::from_slice(&submission.body).unwrap();
    assert_eq!(body["workstreamId"], "wrk-1");
    assert_eq!(body["actorExternalId"], "actor-1");
    assert_eq!(body["assigneeExternalId"], "assignee-1");
    assert_eq!(body["stateId"], "state-1");
    assert_eq!(body["roiBaseCost"], 100);
    assert_eq!(body["activeTimeSeconds"], 42);
    assert!(body.get("channelId").is_none());
}

#[tokio::test]
async fn generate_and_validate_signature_headers() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": build_token(serde_json::json!({
                "participant_did":"did:test:123",
                "workstream_id":"wrk-1"
            })),
            "expires_in": 300
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v1/dids/self/sign"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "signature": {
                "algorithm": "EdDSA",
                "value": "sig-value"
            }
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v1/dids/did%3Atest%3A123/signature/verify"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "valid",
            "did": "did:test:123",
            "payloadHash": "abc",
            "algorithm": "EdDSA",
            "keyId": "did:test:123#keys-1"
        })))
        .mount(&server)
        .await;

    let config = OperonConfig::builder()
        .client_id("client")
        .client_secret("secret")
        .base_url(server.uri())
        .token_url(server.uri() + "/oauth/token")
        .build()
        .unwrap();

    let client = OperonClient::new(config).unwrap();
    let payload = br#"{"sample":true}"#;

    let headers = client
        .generate_signature_headers(payload, None)
        .await
        .unwrap();

    assert_eq!(headers.get("X-Operon-DID").unwrap(), "did:test:123");
    assert_eq!(
        headers.get("X-Operon-Signature-KeyId").unwrap(),
        "did:test:123#keys-1"
    );

    let result = client
        .validate_signature_headers(payload, &headers)
        .await
        .unwrap();

    assert_eq!(result.status, "valid");
    assert_eq!(result.key_id, "did:test:123#keys-1");
}

#[tokio::test]
async fn workstream_dataset_methods_use_token_workstream() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": build_token(serde_json::json!({
                "participant_did":"did:test:123",
                "workstream_id":"wrk-1"
            })),
            "expires_in": 300
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/workstreams/wrk-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "wrk-1",
            "name": "Primary",
            "defaultStateId": "state-1",
            "states": [
                {
                    "id": "state-1",
                    "name": "Review",
                    "status": " ACTIVE ",
                    "sourceCode": "clinical",
                    "slaClockStart": true,
                    "slaClockStop": false
                },
                {
                    "id": "state-2",
                    "name": "Closed",
                    "status": "inactive",
                    "sourceCode": "CLINICAL",
                    "slaClockStart": false,
                    "slaClockStop": true
                },
                {
                    "id": "state-3",
                    "name": "Escalated",
                    "status": "active",
                    "sourceCode": "escalated",
                    "slaClockStart": false,
                    "slaClockStop": false
                }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/workstreams/wrk-1/interactions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "interactions": [
                {
                    "id": "int-1",
                    "channelId": "wrk-1",
                    "sourceParticipantId": "p-1",
                    "targetParticipantId": "p-2",
                    "sourceCode": "CLAIM-REVIEW"
                },
                {
                    "id": "int-no-source-code",
                    "channelId": "wrk-1"
                }
            ],
            "totalCount": 2,
            "page": 1,
            "pageSize": 50,
            "hasMore": false
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/workstreams/wrk-1/participants"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "participants": [{
                "id": "p-1",
                "did": "did:test:123",
                "channelId": "wrk-1"
            }],
            "totalCount": 1,
            "page": 1,
            "pageSize": 50,
            "hasMore": false
        })))
        .mount(&server)
        .await;

    let config = OperonConfig::builder()
        .client_id("client")
        .client_secret("secret")
        .base_url(server.uri())
        .token_url(server.uri() + "/oauth/token")
        .build()
        .unwrap();

    let client = OperonClient::new(config).unwrap();

    let workstream = client.get_workstream(None).await.unwrap();
    assert_eq!(workstream.id, "wrk-1");
    assert_workstream_state_contract(&workstream);

    let interactions = client.get_workstream_interactions(None).await.unwrap();
    assert_eq!(interactions.interactions.len(), 2);
    assert_eq!(interactions.interactions[0].workstream_id, "wrk-1");
    assert_eq!(interactions.interactions[1].source_code, None);
    assert_eq!(
        interactions
            .find_interaction_by_source_code(" claim-review ")
            .unwrap()
            .id,
        "int-1"
    );

    let participants = client.get_workstream_participants(None).await.unwrap();
    assert_eq!(participants.participants.len(), 1);
    assert_eq!(
        participants.participants[0].workstream_id.as_deref(),
        Some("wrk-1")
    );
}
