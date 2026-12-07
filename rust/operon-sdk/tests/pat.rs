use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use operon_sdk::models::{hash_bytes, Signature, TransactionRequest};
use operon_sdk::{
    fetch_workstream, fetch_workstream_interactions, fetch_workstream_participants,
    sign_hash_with_pat, submit_transaction_with_pat, validate_signature_with_pat, ClientApiConfig,
    WorkstreamDataConfig,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn build_token(claims: serde_json::Value) -> String {
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#.as_bytes());
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes());
    format!("{header}.{payload}.sig")
}

#[tokio::test]
async fn pat_workstream_participants_preserve_optional_state_ids() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/workstreams/wrk-claims/participants"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "participants": [
                {"id":"p","did":"did:example:p","stateIds":["state-2","state-1"]},
                {"id":"old","did":"did:example:old"},
                {"id":"empty","did":"did:example:empty","stateIds":[]}
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;
    let pat = build_token(serde_json::json!({"workstream_id":"wrk-claims"}));
    let participants = fetch_workstream_participants(
        &WorkstreamDataConfig {
            base_url: Some(server.uri()),
            ..Default::default()
        },
        &pat,
        None,
    )
    .await
    .unwrap()
    .participants;
    assert_eq!(
        participants[0].state_ids,
        Some(vec!["state-2".into(), "state-1".into()])
    );
    assert_eq!(participants[1].state_ids, None);
    assert_eq!(participants[2].state_ids, Some(Vec::new()));
}

#[tokio::test]
async fn fetch_workstream_with_pat_preserves_state_catalog_and_helpers() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/workstreams/wrk-claims"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "wrk-claims",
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
    let pat = build_token(serde_json::json!({"workstream_id":"wrk-claims"}));

    let workstream = fetch_workstream(
        &WorkstreamDataConfig {
            base_url: Some(server.uri()),
            ..Default::default()
        },
        &pat,
        None,
    )
    .await
    .unwrap();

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
}

#[tokio::test]
async fn sign_hash_with_pat_sets_key_id_from_claims() {
    let server = MockServer::start().await;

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

    let pat = build_token(serde_json::json!({"participant_did":"did:test:pat-1"}));
    let signature = sign_hash_with_pat(
        &ClientApiConfig {
            base_url: Some(server.uri()),
            ..Default::default()
        },
        &pat,
        &hash_bytes(br#"{}"#),
        "EdDSA",
    )
    .await
    .unwrap();

    assert_eq!(signature.value, "sig-value");
    assert_eq!(signature.key_id.as_deref(), Some("did:test:pat-1#keys-1"));
}

#[tokio::test]
async fn submit_transaction_with_pat_uses_claim_workstream_and_source() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/transactions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "txn-pat-1",
            "correlationId": "corr-pat-1",
            "workstreamId": "wrk-claims",
            "interactionId": "int-1",
            "timestamp": "2026-02-09T00:00:00Z",
            "sourceDid": "did:test:source",
            "targetDid": "did:test:target",
            "signature": {
                "algorithm": "EdDSA",
                "value": "manual",
                "keyId": "did:test:source#keys-1"
            },
            "payloadHash": "hash",
            "status": "PENDING",
            "createdAt": "2026-02-09T00:00:00Z",
            "updatedAt": "2026-02-09T00:00:00Z"
        })))
        .mount(&server)
        .await;

    let pat = build_token(serde_json::json!({
        "participant_did":"did:test:source",
        "workstream_id":"wrk-claims"
    }));

    let request = TransactionRequest::new("corr-pat-1", "int-1")
        .unwrap()
        .with_target_did("did:test:target")
        .with_payload_hash(hash_bytes(br#"{"a":1}"#))
        .with_active_time_seconds(0)
        .with_signature(Signature {
            algorithm: "EdDSA".to_string(),
            key_id: Some("did:test:source#keys-1".to_string()),
            value: "manual".to_string(),
        });

    let txn = submit_transaction_with_pat(
        &ClientApiConfig {
            base_url: Some(server.uri()),
            ..Default::default()
        },
        &pat,
        request,
    )
    .await
    .unwrap();

    assert_eq!(txn.id, "txn-pat-1");
    assert_eq!(txn.workstream_id, "wrk-claims");

    let requests = server.received_requests().await.unwrap();
    let submission = requests
        .iter()
        .find(|entry| entry.url.path() == "/v1/transactions")
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&submission.body).unwrap();
    assert_eq!(body["workstreamId"], "wrk-claims");
    assert_eq!(body["sourceDid"], "did:test:source");
    assert_eq!(body["activeTimeSeconds"], 0);
    assert_eq!(body["interactionId"], "int-1");
    assert!(body.get("payloadData").is_none());
    assert!(body.get("sourceCode").is_none());
    assert!(body.get("interactionSourceCode").is_none());
    assert!(body.get("label").is_none());
}

#[tokio::test]
async fn pat_transaction_error_preserves_status_code_and_details() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/transactions"))
        .respond_with(ResponseTemplate::new(409).set_body_json(serde_json::json!({
            "message": "state conflict",
            "code": "STATE_CONFLICT",
            "details": {"stateId": "state-2", "available": []}
        })))
        .mount(&server)
        .await;
    let pat = build_token(serde_json::json!({
        "participant_did":"did:test:source",
        "workstream_id":"wrk-claims"
    }));
    let request = TransactionRequest::new("corr-pat-1", "int-1")
        .unwrap()
        .with_target_did("did:test:target")
        .with_payload_hash(hash_bytes(b"payload"))
        .with_signature(Signature {
            algorithm: "EdDSA".to_string(),
            key_id: Some("did:test:source#keys-1".to_string()),
            value: "manual".to_string(),
        });

    let err = submit_transaction_with_pat(
        &ClientApiConfig {
            base_url: Some(server.uri()),
            ..Default::default()
        },
        &pat,
        request,
    )
    .await
    .unwrap_err();

    assert!(matches!(
        err,
        operon_sdk::OperonError::Api { status, code, message, details }
            if status.as_u16() == 409
                && code.as_deref() == Some("STATE_CONFLICT")
                && message == "state conflict"
                && details == Some(serde_json::json!({"stateId": "state-2", "available": []}))
    ));
}

#[tokio::test]
async fn pat_helpers_validate_signature_and_fetch_workstream_interactions() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/dids/did%3Atest%3Averify/signature/verify"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "valid",
            "did": "did:test:verify",
            "payloadHash": "hash",
            "algorithm": "EdDSA",
            "keyId": "did:test:verify#keys-1"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/workstreams/wrk-claims/interactions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "interactions": [
                {
                    "id": "int-1",
                    "channelId": "wrk-claims",
                    "sourceCode": "PAT-REVIEW"
                },
                {
                    "id": "int-no-source-code",
                    "channelId": "wrk-claims"
                }
            ],
            "totalCount": 2,
            "page": 1,
            "pageSize": 50,
            "hasMore": false
        })))
        .mount(&server)
        .await;

    let pat = build_token(serde_json::json!({"workstream_id":"wrk-claims"}));
    let payload = br#"{"x":1}"#;
    let payload_hash = hash_bytes(payload);
    let headers = std::collections::HashMap::from([
        ("X-Operon-DID".to_string(), "did:test:verify".to_string()),
        ("X-Operon-Payload-Hash".to_string(), payload_hash.clone()),
        ("X-Operon-Signature".to_string(), "sig".to_string()),
        (
            "X-Operon-Signature-KeyId".to_string(),
            "did:test:verify#keys-1".to_string(),
        ),
        ("X-Operon-Signature-Alg".to_string(), "EdDSA".to_string()),
    ]);

    let validation = validate_signature_with_pat(
        &ClientApiConfig {
            base_url: Some(server.uri()),
            ..Default::default()
        },
        &pat,
        payload,
        &headers,
    )
    .await
    .unwrap();
    assert_eq!(validation.status, "valid");

    let interactions = fetch_workstream_interactions(
        &WorkstreamDataConfig {
            base_url: Some(server.uri()),
            ..Default::default()
        },
        &pat,
        None,
    )
    .await
    .unwrap();

    assert_eq!(interactions.interactions.len(), 2);
    assert_eq!(interactions.interactions[0].workstream_id, "wrk-claims");
    assert_eq!(interactions.interactions[1].source_code, None);
    assert_eq!(
        interactions
            .find_interaction_by_source_code(" pat-review ")
            .unwrap()
            .id,
        "int-1"
    );
}
