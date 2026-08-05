use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{TimeZone, Utc};
use operon_sdk::auth::{
    decode_token_claims, normalize_access_token, AccessToken, ClientCredentialsTokenProvider,
    TokenProvider,
};
use operon_sdk::config::{ConfigError, OperonConfig};
use operon_sdk::OperonError;
use reqwest::Client;
use tokio::time::sleep;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn build_token(claims: serde_json::Value) -> String {
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#.as_bytes());
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes());
    format!("{header}.{payload}.sig")
}

fn access_token(value: impl Into<String>) -> AccessToken {
    AccessToken {
        value: value.into(),
        expires_at: None,
        participant_did: None,
        participant_name: None,
        workstream_id: None,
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

struct StaticProvider;

#[async_trait]
impl TokenProvider for StaticProvider {
    async fn token(&self) -> Result<AccessToken, OperonError> {
        Ok(access_token("opaque"))
    }
}

#[test]
fn client_credentials_provider_rejects_provider_mode_config() {
    let config = OperonConfig::builder()
        .token_provider(Arc::new(StaticProvider))
        .build()
        .unwrap();

    let result = ClientCredentialsTokenProvider::new(config, Client::new());

    assert!(matches!(
        result,
        Err(ConfigError::MissingField("token_url"))
    ));
}

#[tokio::test]
async fn token_provider_caches_until_expiry() {
    let mock_server = MockServer::start().await;
    let token_url = mock_server.uri() + "/oauth/token";

    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": build_token(serde_json::json!({
                "participant_did":"did:test:123",
                "workstream_id":"wrk-1"
            })),
            "expires_in": 120,
            "token_type": "Bearer"
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = OperonConfig::builder()
        .client_id("client")
        .client_secret("secret")
        .token_url(token_url)
        .build()
        .unwrap();

    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let provider = ClientCredentialsTokenProvider::new(config, client).unwrap();

    let first = provider.token().await.unwrap();
    let second = provider.token().await.unwrap();

    assert_eq!(first.value, second.value);
    assert_eq!(first.participant_did.as_deref(), Some("did:test:123"));
    assert_eq!(first.workstream_id.as_deref(), Some("wrk-1"));
}

#[tokio::test]
async fn token_provider_refreshes_when_expired() {
    let mock_server = MockServer::start().await;
    let token_url = mock_server.uri() + "/oauth/token";

    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": build_token(serde_json::json!({})),
            "expires_in": 1,
            "token_type": "Bearer"
        })))
        .expect(2)
        .mount(&mock_server)
        .await;

    let config = OperonConfig::builder()
        .client_id("client")
        .client_secret("secret")
        .token_url(token_url)
        .token_leeway(Duration::from_secs(1))
        .build()
        .unwrap();

    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let provider = ClientCredentialsTokenProvider::new(config, client).unwrap();

    let _first = provider.token().await.unwrap();
    sleep(Duration::from_secs(2)).await;
    let _second = provider.token().await.unwrap();
}

#[tokio::test]
async fn token_provider_force_refresh_bypasses_cache() {
    let mock_server = MockServer::start().await;
    let token_url = mock_server.uri() + "/oauth/token";

    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": build_token(serde_json::json!({"nonce":"one"})),
            "expires_in": 300,
            "token_type": "Bearer"
        })))
        .expect(2)
        .mount(&mock_server)
        .await;

    let config = OperonConfig::builder()
        .client_id("client")
        .client_secret("secret")
        .token_url(token_url)
        .build()
        .unwrap();

    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let provider = ClientCredentialsTokenProvider::new(config, client).unwrap();

    let _ = provider.token().await.unwrap();
    let _ = provider.force_refresh().await.unwrap();

    let requests = mock_server.received_requests().await.unwrap();
    let hits = requests
        .iter()
        .filter(|req| req.url.path() == "/oauth/token")
        .count();
    assert!(hits >= 2);
}

#[test]
fn normalize_access_token_rejects_blank_bearer() {
    let err = normalize_access_token(access_token("  ")).unwrap_err();
    assert!(
        matches!(err, OperonError::Validation(message) if message.contains("empty access token"))
    );
}

#[test]
fn normalize_access_token_falls_back_to_all_jwt_claims() {
    let exp = 1_924_992_000;
    let jwt = build_token(serde_json::json!({
        "participant_did": " did:test:jwt ",
        "participant_id": " participant-jwt ",
        "participant_name": " Participant JWT ",
        "workstream_id": " workstream-jwt ",
        "channel_id": " ignored-channel ",
        "customer_id": " customer-jwt ",
        "workspace_id": " workspace-jwt ",
        "email": " jwt@example.com ",
        "name": " JWT User ",
        "tenant_ids": [" tenant-a ", "", "tenant-b"],
        "roles": [" operator ", " "],
        "member_id": " member-jwt ",
        "session_id": " session-jwt ",
        "org_id": " org-jwt ",
        "client_id": " client-jwt ",
        "azp": " party-jwt ",
        "exp": exp
    }));

    let token = normalize_access_token(access_token(jwt.clone())).unwrap();

    assert_eq!(token.value, jwt);
    assert_eq!(token.participant_did.as_deref(), Some("did:test:jwt"));
    assert_eq!(token.participant_id.as_deref(), Some("participant-jwt"));
    assert_eq!(token.participant_name.as_deref(), Some("Participant JWT"));
    assert_eq!(token.workstream_id.as_deref(), Some("workstream-jwt"));
    assert_eq!(token.channel_id.as_deref(), Some("workstream-jwt"));
    assert_eq!(token.customer_id.as_deref(), Some("customer-jwt"));
    assert_eq!(token.workspace_id.as_deref(), Some("workspace-jwt"));
    assert_eq!(token.email.as_deref(), Some("jwt@example.com"));
    assert_eq!(token.name.as_deref(), Some("JWT User"));
    assert_eq!(
        token.tenant_ids.as_deref(),
        Some(["tenant-a".to_string(), "tenant-b".to_string()].as_slice())
    );
    assert_eq!(
        token.roles.as_deref(),
        Some(["operator".to_string()].as_slice())
    );
    assert_eq!(token.member_id.as_deref(), Some("member-jwt"));
    assert_eq!(token.session_id.as_deref(), Some("session-jwt"));
    assert_eq!(token.org_id.as_deref(), Some("org-jwt"));
    assert_eq!(token.client_id.as_deref(), Some("client-jwt"));
    assert_eq!(token.authorized_party.as_deref(), Some("party-jwt"));
    assert_eq!(token.exp, Some(exp));
    assert_eq!(token.expires_at, Utc.timestamp_opt(exp, 0).single());
}

#[test]
fn normalize_access_token_prefers_explicit_metadata() {
    let jwt = build_token(serde_json::json!({
        "participant_did": "did:test:jwt",
        "participant_name": "JWT Name",
        "workstream_id": "workstream-jwt",
        "tenant_ids": ["jwt-tenant"],
        "roles": ["jwt-role"],
        "exp": 1_924_992_000
    }));
    let explicit_expiry = Utc.timestamp_opt(1_800_000_000, 0).single().unwrap();
    let mut input = access_token(format!("  {jwt}  "));
    input.expires_at = Some(explicit_expiry);
    input.participant_did = Some(" did:test:explicit ".to_string());
    input.participant_name = Some(" Explicit Name ".to_string());
    input.workstream_id = Some(" workstream-explicit ".to_string());
    input.channel_id = Some(" channel-explicit ".to_string());
    input.tenant_ids = Some(vec![]);
    input.roles = Some(vec![" explicit-role ".to_string(), " ".to_string()]);
    input.exp = Some(1_700_000_000);

    let token = normalize_access_token(input).unwrap();

    assert_eq!(token.value, jwt);
    assert_eq!(token.participant_did.as_deref(), Some("did:test:explicit"));
    assert_eq!(token.participant_name.as_deref(), Some("Explicit Name"));
    assert_eq!(token.workstream_id.as_deref(), Some("workstream-explicit"));
    assert_eq!(token.channel_id.as_deref(), Some("workstream-explicit"));
    assert_eq!(token.tenant_ids, Some(vec![]));
    assert_eq!(token.roles, Some(vec!["explicit-role".to_string()]));
    assert_eq!(token.exp, Some(1_700_000_000));
    assert_eq!(token.expires_at, Some(explicit_expiry));
}

#[test]
fn normalize_access_token_uses_jwt_for_blank_or_absent_metadata() {
    let jwt = build_token(serde_json::json!({
        "participant_did": "did:test:fallback",
        "roles": ["jwt-role"]
    }));
    let mut input = access_token(jwt);
    input.participant_did = Some("   ".to_string());

    let token = normalize_access_token(input).unwrap();

    assert_eq!(token.participant_did.as_deref(), Some("did:test:fallback"));
    assert_eq!(token.roles, Some(vec!["jwt-role".to_string()]));
    assert!(token.tenant_ids.is_none());
}

#[test]
fn normalize_access_token_accepts_opaque_bearer_without_expiration() {
    let mut input = access_token(" opaque-bearer ");
    input.participant_did = Some(" did:test:opaque ".to_string());

    let token = normalize_access_token(input).unwrap();

    assert_eq!(token.value, "opaque-bearer");
    assert_eq!(token.participant_did.as_deref(), Some("did:test:opaque"));
    assert!(token.expires_at.is_none());
    assert!(token.exp.is_none());
}

#[test]
fn decode_token_claims_falls_back_to_channel_id() {
    let token = build_token(serde_json::json!({
        "channel_id": "wrk-legacy",
        "participant_did": "did:test:legacy",
        "participant_id": "part-1",
        "client_id": "cli-1",
        "azp": "azp-1",
        "exp": 1924992000
    }));

    let claims = decode_token_claims(&token);
    assert_eq!(
        claims.normalized_workstream_id().as_deref(),
        Some("wrk-legacy")
    );
    assert_eq!(claims.participant_did.as_deref(), Some("did:test:legacy"));
}
