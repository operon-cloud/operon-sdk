use std::sync::Arc;

use async_trait::async_trait;
use operon_sdk::config::{ConfigError, OperonConfig};
use operon_sdk::{AccessToken, OperonError, TokenProvider};

struct StaticProvider;

#[async_trait]
impl TokenProvider for StaticProvider {
    async fn token(&self) -> Result<AccessToken, OperonError> {
        Err(OperonError::validation("unused static provider"))
    }
}

#[test]
fn config_defaults() {
    let config = OperonConfig::builder()
        .client_id("client")
        .client_secret("secret")
        .build()
        .unwrap();

    assert_eq!(
        config.base_url.as_str(),
        "https://api.operon.cloud/client-api/"
    );
    assert_eq!(
        config.token_url.as_ref().unwrap().as_str(),
        "https://auth.operon.cloud/oauth2/token"
    );
    assert_eq!(config.client_id.as_deref(), Some("client"));
    assert_eq!(config.client_secret.as_deref(), Some("secret"));
    assert!(config.token_provider.is_none());
    assert_eq!(config.http_timeout.as_secs(), 30);
    assert_eq!(config.token_leeway.as_secs(), 30);
    assert_eq!(config.signing_algorithm, "EdDSA");
    assert_eq!(config.session_heartbeat_interval.as_secs(), 0);
    assert_eq!(config.session_heartbeat_timeout.as_secs(), 0);
    assert!(config.session_heartbeat_url.is_none());
}

#[test]
fn config_accepts_provider_only_authentication() {
    let config = OperonConfig::builder()
        .token_provider(Arc::new(StaticProvider))
        .build()
        .unwrap();

    assert!(config.token_provider.is_some());
    assert!(config.token_url.is_none());
    assert!(config.client_id.is_none());
    assert!(config.client_secret.is_none());
}

#[test]
fn config_rejects_missing_authentication() {
    let err = OperonConfig::builder().build().unwrap_err();
    assert!(matches!(err, ConfigError::MissingField("client_id")));
}

#[test]
fn config_rejects_every_client_credential_setting_with_provider() {
    let cases = [
        "client_id",
        "client_secret",
        "token_url",
        "scope",
        "audience",
    ];

    for field in cases {
        let mut builder = OperonConfig::builder().token_provider(Arc::new(StaticProvider));
        builder = match field {
            "client_id" => builder.client_id("client"),
            "client_secret" => builder.client_secret("secret"),
            "token_url" => builder.token_url("https://auth.example/token"),
            "scope" => builder.scope("transactions:write"),
            "audience" => builder.audience(["client-api"]),
            _ => unreachable!(),
        };

        assert!(
            matches!(builder.build(), Err(ConfigError::MixedAuthentication)),
            "provider mode accepted {field}"
        );
    }

    let blank_audience = OperonConfig::builder()
        .token_provider(Arc::new(StaticProvider))
        .audience([" "])
        .build();
    assert!(matches!(
        blank_audience,
        Err(ConfigError::MixedAuthentication)
    ));
}

#[test]
fn config_returns_typed_url_errors_during_build() {
    let cases = ["base_url", "token_url", "session_heartbeat_url"];

    for field in cases {
        let mut builder = OperonConfig::builder()
            .client_id("client")
            .client_secret("secret");
        builder = match field {
            "base_url" => builder.base_url("not a url"),
            "token_url" => builder.token_url("not a url"),
            "session_heartbeat_url" => builder
                .session_heartbeat_interval(std::time::Duration::from_secs(60))
                .session_heartbeat_url("not a url"),
            _ => unreachable!(),
        };

        let err = builder.build().unwrap_err();
        assert!(
            matches!(err, ConfigError::InvalidUrl { field: actual, .. } if actual == field),
            "unexpected error for {field}: {err}"
        );
    }
}

#[test]
fn config_requires_credentials() {
    let err = OperonConfig::builder()
        .client_secret("secret")
        .build()
        .unwrap_err();
    assert!(matches!(
        err,
        operon_sdk::config::ConfigError::MissingField("client_id")
    ));
}

#[test]
fn config_heartbeat_customisation() {
    let config = OperonConfig::builder()
        .client_id("client")
        .client_secret("secret")
        .session_heartbeat_interval(std::time::Duration::from_secs(60))
        .session_heartbeat_timeout(std::time::Duration::from_secs(5))
        .session_heartbeat_url("https://internal.example.com/hb")
        .build()
        .unwrap();

    assert_eq!(config.session_heartbeat_interval.as_secs(), 60);
    assert_eq!(config.session_heartbeat_timeout.as_secs(), 5);
    assert_eq!(
        config.session_heartbeat_url.unwrap().as_str(),
        "https://internal.example.com/hb"
    );
}

#[test]
fn config_rejects_unsupported_signing_algorithm() {
    let err = OperonConfig::builder()
        .client_id("client")
        .client_secret("secret")
        .signing_algorithm("invalid")
        .build()
        .unwrap_err();

    assert!(matches!(
        err,
        operon_sdk::config::ConfigError::UnsupportedSigningAlgorithm(_)
    ));
}
