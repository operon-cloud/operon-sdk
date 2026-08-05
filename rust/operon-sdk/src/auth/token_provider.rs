use std::sync::Arc;

use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::{DateTime, TimeZone, Utc};
use reqwest::{Client, Method, Url};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::config::{ConfigError, OperonConfig};
use crate::errors::{decode_api_error, OperonError};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TokenClaims {
    #[serde(rename = "participant_did", default)]
    pub participant_did: Option<String>,
    #[serde(rename = "participant_name", default)]
    pub participant_name: Option<String>,
    #[serde(rename = "workstream_id", default)]
    pub workstream_id: Option<String>,
    #[serde(rename = "channel_id", default)]
    pub channel_id: Option<String>,
    #[serde(rename = "customer_id", default)]
    pub customer_id: Option<String>,
    #[serde(rename = "workspace_id", default)]
    pub workspace_id: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(rename = "tenant_ids", default)]
    pub tenant_ids: Option<Vec<String>>,
    #[serde(default)]
    pub roles: Option<Vec<String>>,
    #[serde(rename = "member_id", default)]
    pub member_id: Option<String>,
    #[serde(rename = "session_id", default)]
    pub session_id: Option<String>,
    #[serde(rename = "org_id", default)]
    pub org_id: Option<String>,
    #[serde(rename = "participant_id", default)]
    pub participant_id: Option<String>,
    #[serde(rename = "client_id", default)]
    pub client_id: Option<String>,
    #[serde(rename = "azp", default)]
    pub authorized_party: Option<String>,
    #[serde(rename = "exp", default)]
    pub exp: Option<i64>,
}

impl TokenClaims {
    pub fn normalized_workstream_id(&self) -> Option<String> {
        first_non_empty(self.workstream_id.clone(), self.channel_id.clone())
    }
}

#[derive(Debug, Clone)]
pub struct AccessToken {
    pub value: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub participant_did: Option<String>,
    pub participant_name: Option<String>,
    pub workstream_id: Option<String>,
    pub channel_id: Option<String>,
    pub customer_id: Option<String>,
    pub workspace_id: Option<String>,
    pub email: Option<String>,
    pub name: Option<String>,
    pub tenant_ids: Option<Vec<String>>,
    pub roles: Option<Vec<String>>,
    pub member_id: Option<String>,
    pub session_id: Option<String>,
    pub org_id: Option<String>,
    pub participant_id: Option<String>,
    pub client_id: Option<String>,
    pub authorized_party: Option<String>,
    pub exp: Option<i64>,
}

#[async_trait]
pub trait TokenProvider: Send + Sync {
    async fn token(&self) -> Result<AccessToken, OperonError>;

    async fn force_refresh(&self) -> Result<AccessToken, OperonError> {
        self.token().await
    }

    async fn clear(&self) {}
}

#[derive(Clone)]
pub struct ClientCredentialsTokenProvider {
    token_url: Url,
    client_id: String,
    client_secret: String,
    scope: Option<String>,
    audience: Vec<String>,
    http_timeout: std::time::Duration,
    token_leeway: std::time::Duration,
    client: Client,
    cache: Arc<Mutex<Option<AccessToken>>>,
}

impl ClientCredentialsTokenProvider {
    pub fn new(config: OperonConfig, client: Client) -> Result<Self, ConfigError> {
        let token_url = config
            .token_url
            .ok_or(ConfigError::MissingField("token_url"))?;
        let client_id = config
            .client_id
            .ok_or(ConfigError::MissingField("client_id"))?;
        let client_secret = config
            .client_secret
            .ok_or(ConfigError::MissingField("client_secret"))?;

        Ok(Self {
            token_url,
            client_id,
            client_secret,
            scope: config.scope,
            audience: config.audience,
            http_timeout: config.http_timeout,
            token_leeway: config.token_leeway,
            client,
            cache: Arc::new(Mutex::new(None)),
        })
    }

    pub async fn token(&self) -> Result<AccessToken, OperonError> {
        {
            let guard = self.cache.lock().await;
            if let Some(token) = guard.as_ref() {
                if let Some(expires_at) = token.expires_at {
                    if expires_at
                        - chrono::Duration::from_std(self.token_leeway).unwrap_or_default()
                        > Utc::now()
                    {
                        return Ok(token.clone());
                    }
                }
            }
        }

        let fresh = self.fetch_token().await?;
        let mut guard = self.cache.lock().await;
        *guard = Some(fresh.clone());
        Ok(fresh)
    }

    pub async fn clear(&self) {
        let mut guard = self.cache.lock().await;
        *guard = None;
    }

    pub async fn force_refresh(&self) -> Result<AccessToken, OperonError> {
        let fresh = self.fetch_token().await?;
        let mut guard = self.cache.lock().await;
        *guard = Some(fresh.clone());
        Ok(fresh)
    }

    async fn fetch_token(&self) -> Result<AccessToken, OperonError> {
        let request = self.build_request()?;
        let response = self
            .client
            .execute(request)
            .await
            .map_err(OperonError::Transport)?;

        if !response.status().is_success() {
            return Err(decode_api_error(
                response.status(),
                response.text().await.ok(),
            ));
        }

        let payload: TokenResponse = response.json().await.map_err(OperonError::Transport)?;

        let value = payload
            .access_token
            .ok_or_else(|| OperonError::validation("token response missing access_token"))?;

        let expires_in = if payload.expires_in <= 0 {
            60
        } else {
            payload.expires_in
        };
        let expires_at = Utc::now() + chrono::Duration::seconds(expires_in);

        normalize_access_token(AccessToken {
            value,
            expires_at: Some(expires_at),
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
        })
    }

    fn build_request(&self) -> Result<reqwest::Request, OperonError> {
        let mut builder = self.client.request(Method::POST, self.token_url.clone());
        let is_legacy = self.token_url.path().contains("/v1/session/m2m");

        if is_legacy {
            let audience = (!self.audience.is_empty()).then_some(self.audience.clone());
            builder = builder.json(&LegacyBody {
                client_id: self.client_id.clone(),
                client_secret: self.client_secret.clone(),
                grant_type: "client_credentials".to_string(),
                scope: self.scope.clone(),
                audience,
            });
        } else {
            let mut form = vec![("grant_type".to_string(), "client_credentials".to_string())];
            if let Some(scope) = &self.scope {
                form.push(("scope".to_string(), scope.clone()));
            }
            for audience in &self.audience {
                form.push(("audience".to_string(), audience.clone()));
            }

            let credentials = format!("{}:{}", self.client_id, self.client_secret);
            builder = builder.form(&form).header(
                reqwest::header::AUTHORIZATION,
                format!("Basic {}", STANDARD.encode(credentials)),
            );
        }

        builder
            .timeout(self.http_timeout)
            .header(reqwest::header::ACCEPT, "application/json")
            .build()
            .map_err(OperonError::Transport)
    }
}

#[async_trait]
impl TokenProvider for ClientCredentialsTokenProvider {
    async fn token(&self) -> Result<AccessToken, OperonError> {
        ClientCredentialsTokenProvider::token(self).await
    }

    async fn force_refresh(&self) -> Result<AccessToken, OperonError> {
        ClientCredentialsTokenProvider::force_refresh(self).await
    }

    async fn clear(&self) {
        ClientCredentialsTokenProvider::clear(self).await;
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: Option<String>,
    expires_in: i64,
}

#[derive(Serialize)]
struct LegacyBody {
    client_id: String,
    client_secret: String,
    grant_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    audience: Option<Vec<String>>,
}

pub fn decode_token_claims(token: &str) -> TokenClaims {
    let segments: Vec<&str> = token.split('.').collect();
    if segments.len() < 2 {
        return TokenClaims::default();
    }

    let payload = decode_segment(segments[1]);
    let Ok(payload) = payload else {
        return TokenClaims::default();
    };

    let parsed = serde_json::from_slice::<TokenClaims>(&payload);
    let mut claims = parsed.unwrap_or_default();
    if claims.normalized_workstream_id().is_none() {
        claims.workstream_id = None;
        claims.channel_id = None;
    } else if claims.workstream_id.is_none() {
        claims.workstream_id = claims.channel_id.clone();
    }
    claims
}

pub fn claims_expiry(claims: &TokenClaims) -> Option<DateTime<Utc>> {
    claims
        .exp
        .and_then(|value| Utc.timestamp_opt(value, 0).single())
}

pub fn normalize_access_token(input: AccessToken) -> Result<AccessToken, OperonError> {
    let value = input.value.trim().to_string();
    if value.is_empty() {
        return Err(OperonError::validation(
            "token provider returned empty access token",
        ));
    }

    let claims = decode_token_claims(&value);
    let workstream_id = first_non_empty(
        input.workstream_id,
        first_non_empty(input.channel_id, claims.normalized_workstream_id()),
    );
    let exp = input.exp.or(claims.exp);
    let expires_at = input
        .expires_at
        .or_else(|| exp.and_then(|value| Utc.timestamp_opt(value, 0).single()));

    Ok(AccessToken {
        value,
        expires_at,
        participant_did: first_non_empty(input.participant_did, claims.participant_did),
        participant_name: first_non_empty(input.participant_name, claims.participant_name),
        workstream_id: workstream_id.clone(),
        channel_id: workstream_id,
        customer_id: first_non_empty(input.customer_id, claims.customer_id),
        workspace_id: first_non_empty(input.workspace_id, claims.workspace_id),
        email: first_non_empty(input.email, claims.email),
        name: first_non_empty(input.name, claims.name),
        tenant_ids: normalize_optional_values(input.tenant_ids, claims.tenant_ids),
        roles: normalize_optional_values(input.roles, claims.roles),
        member_id: first_non_empty(input.member_id, claims.member_id),
        session_id: first_non_empty(input.session_id, claims.session_id),
        org_id: first_non_empty(input.org_id, claims.org_id),
        participant_id: first_non_empty(input.participant_id, claims.participant_id),
        client_id: first_non_empty(input.client_id, claims.client_id),
        authorized_party: first_non_empty(input.authorized_party, claims.authorized_party),
        exp,
    })
}

fn decode_segment(segment: &str) -> Result<Vec<u8>, base64::DecodeError> {
    URL_SAFE_NO_PAD
        .decode(segment)
        .or_else(|_| STANDARD.decode(segment))
}

fn normalize_values(values: Vec<String>) -> Vec<String> {
    values
        .into_iter()
        .filter_map(|entry| trim_opt(Some(entry)))
        .collect()
}

fn normalize_optional_values(
    values: Option<Vec<String>>,
    fallback: Option<Vec<String>>,
) -> Option<Vec<String>> {
    values.or(fallback).map(normalize_values)
}

fn first_non_empty(primary: Option<String>, fallback: Option<String>) -> Option<String> {
    trim_opt(primary).or_else(|| trim_opt(fallback))
}

fn trim_opt(value: Option<String>) -> Option<String> {
    value.and_then(|entry| {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}
