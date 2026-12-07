use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use reqwest::Url;
use thiserror::Error;

use crate::auth::TokenProvider;
use crate::models::{canonical_signing_algorithm, ALGORITHM_EDDSA};

pub const DEFAULT_BASE_URL: &str = "https://api.operon.cloud/client-api/";
pub const DEFAULT_TOKEN_URL: &str = "https://auth.operon.cloud/oauth2/token";
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_TOKEN_LEEWAY: Duration = Duration::from_secs(30);
pub const DEFAULT_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct OperonConfig {
    pub base_url: Url,
    pub token_url: Option<Url>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub token_provider: Option<Arc<dyn TokenProvider>>,
    pub scope: Option<String>,
    pub audience: Vec<String>,
    pub http_timeout: Duration,
    pub token_leeway: Duration,
    pub disable_self_sign: bool,
    pub signing_algorithm: String,
    pub session_heartbeat_interval: Duration,
    pub session_heartbeat_timeout: Duration,
    pub session_heartbeat_url: Option<Url>,
}

impl fmt::Debug for OperonConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OperonConfig")
            .field("base_url", &self.base_url)
            .field("token_url", &self.token_url)
            .field("client_id", &self.client_id)
            .field("client_secret_present", &self.client_secret.is_some())
            .field("token_provider_present", &self.token_provider.is_some())
            .field("scope", &self.scope)
            .field("audience", &self.audience)
            .field("http_timeout", &self.http_timeout)
            .field("token_leeway", &self.token_leeway)
            .field("disable_self_sign", &self.disable_self_sign)
            .field("signing_algorithm", &self.signing_algorithm)
            .field(
                "session_heartbeat_interval",
                &self.session_heartbeat_interval,
            )
            .field("session_heartbeat_timeout", &self.session_heartbeat_timeout)
            .field("session_heartbeat_url", &self.session_heartbeat_url)
            .finish()
    }
}

impl OperonConfig {
    pub fn builder() -> OperonConfigBuilder {
        OperonConfigBuilder::default()
    }
}

#[derive(Default)]
pub struct OperonConfigBuilder {
    base_url: Option<String>,
    token_url: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    token_provider: Option<Arc<dyn TokenProvider>>,
    scope: Option<String>,
    audience: Vec<String>,
    audience_configured: bool,
    http_timeout: Option<Duration>,
    token_leeway: Option<Duration>,
    disable_self_sign: bool,
    signing_algorithm: Option<String>,
    session_heartbeat_interval: Option<Duration>,
    session_heartbeat_timeout: Option<Duration>,
    session_heartbeat_url: Option<String>,
}

impl OperonConfigBuilder {
    pub fn base_url(mut self, value: impl AsRef<str>) -> Self {
        self.base_url = Some(value.as_ref().to_string());
        self
    }

    pub fn token_url(mut self, value: impl AsRef<str>) -> Self {
        self.token_url = Some(value.as_ref().to_string());
        self
    }

    pub fn client_id(mut self, value: impl Into<String>) -> Self {
        self.client_id = Some(value.into());
        self
    }

    pub fn client_secret(mut self, value: impl Into<String>) -> Self {
        self.client_secret = Some(value.into());
        self
    }

    pub fn token_provider(mut self, value: Arc<dyn TokenProvider>) -> Self {
        self.token_provider = Some(value);
        self
    }

    pub fn scope(mut self, value: impl Into<String>) -> Self {
        self.scope = Some(value.into());
        self
    }

    pub fn audience<I, S>(mut self, values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let values = values.into_iter().map(Into::into).collect::<Vec<String>>();
        self.audience_configured = !values.is_empty();
        self.audience = values
            .into_iter()
            .map(|entry| entry.trim().to_owned())
            .filter(|entry| !entry.is_empty())
            .collect();
        self
    }

    pub fn http_timeout(mut self, value: Duration) -> Self {
        self.http_timeout = Some(value);
        self
    }

    pub fn token_leeway(mut self, value: Duration) -> Self {
        self.token_leeway = Some(value);
        self
    }

    pub fn disable_self_sign(mut self, value: bool) -> Self {
        self.disable_self_sign = value;
        self
    }

    pub fn signing_algorithm(mut self, value: impl Into<String>) -> Self {
        self.signing_algorithm = Some(value.into());
        self
    }

    pub fn session_heartbeat_interval(mut self, value: Duration) -> Self {
        self.session_heartbeat_interval = Some(value);
        self
    }

    pub fn session_heartbeat_timeout(mut self, value: Duration) -> Self {
        self.session_heartbeat_timeout = Some(value);
        self
    }

    pub fn session_heartbeat_url(mut self, value: impl AsRef<str>) -> Self {
        self.session_heartbeat_url = Some(value.as_ref().to_string());
        self
    }

    pub fn build(self) -> Result<OperonConfig, ConfigError> {
        let base_url = parse_base_url(self.base_url.as_deref().unwrap_or(DEFAULT_BASE_URL))?;
        let explicit_heartbeat_url = self
            .session_heartbeat_url
            .as_deref()
            .map(|value| parse_url("session_heartbeat_url", value))
            .transpose()?;

        let (token_url, client_id, client_secret, token_provider, scope, audience) =
            if let Some(provider) = self.token_provider {
                if self.client_id.is_some()
                    || self.client_secret.is_some()
                    || self.token_url.is_some()
                    || self.scope.is_some()
                    || self.audience_configured
                {
                    return Err(ConfigError::MixedAuthentication);
                }
                (None, None, None, Some(provider), None, Vec::new())
            } else {
                let client_id = required_value(self.client_id, "client_id")?;
                let client_secret = required_value(self.client_secret, "client_secret")?;
                let token_url = parse_url(
                    "token_url",
                    self.token_url.as_deref().unwrap_or(DEFAULT_TOKEN_URL),
                )?;
                let scope = self.scope.and_then(trim_opt);
                (
                    Some(token_url),
                    Some(client_id),
                    Some(client_secret),
                    None,
                    scope,
                    self.audience,
                )
            };

        let algorithm = self
            .signing_algorithm
            .unwrap_or_else(|| ALGORITHM_EDDSA.to_string());
        let signing_algorithm = canonical_signing_algorithm(&algorithm)
            .ok_or_else(|| ConfigError::UnsupportedSigningAlgorithm(algorithm.clone()))?
            .to_string();

        let heartbeat_interval = self
            .session_heartbeat_interval
            .unwrap_or(Duration::from_secs(0));
        let (heartbeat_timeout, heartbeat_url) = if heartbeat_interval > Duration::from_secs(0) {
            let timeout = self
                .session_heartbeat_timeout
                .unwrap_or(DEFAULT_HEARTBEAT_TIMEOUT);
            let url = match explicit_heartbeat_url {
                Some(url) => url,
                None => base_url.join("v2/session/heartbeat").map_err(|source| {
                    ConfigError::InvalidUrl {
                        field: "base_url",
                        value: base_url.to_string(),
                        source: Box::new(source),
                    }
                })?,
            };
            (timeout, Some(url))
        } else {
            (Duration::from_secs(0), None)
        };

        Ok(OperonConfig {
            base_url,
            token_url,
            client_id,
            client_secret,
            token_provider,
            scope,
            audience,
            http_timeout: self.http_timeout.unwrap_or(DEFAULT_TIMEOUT),
            token_leeway: self.token_leeway.unwrap_or(DEFAULT_TOKEN_LEEWAY),
            disable_self_sign: self.disable_self_sign,
            signing_algorithm,
            session_heartbeat_interval: heartbeat_interval,
            session_heartbeat_timeout: heartbeat_timeout,
            session_heartbeat_url: heartbeat_url,
        })
    }
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("missing field: {0}")]
    MissingField(&'static str),
    #[error("invalid {field} URL {value}: {source}")]
    InvalidUrl {
        field: &'static str,
        value: String,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error("token provider cannot be used with client credential settings")]
    MixedAuthentication,
    #[error("unsupported signing algorithm {0}")]
    UnsupportedSigningAlgorithm(String),
}

fn required_value(value: Option<String>, field: &'static str) -> Result<String, ConfigError> {
    value
        .and_then(trim_opt)
        .ok_or(ConfigError::MissingField(field))
}

fn parse_base_url(value: &str) -> Result<Url, ConfigError> {
    let mut parsed = parse_url("base_url", value)?;
    if !parsed.as_str().ends_with('/') {
        parsed.set_path(&format!("{}/", parsed.path()));
    }
    Ok(parsed)
}

fn parse_url(field: &'static str, value: &str) -> Result<Url, ConfigError> {
    let trimmed = value.trim();
    Url::parse(trimmed).map_err(|source| ConfigError::InvalidUrl {
        field,
        value: value.to_string(),
        source: Box::new(source),
    })
}

fn trim_opt(value: String) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}
