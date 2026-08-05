use reqwest::StatusCode;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum OperonError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("transport error: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("operon api error: {status} - {message}")]
    Api {
        status: StatusCode,
        code: Option<String>,
        message: String,
        details: Option<serde_json::Value>,
    },
    #[error(transparent)]
    Config(#[from] crate::config::ConfigError),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

pub(crate) fn decode_api_error(status: StatusCode, body: Option<String>) -> OperonError {
    if let Some(body) = body {
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(&body) {
            let message = json
                .get("message")
                .and_then(|value| value.as_str())
                .unwrap_or(status.as_str())
                .to_string();
            let code = json
                .get("code")
                .and_then(|value| value.as_str())
                .map(str::to_string);
            let details = json.get("details").or_else(|| json.get("detail")).cloned();
            return OperonError::Api {
                status,
                code,
                message,
                details,
            };
        }
        return OperonError::Api {
            status,
            code: None,
            message: body,
            details: None,
        };
    }

    OperonError::Api {
        status,
        code: None,
        message: status.as_str().to_string(),
        details: None,
    }
}

impl OperonError {
    pub fn validation<T: Into<String>>(message: T) -> Self {
        OperonError::Validation(message.into())
    }
}
