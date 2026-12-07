use reqwest::StatusCode;
use serde_json::{json, Value};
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
            let mut details = json.get("details").or_else(|| json.get("detail")).cloned();
            if let Some(request_id) = json.get("request_id").and_then(Value::as_str) {
                details = Some(match details {
                    Some(Value::Object(mut fields)) => {
                        fields.insert("request_id".into(), request_id.into());
                        Value::Object(fields)
                    }
                    Some(original) => json!({ "details": original, "request_id": request_id }),
                    None => json!({ "request_id": request_id }),
                });
            }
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
    /// Returns the request ID carried by an API error, when available.
    pub fn request_id(&self) -> Option<&str> {
        match self {
            Self::Api {
                details: Some(details),
                ..
            } => details.get("request_id")?.as_str(),
            _ => None,
        }
    }

    pub fn validation<T: Into<String>>(message: T) -> Self {
        OperonError::Validation(message.into())
    }
}
