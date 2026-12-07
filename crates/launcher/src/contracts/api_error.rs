use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Standard JSON error payload returned by `/neosco-launcher/api/v1` endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiErrorBody {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

impl ApiErrorBody {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            details: None,
        }
    }

    pub fn with_details(
        code: impl Into<String>,
        message: impl Into<String>,
        details: Value,
    ) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            details: Some(details),
        }
    }
}

/// HTTP response wrapper pairing a status code with `ApiErrorBody`.
#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: StatusCode,
    pub body: ApiErrorBody,
}

impl ApiError {
    pub fn new(status: StatusCode, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            body: ApiErrorBody::new(code, message),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(self.body)).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_error_body_round_trips() {
        let err = ApiErrorBody::with_details(
            "validation_error",
            "invalid domain",
            serde_json::json!({ "field": "domains" }),
        );
        let json = serde_json::to_string(&err).expect("serialize");
        let parsed: ApiErrorBody = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(err, parsed);

        let minimal = ApiErrorBody::new("not_found", "environment not found");
        let minimal_json = serde_json::to_value(&minimal).expect("serialize");
        assert!(minimal_json.get("details").is_none());
    }
}
