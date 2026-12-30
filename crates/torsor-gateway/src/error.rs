use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum GatewayError {
    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("anti-bot Argon2id challenge verification failed: {0}")]
    InvalidChallenge(String),

    #[error("anti-bot challenge expired")]
    ChallengeExpired,

    #[error("anti-bot challenge already consumed (replay rejected)")]
    ChallengeReplayed,

    #[error("rate limit exceeded; retry later")]
    RateLimited,

    #[error("faucet is disabled on this network")]
    FaucetDisabled,

    #[error("mining RPC is disabled or restricted to direct loopback clients")]
    MiningRpcDisabled,

    #[error("not found: {0}")]
    NotFound(String),

    #[error("service temporarily unavailable: {0}")]
    ServiceUnavailable(String),

    #[error("internal node error")]
    Internal(String),
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

impl IntoResponse for GatewayError {
    fn into_response(self) -> Response {
        let status = match &self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::InvalidChallenge(_)
            | Self::ChallengeExpired
            | Self::ChallengeReplayed
            | Self::FaucetDisabled
            | Self::MiningRpcDisabled => StatusCode::FORBIDDEN,
            Self::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            Self::ServiceUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        let message = match self {
            Self::Internal(detail) => {
                eprintln!("[torsor-gateway] internal error: {detail}");
                "internal node error".to_string()
            }
            other => other.to_string(),
        };
        (status, Json(ErrorBody { error: message })).into_response()
    }
}

pub type Result<T> = std::result::Result<T, GatewayError>;
