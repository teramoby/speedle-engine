//! Transport-neutral REST responses, using the same status and header types
//! as reqwest and the shared HTTP stack.
use reqwest::{
    header::{HeaderMap, HeaderValue, CONTENT_TYPE, WWW_AUTHENTICATE},
    StatusCode,
};
use serde::{Deserialize, Serialize};
use speedle_api::{
    ads::{Subject, PRINCIPAL_TYPE_USER},
    ErrorCode, Result, SpeedleError,
};

pub const POLICY_MGMT_PATH: &str = "/policy-mgmt/v1/";
pub const POLICY_ATZ_PATH: &str = "/authz-check/v1/";
pub const PRINCIPALS_HEADER: &str = "Speedle-Principals";
pub const JSON_CONTENT_TYPE: &str = "application/json; charset=UTF-8";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

pub fn error_code_to_http_status(code: ErrorCode) -> StatusCode {
    match code {
        ErrorCode::EntityNotFound => StatusCode::NOT_FOUND,
        ErrorCode::EntityAlreadyExists => StatusCode::CONFLICT,
        ErrorCode::InvalidRequest => StatusCode::BAD_REQUEST,
        ErrorCode::ExceedLimit => StatusCode::FORBIDDEN,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}
pub fn send_response<T: Serialize + ?Sized>(status: StatusCode, value: &T) -> HttpResponse {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(JSON_CONTENT_TYPE));
    let (status, body) = if status == StatusCode::NO_CONTENT {
        (status, vec![])
    } else {
        match serde_json::to_vec(value) {
            Ok(bytes) => (status, bytes),
            Err(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                br#"{"error":"SPDL-1005 failed to encode response"}"#.to_vec(),
            ),
        }
    };
    HttpResponse {
        status,
        headers,
        body,
    }
}
pub fn send_error(error: &SpeedleError) -> HttpResponse {
    send_response(
        error_code_to_http_status(error.code()),
        &ErrorResponse {
            error: error.to_string(),
        },
    )
}
pub fn send_ok<T: Serialize + ?Sized>(value: &T) -> HttpResponse {
    send_response(StatusCode::OK, value)
}
pub fn send_created<T: Serialize + ?Sized>(value: &T) -> HttpResponse {
    send_response(StatusCode::CREATED, value)
}
pub fn send_bad_request<T: Serialize + ?Sized>(value: &T) -> HttpResponse {
    send_response(StatusCode::BAD_REQUEST, value)
}
pub fn send_internal_error<T: Serialize + ?Sized>(value: &T) -> HttpResponse {
    send_response(StatusCode::INTERNAL_SERVER_ERROR, value)
}
pub fn send_empty_list() -> HttpResponse {
    send_ok(&Vec::<()>::new())
}
pub fn send_page_not_found() -> HttpResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    HttpResponse {
        status: StatusCode::NOT_FOUND,
        headers,
        body: vec![b'\n'],
    }
}
fn header(value: &str) -> Result<HeaderValue> {
    HeaderValue::from_bytes(value.as_bytes())
        .map_err(|_| SpeedleError::new(ErrorCode::InvalidRequest, "invalid HTTP header value"))
}
fn challenge(scheme: &str, fields: &[(&str, &str)]) -> Result<HttpResponse> {
    let mut value = scheme.to_owned();
    for (k, v) in fields.iter().filter(|(_, v)| !v.is_empty()) {
        value.push_str(if value.len() == scheme.len() {
            " "
        } else {
            ", "
        });
        let escaped = v.replace('\\', "\\\\").replace('"', "\\\"");
        value.push_str(&format!("{k}=\"{escaped}\""));
    }
    let mut headers = HeaderMap::new();
    headers.insert(WWW_AUTHENTICATE, header(&value)?);
    Ok(HttpResponse {
        status: StatusCode::UNAUTHORIZED,
        headers,
        body: vec![],
    })
}
pub fn send_basic_auth_error(realm: &str) -> Result<HttpResponse> {
    challenge("Basic", &[("realm", realm)])
}
pub fn send_bearer_auth_error(realm: &str, error: &str, description: &str) -> Result<HttpResponse> {
    challenge(
        "Bearer",
        &[
            ("realm", realm),
            ("error", error),
            ("error_description", description),
        ],
    )
}

/// Match the exact media type before any charset parameters.
pub fn verify_content_type(
    headers: &HeaderMap,
    expected: &[&str],
) -> std::result::Result<(), StatusCode> {
    let media = headers
        .get(CONTENT_TYPE)
        .and_then(|s| s.to_str().ok())
        .and_then(|s| s.split(';').next())
        .map(str::trim)
        .unwrap_or_default();
    if !media.is_empty() && expected.contains(&media) {
        Ok(())
    } else {
        Err(StatusCode::UNSUPPORTED_MEDIA_TYPE)
    }
}

/// PMS treats the first header as a single opaque creator name.
pub fn extract_speedle_principals(headers: &HeaderMap) -> Option<&str> {
    std::str::from_utf8(headers.get(PRINCIPALS_HEADER)?.as_bytes())
        .ok()
        .filter(|s| !s.is_empty())
}
pub fn encode_speedle_principals(subject: &Subject) -> Result<Option<HeaderValue>> {
    subject
        .principals
        .iter()
        .find(|p| p.principal_type == PRINCIPAL_TYPE_USER)
        .map(|p| header(&p.name))
        .transpose()
}
pub fn set_speedle_principals(headers: &mut HeaderMap, subject: &Subject) -> Result<()> {
    if let Some(value) = encode_speedle_principals(subject)? {
        headers.insert("speedle-principals", value);
    } else {
        headers.remove(PRINCIPALS_HEADER);
    }
    Ok(())
}
