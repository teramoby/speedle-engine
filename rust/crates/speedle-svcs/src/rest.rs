use axum::{
    extract::Request,
    middleware::Next,
    response::{IntoResponse, Response},
};
use futures::StreamExt;
use http::{header::*, Method, StatusCode};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use speedle_api::{ErrorCode, SpeedleError};
use speedle_runtime::httputils as utils;

pub struct RestError(SpeedleError);
impl From<SpeedleError> for RestError {
    fn from(e: SpeedleError) -> Self {
        Self(e)
    }
}
impl IntoResponse for RestError {
    fn into_response(self) -> Response {
        respond(utils::send_error(&self.0))
    }
}
pub type Reply = Result<Response, RestError>;
pub fn invalid(msg: impl Into<String>) -> SpeedleError {
    SpeedleError::new(ErrorCode::InvalidRequest, msg)
}
pub fn respond(r: utils::HttpResponse) -> Response {
    (r.status, r.headers, r.body).into_response()
}
pub fn ok(value: impl Serialize) -> Reply {
    Ok(respond(utils::send_ok(&value)))
}
pub fn created(value: impl Serialize) -> Reply {
    Ok(respond(utils::send_created(&value)))
}
pub fn deleted() -> Reply {
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn read_body(request: Request, limit: usize) -> Result<Vec<u8>, SpeedleError> {
    let mut stream = request.into_body().into_data_stream();
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| {
            SpeedleError::wrap(e, ErrorCode::InvalidRequest, "unable to read request")
        })?;
        if chunk.len() > limit - body.len() {
            return Err(invalid("request body is too large"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

pub async fn decode<T: DeserializeOwned + Default>(
    request: Request,
    limit: usize,
    message: &str,
) -> Result<T, RestError> {
    let bytes = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        read_body(request, limit),
    )
    .await
    .map_err(|_| invalid("unable to read request"))??;
    // Go's Decoder.Decode consumes the first JSON value and leaves a
    // non-pointer destination at its zero value for a JSON null.
    Ok(
        Option::<T>::deserialize(&mut serde_json::Deserializer::from_slice(&bytes))
            .map_err(|e| {
                if e.is_eof() {
                    let detail = if bytes.iter().all(u8::is_ascii_whitespace) {
                        "EOF"
                    } else {
                        "unexpected EOF"
                    };
                    invalid(format!("{message}: {detail}"))
                } else {
                    SpeedleError::wrap(e, ErrorCode::InvalidRequest, message)
                }
            })?
            .unwrap_or_default(),
    )
}

pub async fn cors(req: Request, next: Next) -> Response {
    let mut res = if req.method() == Method::OPTIONS {
        StatusCode::OK.into_response()
    } else {
        next.run(req).await
    };
    let h = res.headers_mut();
    h.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    h.insert(
        ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("X-Requested-With, Content-Type"),
    );
    h.insert(
        ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET,HEAD,POST,DELETE,OPTIONS"),
    );
    res
}
