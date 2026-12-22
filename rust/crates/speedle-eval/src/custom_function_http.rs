//! HTTP transport for external functions. The optional CA is scoped to
//! direct calls so a function cannot change trust for the delegator.
use crate::custom_function_error::failure;
use reqwest::{Certificate, Client, StatusCode};
use serde_json::Value;
use speedle_api::{
    ext::{CustomerFunctionRequest, CustomerFunctionResponse},
    pms::Function,
    ErrorCode, Result, SpeedleError,
};
use std::time::Duration;

pub const MAX_RESPONSE_BYTES: usize = 1 << 20;

pub async fn call_customer_function(
    f: &Function,
    request: &CustomerFunctionRequest,
) -> Result<Value> {
    call_customer_function_via_delegator("", f, request).await
}
pub async fn call_customer_function_via_delegator(
    endpoint: &str,
    f: &Function,
    request: &CustomerFunctionRequest,
) -> Result<Value> {
    let post = build_request(endpoint, f, request)?;
    let mut response = post.send().await.map_err(transport)?;
    if response.status() != StatusCode::OK {
        return Err(failure(format!(
            "unexpected http status {} returned when calling customer function {}",
            response.status().as_u16(),
            f.name
        )));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(transport)? {
        append_chunk(f, &mut body, &chunk)?;
    }
    decode(f, &body)
}
fn append_chunk(f: &Function, body: &mut Vec<u8>, chunk: &[u8]) -> Result<()> {
    if chunk.len() > MAX_RESPONSE_BYTES.saturating_sub(body.len()) {
        return Err(failure(format!(
            "response of customer function {:?} exceeds {MAX_RESPONSE_BYTES} bytes",
            f.name
        )));
    }
    body.extend_from_slice(chunk);
    Ok(())
}

fn build_request(
    endpoint: &str,
    f: &Function,
    request: &CustomerFunctionRequest,
) -> Result<reqwest::RequestBuilder> {
    let direct = endpoint.is_empty();
    let url = if direct { &f.func_url } else { endpoint };
    let mut builder = Client::builder().timeout(Duration::from_secs(5));
    if direct
        && url
            .get(..6)
            .is_some_and(|s| s.eq_ignore_ascii_case("https:"))
        && !f.ca.is_empty()
    {
        let certs = Certificate::from_pem_bundle(f.ca.as_bytes()).map_err(transport)?;
        if certs.is_empty() {
            return Err(failure("empty CA certificate bundle"));
        }
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }
    let post = builder.build().map_err(transport)?.post(url);
    let post = if direct {
        post.json(request)
    } else {
        #[derive(serde::Serialize)]
        struct Delegated<'a> {
            function: &'a Function,
            request: &'a CustomerFunctionRequest,
        }
        post.json(&Delegated {
            function: f,
            request,
        })
    };
    Ok(post)
}
fn decode(f: &Function, body: &[u8]) -> Result<Value> {
    let reply: CustomerFunctionResponse = serde_json::from_slice(body).map_err(|e| {
        SpeedleError::wrap(
            e,
            ErrorCode::CustomerFuncError,
            "fail to unmarshal response",
        )
    })?;
    if !reply.error.is_empty() {
        return Err(failure(format!(
            "customer function {:?} returns error {:?}",
            f.name, reply.error
        )));
    }
    Ok(reply.result.unwrap_or_default())
}
fn transport(e: reqwest::Error) -> SpeedleError {
    SpeedleError::wrap(
        e.without_url(),
        ErrorCode::CustomerFuncError,
        "failed to do customer function request",
    )
}
