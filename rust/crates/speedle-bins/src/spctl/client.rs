//! PMS REST client. The endpoint, credentials and redirect policy are bound
//! together at construction so a request cannot override the validated origin.
use super::config::Config;
use anyhow::{bail, ensure, Context, Result};
use reqwest::{header, Method, Response, StatusCode};
use std::{fs, time::Duration};
use url::{Host, Url};

pub fn validate_token_transport(url: &Url, token: &str) -> Result<()> {
    if token.is_empty() || url.scheme() == "https" {
        return Ok(());
    }
    ensure!(
        url.scheme() == "http",
        "API tokens require an https:// endpoint (plain HTTP is allowed only for loopback hosts)"
    );
    let local = match url.host() {
        Some(Host::Domain(name)) => name
            .strip_suffix('.')
            .unwrap_or(name)
            .eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => {
            ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v| v.is_loopback())
        }
        None => false,
    };
    ensure!(
        local,
        "refusing to send an API token over insecure HTTP to non-loopback host {:?}; use an https:// endpoint",
        url.host_str().unwrap_or_default()
    );
    Ok(())
}

pub fn get_url(base: &str, paths: &[&str]) -> Result<Url> {
    let mut url = Url::parse(base)?;
    if paths.iter().any(|s| !s.is_empty()) {
        let mut segments = url
            .path_segments_mut()
            .map_err(|_| anyhow::anyhow!("invalid PMS endpoint"))?;
        segments.pop_if_empty();
        for part in paths.iter().flat_map(|s| s.split('/')) {
            match part {
                "" | "." => (),
                ".." => {
                    segments.pop();
                }
                _ => {
                    segments.push(part);
                }
            }
        }
    }
    Ok(url)
}

fn tls(mut builder: reqwest::ClientBuilder, cfg: &Config) -> Result<reqwest::ClientBuilder> {
    ensure!(
        cfg.token.is_empty() || !cfg.skipverify,
        "refusing to send an API token with --skipverify; use --cacert to trust the server certificate"
    );
    builder = builder
        .use_rustls_tls()
        .danger_accept_invalid_certs(cfg.skipverify);
    if !cfg.cacert.is_empty() {
        let pem = fs::read(&cfg.cacert).with_context(|| format!("open {}", cfg.cacert))?;
        let roots = reqwest::Certificate::from_pem_bundle(&pem)?;
        ensure!(
            !roots.is_empty(),
            "no CA certificates found in {}",
            cfg.cacert
        );
        builder = builder.tls_built_in_root_certs(false);
        for ca in roots {
            builder = builder.add_root_certificate(ca);
        }
    }
    if !cfg.cert.is_empty() {
        ensure!(!cfg.key.is_empty(), "TLS KeyFile is not specified");
        let mut pem = fs::read(&cfg.cert).with_context(|| format!("open {}", cfg.cert))?;
        pem.push(b'\n');
        pem.extend(fs::read(&cfg.key).with_context(|| format!("open {}", cfg.key))?);
        builder = builder.identity(reqwest::Identity::from_pem(&pem)?);
    }
    Ok(builder)
}

pub struct Client {
    http: reqwest::Client,
    endpoint: Url,
    token: String,
}

impl Client {
    pub fn new(cfg: &Config) -> Result<Self> {
        let endpoint = Url::parse(&cfg.pms_endpoint).context("Fail to parse URL")?;
        validate_token_transport(&endpoint, &cfg.token)?;
        let mut builder = reqwest::Client::builder().no_proxy();
        if cfg.timeout > 0 {
            builder = builder.timeout(Duration::from_nanos(cfg.timeout as u64));
        }
        if endpoint.scheme() == "https" {
            builder = tls(builder, cfg)?;
        } else if cfg.token.is_empty()
            && std::env::var_os("http_proxy").is_some_and(|v| !v.is_empty())
        {
            let proxy = reqwest::Proxy::http(std::env::var("http_proxy")?)?
                .no_proxy(reqwest::NoProxy::from_env());
            builder = builder.proxy(proxy);
        }
        if !cfg.token.is_empty() {
            builder = builder.redirect(reqwest::redirect::Policy::none());
        }
        Ok(Self {
            http: builder.build()?,
            endpoint,
            token: cfg.token.clone(),
        })
    }

    pub async fn get(&self, paths: &[&str], params: &[(&str, &str)]) -> Result<Vec<u8>> {
        self.request(Method::GET, paths, params, None).await
    }

    pub async fn post(&self, paths: &[&str], payload: Vec<u8>) -> Result<String> {
        let body = self
            .request(Method::POST, paths, &[], Some(payload))
            .await?;
        Ok(String::from_utf8_lossy(&body).into_owned())
    }

    pub async fn delete(&self, paths: &[&str]) -> Result<()> {
        self.request(Method::DELETE, paths, &[], None).await?;
        Ok(())
    }

    /// Build the exact outbound request without performing I/O.
    pub fn build_request(
        &self,
        method: Method,
        paths: &[&str],
        params: &[(&str, &str)],
        body: Option<Vec<u8>>,
    ) -> Result<reqwest::Request> {
        let mut url = get_url(self.endpoint.as_str(), paths)?;
        if !params.is_empty() {
            let mut pairs: Vec<_> = url
                .query_pairs()
                .filter(|(k, _)| !params.iter().any(|(name, _)| k == name))
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            pairs.extend(params.iter().map(|(k, v)| (k.to_string(), v.to_string())));
            pairs.sort_by(|a, b| a.0.cmp(&b.0));
            url.query_pairs_mut().clear().extend_pairs(pairs);
        }
        let mut req = self.http.request(method.clone(), url);
        if !self.token.is_empty() {
            req = req.bearer_auth(&self.token);
        }
        if let Some(payload) = body {
            req = req
                .header(header::CONTENT_TYPE, "application/json")
                .body(payload);
        }
        Ok(req.build()?)
    }

    async fn request(
        &self,
        method: Method,
        paths: &[&str],
        params: &[(&str, &str)],
        body: Option<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        let req = self.build_request(method.clone(), paths, params, body)?;
        let resp = self.http.execute(req).await.map_err(|e| e.without_url())?;
        let status = resp.status();
        match (method.clone(), status) {
            (Method::DELETE, StatusCode::NO_CONTENT) => Ok(vec![]),
            (Method::GET | Method::POST, StatusCode::OK) | (Method::POST, StatusCode::CREATED) => {
                Ok(resp.bytes().await?.to_vec())
            }
            _ if status.is_redirection() && !self.token.is_empty() => {
                if let Some(target) = resp
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| resp.url().join(s).ok())
                {
                    if let Err(e) = validate_token_transport(&target, &self.token) {
                        bail!("{}", redact(&e.to_string(), &self.token))
                    }
                }
                bail!("refusing to send an API token across a redirect ({status})")
            }
            _ => Err(response_error(resp, &method, paths, &self.token).await),
        }
    }
}

pub fn redact(value: &str, token: &str) -> String {
    if token.is_empty() {
        value.into()
    } else {
        value.replace(token, "[redacted]")
    }
}

async fn response_error(
    mut resp: Response,
    method: &Method,
    paths: &[&str],
    token: &str,
) -> anyhow::Error {
    let status = resp.status();
    let mut body = Vec::new();
    const LIMIT: usize = 1 << 20;
    while body.len() < LIMIT {
        let Ok(Some(chunk)) = resp.chunk().await else {
            break;
        };
        body.extend_from_slice(&chunk[..chunk.len().min(LIMIT - body.len())]);
    }
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    let code = json["error"].as_str().unwrap_or_default();
    let retry = resp
        .headers()
        .get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    anyhow::Error::msg(error_message(status, method, paths, code, retry, token))
}

/// Format Cloud and self-hosted PMS failures. Only server-supplied details
/// need redaction: a short token may also occur within the fixed guidance.
pub fn error_message(
    status: StatusCode,
    method: &Method,
    paths: &[&str],
    code: &str,
    retry: &str,
    token: &str,
) -> String {
    let mut message = match (status.as_u16(), code) {
        (401, c) if !c.is_empty() => {
            format!("authentication failed ({status}): check the API token and endpoint")
        }
        (403, "insufficient_scope") => format!(
            "authorization failed ({status}): the API token needs pms:read for reads or pms:write for writes"
        ),
        (404, "not_found" | "service_not_found" | "policy_not_found") => {
            format!("requested resource not found ({status})")
        }
        (409, "service_exists") => format!("service already exists ({status})"),
        (409, "policy_exists") => format!("policy already exists ({status})"),
        (429, "daily_quota_exceeded") => {
            format!("daily quota exceeded ({status}): retry after the quota resets")
        }
        (429, c) if !c.contains("quota") => {
            format!("request rate limited ({status}): retry later with bounded backoff")
        }
        (s, "quota_unavailable") if s != 429 => {
            format!("quota service unavailable ({status}): retry later with bounded backoff")
        }
        (_, c) if c.contains("quota") => {
            format!("quota exceeded ({status}): reduce policy usage before retrying")
        }
        (404, _) if method == Method::GET => format!("{} not found", paths.join(" ")),
        (401 | 403, _) => {
            println!("Authentication or authorization failed. Please specify correct token using '--token' flag.");
            status.to_string()
        }
        (400, c) if !c.is_empty() => format!("{status}: {}", redact(c, token)),
        _ => status.to_string(),
    };
    if status == StatusCode::TOO_MANY_REQUESTS && !retry.is_empty() {
        message.push_str(&format!("; Retry-After: {}", redact(retry, token)));
    }
    message
}
