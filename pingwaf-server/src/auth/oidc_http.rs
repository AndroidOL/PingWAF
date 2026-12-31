//! Controlled HTTP client adapter for the `openidconnect`/`oauth2` crates.
//!
//! The adapter is the only way OIDC protocol requests reach the network: it
//! wraps the shared `net_policy::build_http_client` client so DNS validation,
//! IP pinning, proxy/redirect suppression, timeouts and response size limits
//! stay under PingWAF control.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use openidconnect::{AsyncHttpClient, HttpRequest, HttpResponse};
use url::Url;

use crate::net_policy;

pub const MAX_RESPONSE_BYTES: usize = 1_048_576;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

fn reqwest_error_message(context: &str, error: &reqwest::Error) -> String {
    let mut message = format!("{context}: {error}");
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        let detail = cause.to_string();
        if !detail.is_empty() && !message.contains(&detail) {
            message.push_str(": ");
            message.push_str(&detail);
        }
        source = cause.source();
    }
    message
}

#[derive(Debug)]
pub struct OidcHttpError(pub String);

impl std::fmt::Display for OidcHttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for OidcHttpError {}

#[derive(Debug, Clone, Copy)]
pub struct OidcHttpPolicy {
    pub allow_insecure_http: bool,
    pub allow_private_network: bool,
    pub loopback_only_http: bool,
}

/// Validates an OIDC endpoint URL before it is sent through the controlled
/// client. `openidconnect` may issue requests for URLs taken directly from a
/// discovery document (for example the automatic JWKS fetch), so validating
/// inside the adapter closes that gap in addition to caller-side checks.
pub fn validate_endpoint_url(
    raw: &str,
    policy: OidcHttpPolicy,
    label: &str,
) -> Result<Url, String> {
    let url = Url::parse(raw)
        .map_err(|_| format!("OIDC {label} is not a valid URL"))?;
    if url.scheme() == "http" {
        if !policy.allow_insecure_http {
            return Err(format!(
                "OIDC {label} must use HTTPS (HTTP requires allow_insecure_http)"
            ));
        }
        if policy.loopback_only_http
            && !url
                .host_str()
                .is_some_and(crate::auth_center::settings::is_loopback_host)
        {
            return Err(format!(
                "OIDC {label} must use loopback HTTP when loopback-only HTTP is enforced"
            ));
        }
    } else if url.scheme() != "https" {
        return Err(format!(
            "OIDC {label} must use HTTPS (HTTP requires allow_insecure_http)"
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!("OIDC {label} must not include credentials"));
    }
    let host = url
        .host_str()
        .ok_or_else(|| format!("OIDC {label} has no host"))?;
    net_policy::validate_host_literal(
        host,
        policy.allow_private_network,
        label,
    )
    .map_err(|message| format!("OIDC {message}"))?;
    Ok(url)
}

pub struct OidcHttpClient {
    client: reqwest::Client,
    policy: OidcHttpPolicy,
    last_status: Arc<Mutex<Option<reqwest::StatusCode>>>,
    last_body: Arc<Mutex<Option<Vec<u8>>>>,
    capture_body: bool,
}

impl OidcHttpClient {
    pub fn new(policy: OidcHttpPolicy) -> Result<Self, String> {
        Self::with_timeout(policy, REQUEST_TIMEOUT)
    }

    fn with_timeout(
        policy: OidcHttpPolicy,
        timeout: Duration,
    ) -> Result<Self, String> {
        let client = net_policy::build_http_client(
            policy.allow_private_network,
            timeout,
        )?;
        Ok(Self {
            client,
            policy,
            last_status: Arc::new(Mutex::new(None)),
            last_body: Arc::new(Mutex::new(None)),
            capture_body: false,
        })
    }

    /// Builds a client that also retains the last response body so callers
    /// can apply PingWAF-specific checks (for example `key_ops` filtering on
    /// JWKS keys) without issuing a second request.
    pub fn new_capturing(policy: OidcHttpPolicy) -> Result<Self, String> {
        let mut client = Self::new(policy)?;
        client.capture_body = true;
        Ok(client)
    }

    pub fn last_status(&self) -> Option<reqwest::StatusCode> {
        *self
            .last_status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn take_last_body(&self) -> Option<Vec<u8>> {
        self.last_body
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }

    fn set_last_status(&self, status: Option<reqwest::StatusCode>) {
        *self
            .last_status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = status;
    }

    fn set_last_body(&self, body: &[u8]) {
        if !self.capture_body {
            return;
        }
        *self
            .last_body
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(body.to_vec());
    }

    async fn execute(
        &self,
        request: HttpRequest,
    ) -> Result<HttpResponse, OidcHttpError> {
        self.set_last_status(None);
        let method = reqwest::Method::from_bytes(
            request.method().as_str().as_bytes(),
        )
        .map_err(|_| OidcHttpError("OIDC request method invalid".into()))?;
        let raw_url = request.uri().to_string();
        let validated =
            validate_endpoint_url(&raw_url, self.policy, "request URL")
                .map_err(OidcHttpError)?;
        let url = reqwest::Url::parse(validated.as_str())
            .map_err(|_| OidcHttpError("OIDC request URL invalid".into()))?;
        let mut builder = self.client.request(method, url);
        for (name, value) in request.headers() {
            let header_name = reqwest::header::HeaderName::from_bytes(
                name.as_str().as_bytes(),
            )
            .map_err(|_| OidcHttpError("OIDC request header invalid".into()))?;
            let header_value =
                reqwest::header::HeaderValue::from_bytes(value.as_bytes())
                    .map_err(|_| {
                        OidcHttpError("OIDC request header invalid".into())
                    })?;
            builder = builder.header(header_name, header_value);
        }
        let response =
            builder
                .body(request.into_body())
                .send()
                .await
                .map_err(|err| {
                    OidcHttpError(reqwest_error_message(
                        "OIDC request failed",
                        &err,
                    ))
                })?;
        let status = response.status();
        self.set_last_status(Some(status));
        let mut headers = openidconnect::http::HeaderMap::new();
        for (name, value) in response.headers() {
            let header_name = openidconnect::http::HeaderName::from_bytes(
                name.as_str().as_bytes(),
            )
            .map_err(|_| {
                OidcHttpError("OIDC response header invalid".into())
            })?;
            let header_value =
                openidconnect::http::HeaderValue::from_bytes(value.as_bytes())
                    .map_err(|_| {
                        OidcHttpError("OIDC response header invalid".into())
                    })?;
            headers.append(header_name, header_value);
        }
        let body = limited_body(response).await?;
        self.set_last_body(&body);
        let mut output = HttpResponse::new(body);
        *output.status_mut() =
            openidconnect::http::StatusCode::from_u16(status.as_u16())
                .map_err(|_| {
                    OidcHttpError("OIDC response status invalid".into())
                })?;
        *output.headers_mut() = headers;
        Ok(output)
    }
}

async fn limited_body(
    mut response: reqwest::Response,
) -> Result<Vec<u8>, OidcHttpError> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|err| {
        OidcHttpError(reqwest_error_message("OIDC response read failed", &err))
    })? {
        if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(OidcHttpError("response is too large".into()));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

impl<'c> AsyncHttpClient<'c> for OidcHttpClient {
    type Error = OidcHttpError;
    type Future = Pin<
        Box<dyn Future<Output = Result<HttpResponse, Self::Error>> + Send + 'c>,
    >;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(async move { self.execute(request).await })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    use axum::body::Bytes;
    use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
    use axum::routing::{get, post};
    use axum::Router;

    use super::*;

    fn loopback_policy(allow_private_network: bool) -> OidcHttpPolicy {
        OidcHttpPolicy {
            allow_insecure_http: true,
            allow_private_network,
            loopback_only_http: false,
        }
    }

    fn get_request(url: String) -> HttpRequest {
        let mut request = HttpRequest::new(Vec::new());
        *request.method_mut() = Method::GET;
        *request.uri_mut() = url.parse().unwrap();
        request
    }

    async fn spawn_mock(app: Router) -> String {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn normal_request_preserves_method_headers_status_and_body() {
        let app = Router::new().route(
            "/echo",
            post(|headers: HeaderMap, body: Bytes| async move {
                let request_header = headers
                    .get("x-odc-request")
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default();
                let mut response_headers = HeaderMap::new();
                response_headers.insert(
                    header::HeaderName::from_static("x-odc-response"),
                    HeaderValue::from_static("response-value"),
                );
                let body = format!(
                    "POST|{request_header}|{}",
                    String::from_utf8_lossy(&body)
                );
                (StatusCode::CREATED, response_headers, body)
            }),
        );
        let base = spawn_mock(app).await;
        let client =
            OidcHttpClient::new_capturing(loopback_policy(true)).unwrap();
        let mut request = HttpRequest::new(b"payload".to_vec());
        *request.method_mut() = Method::POST;
        *request.uri_mut() = format!("{base}/echo").parse().unwrap();
        request
            .headers_mut()
            .insert("x-odc-request", HeaderValue::from_static("request-value"));
        let response = client.call(request).await.unwrap();
        assert_eq!(response.status().as_u16(), 201);
        assert_eq!(
            response
                .headers()
                .get("x-odc-response")
                .and_then(|value| value.to_str().ok()),
            Some("response-value")
        );
        let expected_body = b"POST|request-value|payload".to_vec();
        assert_eq!(response.body(), &expected_body);
        assert_eq!(
            client.last_status().map(|status| status.as_u16()),
            Some(201)
        );
        assert_eq!(client.take_last_body(), Some(expected_body));
        assert_eq!(client.take_last_body(), None);
    }

    #[tokio::test]
    async fn error_status_headers_and_body_are_returned_without_mapping_to_error(
    ) {
        let app = Router::new().route(
            "/error",
            get(|| async {
                let mut headers = HeaderMap::new();
                headers
                    .insert(header::RETRY_AFTER, HeaderValue::from_static("7"));
                (StatusCode::BAD_GATEWAY, headers, "upstream error")
            }),
        );
        let base = spawn_mock(app).await;
        let client = OidcHttpClient::new(loopback_policy(true)).unwrap();
        let response = client
            .call(get_request(format!("{base}/error")))
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 502);
        assert_eq!(
            response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            Some("7")
        );
        assert_eq!(response.body().as_slice(), b"upstream error");
        assert_eq!(
            client.last_status().map(|status| status.as_u16()),
            Some(502)
        );
        assert_eq!(client.take_last_body(), None);
    }

    #[tokio::test]
    async fn connection_failure_is_reported_as_adapter_error() {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let client = OidcHttpClient::new(loopback_policy(true)).unwrap();
        let err = client
            .call(get_request(format!("http://{addr}/unreachable")))
            .await
            .unwrap_err();
        assert!(err.0.contains("OIDC request failed"), "{err:?}");
        assert_eq!(client.last_status(), None);
    }

    #[tokio::test]
    async fn request_timeout_is_enforced() {
        let app = Router::new().route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(2)).await;
                "late"
            }),
        );
        let base = spawn_mock(app).await;
        let client = OidcHttpClient::with_timeout(
            loopback_policy(true),
            Duration::from_millis(100),
        )
        .unwrap();
        let started = Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            client.call(get_request(format!("{base}/slow"))),
        )
        .await
        .expect("adapter timeout should fire before the test guard");
        let err = result.unwrap_err();
        assert!(err.0.contains("OIDC request failed"), "{err:?}");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "request timeout took too long: {:?}",
            started.elapsed()
        );
        assert_eq!(client.last_status(), None);
    }

    #[tokio::test]
    async fn oversized_response_is_rejected() {
        let app = Router::new().route(
            "/big",
            get(|| async { "x".repeat(MAX_RESPONSE_BYTES + 1) }),
        );
        let base = spawn_mock(app).await;
        let client = OidcHttpClient::new(loopback_policy(true)).unwrap();
        let err = client
            .call(get_request(format!("{base}/big")))
            .await
            .unwrap_err();
        assert!(err.0.contains("too large"), "{err:?}");
    }

    #[tokio::test]
    async fn redirect_response_is_returned_and_not_followed() {
        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_hits_handler = target_hits.clone();
        let target_app = Router::new().route(
            "/landing",
            get(move || {
                let hits = target_hits_handler.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    "landed"
                }
            }),
        );
        let target_base = spawn_mock(target_app).await;
        let location = format!("{target_base}/landing");
        let redirect_location = location.clone();
        let redirect_app = Router::new().route(
            "/start",
            get(move || {
                let location = redirect_location.clone();
                async move {
                    let mut headers = HeaderMap::new();
                    headers.insert(
                        header::LOCATION,
                        HeaderValue::from_str(&location).unwrap(),
                    );
                    (StatusCode::FOUND, headers)
                }
            }),
        );
        let redirect_base = spawn_mock(redirect_app).await;
        let client = OidcHttpClient::new(loopback_policy(true)).unwrap();
        let response = client
            .call(get_request(format!("{redirect_base}/start")))
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 302);
        assert_eq!(
            response
                .headers()
                .get(header::LOCATION)
                .and_then(|value| value.to_str().ok()),
            Some(location.as_str())
        );
        assert_eq!(
            target_hits.load(Ordering::SeqCst),
            0,
            "redirect target must not be requested"
        );
    }

    #[tokio::test]
    async fn endpoint_policy_rejects_loopback_private_metadata_and_insecure_http(
    ) {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_handler = hits.clone();
        let app = Router::new().route(
            "/probe",
            get(move || {
                let hits = hits_handler.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    "ok"
                }
            }),
        );
        let base = spawn_mock(app).await;

        let private_blocked =
            OidcHttpClient::new(loopback_policy(false)).unwrap();
        let err = private_blocked
            .call(get_request(format!("{base}/probe")))
            .await
            .unwrap_err();
        assert!(err.0.contains("private network"), "{err:?}");
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        let https_required = OidcHttpClient::new(OidcHttpPolicy {
            allow_insecure_http: false,
            allow_private_network: true,
            loopback_only_http: false,
        })
        .unwrap();
        let err = https_required
            .call(get_request(format!("{base}/probe")))
            .await
            .unwrap_err();
        assert!(err.0.contains("must use HTTPS"), "{err:?}");

        let metadata_blocked = OidcHttpClient::new(OidcHttpPolicy {
            allow_insecure_http: true,
            allow_private_network: true,
            loopback_only_http: false,
        })
        .unwrap();
        let err = metadata_blocked
            .call(get_request(
                "http://169.254.169.254/latest/meta-data".to_string(),
            ))
            .await
            .unwrap_err();
        assert!(err.0.contains("link-local"), "{err:?}");

        let loopback_only = OidcHttpClient::new(OidcHttpPolicy {
            allow_insecure_http: true,
            allow_private_network: true,
            loopback_only_http: true,
        })
        .unwrap();
        let err = loopback_only
            .call(get_request("http://example.com/token".to_string()))
            .await
            .unwrap_err();
        assert!(err.0.contains("loopback HTTP"), "{err:?}");
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    async fn private_dns_hostname() -> Option<String> {
        let mut candidates = vec!["localhost.localdomain".to_string()];
        if let Ok(hosts) = std::fs::read_to_string("/etc/hosts") {
            for line in hosts.lines() {
                let line = line.split('#').next().unwrap_or_default();
                let mut parts = line.split_whitespace();
                let Some(ip_text) = parts.next() else {
                    continue;
                };
                let Ok(ip) = ip_text.parse::<std::net::IpAddr>() else {
                    continue;
                };
                if crate::net_policy::validate_ip(ip, false).is_ok() {
                    continue;
                }
                for host in parts {
                    if host.contains('.')
                        && crate::net_policy::validate_host_literal(
                            host, false, "test",
                        )
                        .is_ok()
                    {
                        candidates.push(host.to_string());
                    }
                }
            }
        }
        for host in candidates {
            if crate::net_policy::validate_host_literal(&host, false, "test")
                .is_err()
            {
                continue;
            }
            let Ok(resolved) =
                tokio::net::lookup_host((host.as_str(), 80)).await
            else {
                continue;
            };
            let addresses: Vec<_> = resolved.collect();
            if !addresses.is_empty()
                && addresses.iter().any(|addr| {
                    crate::net_policy::validate_ip(addr.ip(), false).is_err()
                })
            {
                return Some(host);
            }
        }
        None
    }

    #[tokio::test]
    async fn hostname_resolving_to_private_is_rejected_before_network() {
        let Some(host) = private_dns_hostname().await else {
            return;
        };
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_handler = hits.clone();
        let app = Router::new().route(
            "/probe",
            get(move || {
                let hits = hits_handler.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    "ok"
                }
            }),
        );
        let base = spawn_mock(app).await;
        let port = Url::parse(&base).unwrap().port().unwrap();
        let client = OidcHttpClient::new(loopback_policy(false)).unwrap();
        let err = client
            .call(get_request(format!("http://{host}:{port}/probe")))
            .await
            .unwrap_err();
        assert!(err.0.contains("private network"), "{err:?}");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "private DNS answer must not reach the target"
        );
    }

    #[tokio::test]
    async fn environment_proxy_does_not_affect_request_path() {
        let _env_guard = crate::net_policy::ENV_PROXY_TEST_LOCK.lock().await;
        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_hits_handler = target_hits.clone();
        let target_app = Router::new().route(
            "/probe",
            get(move || {
                let hits = target_hits_handler.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    "direct"
                }
            }),
        );
        let target_base = spawn_mock(target_app).await;

        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let proxy_hits_handler = proxy_hits.clone();
        let proxy_app = Router::new().route(
            "/probe",
            get(move || {
                let hits = proxy_hits_handler.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    "proxied"
                }
            }),
        );
        let proxy_base = spawn_mock(proxy_app).await;

        let env_keys = [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
            "NO_PROXY",
            "no_proxy",
        ];
        let saved: Vec<(&str, Option<std::ffi::OsString>)> = env_keys
            .iter()
            .map(|key| (*key, std::env::var_os(key)))
            .collect();
        for key in env_keys {
            std::env::remove_var(key);
        }
        for key in [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            std::env::set_var(key, &proxy_base);
        }
        let client = OidcHttpClient::new(loopback_policy(true)).unwrap();
        for (key, value) in saved {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }

        let response = client
            .call(get_request(format!("{target_base}/probe")))
            .await
            .unwrap();
        assert_eq!(response.body().as_slice(), b"direct");
        assert_eq!(target_hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            0,
            "adapter must not route through environment proxy"
        );
    }
}
