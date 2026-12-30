//! Connection-time DNS validation shared by outbound identity-provider calls.
//!
//! Config validation rejects obvious private hostnames and address literals,
//! but a public hostname can resolve to a private or metadata address (and can
//! change between lookups). The resolver here validates every resolved
//! address when the HTTP client connection is established and pins the
//! connection to those validated addresses, so a later DNS answer cannot
//! redirect an already approved request.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use crate::notify::login_anomaly;

fn blocked_special_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4 == Ipv4Addr::BROADCAST
        },
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return blocked_special_ip(IpAddr::V4(v4));
            }
            v6.is_unicast_link_local()
                || v6.is_unspecified()
                || v6.is_multicast()
        },
    }
}

/// Cloud metadata endpoints that must stay unreachable even when the operator
/// opts into private-network access. Link-local metadata (169.254.169.254 /
/// fe80::/10) is covered by [`blocked_special_ip`]; the entries here are the
/// non-link-local endpoints (Alibaba, Oracle, AWS IPv6 IMDS and ECS task
/// metadata) that otherwise sit inside allowed private/CGNAT/ULA ranges.
fn is_cloud_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => matches!(
            v4.octets(),
            [100, 100, 100, 200]
                | [169, 254, 169, 254]
                | [169, 254, 170, 2]
                | [192, 0, 0, 192]
        ),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_cloud_metadata_ip(IpAddr::V4(v4));
            }
            v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
                || v6 == Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254)
        },
    }
}

/// Validates one resolved address against the identity provider egress policy.
pub fn validate_ip(ip: IpAddr, allow_private: bool) -> Result<(), String> {
    if blocked_special_ip(ip) || is_cloud_metadata_ip(ip) {
        return Err(
            "resolved address is link-local, cloud metadata or otherwise special"
                .to_string(),
        );
    }
    if !allow_private && login_anomaly::is_private(ip) {
        return Err(
            "resolved address points at a private network (including loopback); enable allow_private_network explicitly"
                .to_string(),
        );
    }
    Ok(())
}

pub fn validate_host_literal(
    host: &str,
    allow_private: bool,
    label: &str,
) -> Result<(), String> {
    let host = host.trim_matches(['[', ']']);
    if let Ok(ip) = host.parse::<IpAddr>() {
        validate_ip(ip, allow_private)
            .map_err(|message| format!("{label}: {message}"))?;
        return Ok(());
    }
    if !allow_private && login_anomaly::is_private_hostname(host) {
        return Err(format!(
            "{label} points at a private network; enable allow_private_network explicitly"
        ));
    }
    Ok(())
}

/// Resolves `host` and validates every returned address. A single disallowed
/// answer rejects the whole resolution (no cherry-picking a safe address).
pub async fn resolve_host(
    host: &str,
    port: u16,
    allow_private: bool,
) -> Result<Vec<SocketAddr>, String> {
    let host = host.trim().trim_matches(['[', ']']);
    if host.is_empty() {
        return Err("outbound host is empty".to_string());
    }
    let addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        tokio::net::lookup_host((host.to_string(), port))
            .await
            .map_err(|_| "DNS resolution failed".to_string())?
            .collect()
    };
    validate_resolved_addrs(host, &addrs, allow_private)?;
    Ok(addrs)
}

fn validate_resolved_addrs(
    host: &str,
    addrs: &[SocketAddr],
    allow_private: bool,
) -> Result<(), String> {
    if addrs.is_empty() {
        return Err("DNS resolution returned no addresses".to_string());
    }
    for addr in addrs {
        validate_ip(addr.ip(), allow_private)
            .map_err(|message| format!("{host}: {message}"))?;
    }
    Ok(())
}

struct ResolverError(String);

impl std::fmt::Debug for ResolverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::fmt::Display for ResolverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ResolverError {}

struct GuardedResolver {
    allow_private: bool,
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let allow_private = self.allow_private;
        Box::pin(async move {
            let addrs = resolve_host(&host, 0, allow_private).await.map_err(
                |message| {
                    Box::new(ResolverError(message))
                        as Box<dyn std::error::Error + Send + Sync>
                },
            )?;
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

/// Builds a no-redirect HTTP client whose DNS lookups are validated and pinned
/// at connection time. Environment proxies are disabled: a proxy resolves the
/// destination itself, which would bypass the connection-time IP policy.
pub fn build_http_client(
    allow_private: bool,
    timeout: Duration,
) -> Result<reqwest::Client, String> {
    let resolver = Arc::new(GuardedResolver { allow_private });
    reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .dns_resolver(resolver)
        .build()
        .map_err(|_| "could not build HTTP client".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_and_special_addresses_are_guarded() {
        assert!(validate_ip("127.0.0.1".parse().unwrap(), false).is_err());
        assert!(validate_ip("10.0.0.5".parse().unwrap(), false).is_err());
        assert!(validate_ip("10.0.0.5".parse().unwrap(), true).is_ok());
        assert!(validate_ip("169.254.169.254".parse().unwrap(), true).is_err());
        assert!(validate_ip("fe80::1".parse().unwrap(), true).is_err());
        assert!(validate_ip("::ffff:169.254.169.254".parse().unwrap(), true)
            .is_err());
        // Cloud metadata endpoints stay blocked when private networks are
        // explicitly allowed (Alibaba CGNAT metadata, Oracle metadata and AWS
        // IPv6 IMDS).
        assert!(validate_ip("100.100.100.200".parse().unwrap(), true).is_err());
        assert!(validate_ip("192.0.0.192".parse().unwrap(), true).is_err());
        assert!(validate_ip("fd00:ec2::254".parse().unwrap(), true).is_err());
        assert!(validate_ip("fd20:ce::254".parse().unwrap(), true).is_err());
        assert!(validate_ip("fd20:ce::254".parse().unwrap(), false).is_err());
        assert!(validate_ip("::ffff:100.100.100.200".parse().unwrap(), true)
            .is_err());
        assert!(validate_ip("fd00::1".parse().unwrap(), true).is_ok());
        assert!(validate_ip("fd20:ce::1".parse().unwrap(), true).is_ok());
        assert!(
            validate_ip("2001:4860:4860::8888".parse().unwrap(), false).is_ok()
        );
        assert!(validate_ip("::ffff:10.0.0.5".parse().unwrap(), true).is_ok());
        assert!(validate_ip("::ffff:10.0.0.5".parse().unwrap(), false).is_err());
        assert!(validate_ip("93.184.216.34".parse().unwrap(), false).is_ok());
    }

    #[test]
    fn public_hostname_resolving_to_private_is_rejected() {
        let addrs = [
            "10.0.0.5:443".parse::<SocketAddr>().unwrap(),
            "192.168.1.1:443".parse::<SocketAddr>().unwrap(),
        ];
        assert!(validate_resolved_addrs("idp.example.com", &addrs, false)
            .unwrap_err()
            .contains("private network"));
        assert!(
            validate_resolved_addrs("idp.example.com", &addrs, true).is_ok()
        );
    }

    #[tokio::test]
    async fn resolution_rejects_loopback_unless_explicitly_allowed() {
        assert!(resolve_host("localhost", 80, false).await.is_err());
        let addrs = resolve_host("localhost", 80, true).await.unwrap();
        assert!(addrs.iter().all(|addr| addr.ip().is_loopback()));
    }

    #[tokio::test]
    async fn http_client_ignores_system_proxy_environment() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        async fn spawn_http_server(
            body: &'static str,
            hits: Arc<AtomicUsize>,
        ) -> std::net::SocketAddr {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    hits.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                }
            });
            addr
        }

        let target_hits = Arc::new(AtomicUsize::new(0));
        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let target_addr =
            spawn_http_server("direct", target_hits.clone()).await;
        let proxy_addr = spawn_http_server("proxied", proxy_hits.clone()).await;
        let proxy_url = format!("http://{proxy_addr}");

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
            std::env::set_var(key, &proxy_url);
        }
        let control = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let guarded = build_http_client(true, Duration::from_secs(5)).unwrap();
        for (key, value) in saved {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }

        let url = format!("http://{target_addr}/probe");
        let response = control.get(&url).send().await.unwrap();
        assert_eq!(response.text().await.unwrap(), "proxied");
        assert_eq!(proxy_hits.load(Ordering::SeqCst), 1);

        let response = guarded.get(&url).send().await.unwrap();
        assert_eq!(response.text().await.unwrap(), "direct");
        assert_eq!(target_hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            1,
            "guarded client must not use system proxy"
        );
    }
}
