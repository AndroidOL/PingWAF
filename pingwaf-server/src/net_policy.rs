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
    if addrs.is_empty() {
        return Err("DNS resolution returned no addresses".to_string());
    }
    for addr in &addrs {
        validate_ip(addr.ip(), allow_private)
            .map_err(|message| format!("{host}: {message}"))?;
    }
    Ok(addrs)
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
/// at connection time.
pub fn build_http_client(
    allow_private: bool,
    timeout: Duration,
) -> Result<reqwest::Client, String> {
    let resolver = Arc::new(GuardedResolver { allow_private });
    reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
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
        assert!(validate_ip("::ffff:100.100.100.200".parse().unwrap(), true)
            .is_err());
        assert!(validate_ip("fd00::1".parse().unwrap(), true).is_ok());
        assert!(validate_ip("93.184.216.34".parse().unwrap(), false).is_ok());
    }

    #[tokio::test]
    async fn resolution_rejects_loopback_unless_explicitly_allowed() {
        assert!(resolve_host("localhost", 80, false).await.is_err());
        let addrs = resolve_host("localhost", 80, true).await.unwrap();
        assert!(addrs.iter().all(|addr| addr.ip().is_loopback()));
    }
}
