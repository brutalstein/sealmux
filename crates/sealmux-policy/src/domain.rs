use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use globset::{Glob, GlobSetBuilder};
use idna::{AsciiDenyList, domain_to_ascii_cow};
use sealmux_core::{ApprovalTier, InjectionPolicy};
use url::Url;

use crate::error::{PolicyError, Result};

/// Result of deterministic URL and policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTarget {
    /// Normalized target host (lowercase ASCII punycode or canonical IP string).
    pub normalized_host: String,
    /// Normalized HTTP method (uppercase).
    pub method: String,
    /// Request URL path.
    pub path: String,
}

/// Normalize a hostname or authority string (lowercase, strip port/brackets/trailing dots, IDNA ASCII).
pub fn normalize_host(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PolicyError::Validation("host cannot be empty".to_string()));
    }
    if trimmed.chars().any(char::is_whitespace)
        || trimmed.contains('@')
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
    {
        return Err(PolicyError::Validation(format!(
            "invalid host syntax '{raw}'"
        )));
    }

    // Handle bracketed IPv6 literal (`[::1]` or `[::1]:8080`)
    if let Some(after_open) = trimmed.strip_prefix('[') {
        let Some((ip_part, rest)) = after_open.split_once(']') else {
            return Err(PolicyError::Validation(format!(
                "unclosed IPv6 bracket in host '{raw}'"
            )));
        };
        if let Some(port_part) = rest.strip_prefix(':') {
            port_part
                .parse::<u16>()
                .map_err(|_| PolicyError::Validation(format!("invalid port in host '{raw}'")))?;
        } else if !rest.is_empty() {
            return Err(PolicyError::Validation(format!(
                "invalid IPv6 host suffix '{raw}'"
            )));
        }
        let ip: Ipv6Addr = ip_part
            .parse()
            .map_err(|_| PolicyError::Validation(format!("invalid IPv6 literal '{ip_part}'")))?;
        return Ok(ip.to_string());
    }

    // Unbracketed IP literal (v4 or v6)
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }

    // Hostname with optional `:port`
    let host_only = match trimmed.split_once(':') {
        Some((h, port_str)) => {
            if port_str.contains(':') || port_str.parse::<u16>().is_err() {
                return Err(PolicyError::Validation(format!(
                    "invalid host or port '{raw}'"
                )));
            }
            h
        }
        None => trimmed,
    };

    let without_trailing_dots = host_only.trim_end_matches('.');
    if without_trailing_dots.is_empty() {
        return Err(PolicyError::Validation("host cannot be empty".to_string()));
    }

    if let Ok(ip) = without_trailing_dots.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }

    let ascii = domain_to_ascii_cow(without_trailing_dots.as_bytes(), AsciiDenyList::URL)
        .map_err(|_| PolicyError::Validation(format!("invalid IDNA host '{raw}'")))?;
    let normalized = ascii.trim_end_matches('.').to_ascii_lowercase();
    if normalized.len() > 253
        || normalized.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(PolicyError::Validation(format!("malformed host '{raw}'")));
    }
    Ok(normalized)
}

/// Validate a domain allowlist pattern (`example.com` or `*.example.com`).
/// Rejects bare `*`, schemes, paths, whitespace, and non-loopback raw IPs.
pub fn validate_domain_pattern(raw_pattern: &str) -> Result<String> {
    let trimmed = raw_pattern.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed == "*.*" {
        return Err(PolicyError::Validation(format!(
            "overly broad or empty domain pattern '{raw_pattern}'"
        )));
    }
    if trimmed.contains("://") || trimmed.contains('/') || trimmed.contains('@') {
        return Err(PolicyError::Validation(format!(
            "domain pattern '{raw_pattern}' must be a hostname or '*.domain', not a URL"
        )));
    }

    if let Some(rest) = trimmed.strip_prefix("*.") {
        if rest.contains('*') {
            return Err(PolicyError::Validation(format!(
                "invalid wildcard placement in '{raw_pattern}'"
            )));
        }
        let base = normalize_host(rest)?;
        if base.parse::<IpAddr>().is_ok() || !base.contains('.') {
            return Err(PolicyError::Validation(format!(
                "wildcard domain pattern '{raw_pattern}' requires at least two DNS labels"
            )));
        }
        Ok(format!("*.{base}"))
    } else {
        if trimmed.contains('*') {
            return Err(PolicyError::Validation(format!(
                "wildcards are only permitted as a leading '*.' prefix in '{raw_pattern}'"
            )));
        }
        normalize_host(trimmed)
    }
}

/// Check whether `normalized_host` matches `raw_pattern`.
pub fn host_matches_pattern(normalized_host: &str, raw_pattern: &str) -> bool {
    let Ok(host) = normalize_host(normalized_host) else {
        return false;
    };
    let Ok(pattern) = validate_domain_pattern(raw_pattern) else {
        return false;
    };

    if let Some(base) = pattern.strip_prefix("*.") {
        host != base && host.ends_with(&format!(".{base}"))
    } else {
        host == pattern
    }
}

/// Loopback hosts pass the SSRF guard only in local test policies, where plain `http` is fine.
fn is_local_test_host(normalized_host: &str) -> bool {
    normalized_host == "localhost"
        || normalized_host.ends_with(".localhost")
        || normalized_host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Check SSRF rules on a normalized host. Returns `Some(reason)` when blocked.
pub fn ssrf_block_reason(
    normalized_host: &str,
    allow_loopback_for_tests: bool,
) -> Option<&'static str> {
    if normalized_host == "localhost" || normalized_host.ends_with(".localhost") {
        return if allow_loopback_for_tests {
            None
        } else {
            Some("localhost target blocked by SSRF guard")
        };
    }

    if let Ok(ip) = normalized_host.parse::<IpAddr>() {
        return ip_ssrf_reason(ip, allow_loopback_for_tests);
    }

    None
}

fn ip_ssrf_reason(ip: IpAddr, allow_loopback_for_tests: bool) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => v4_ssrf_reason(v4, allow_loopback_for_tests),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return v4_ssrf_reason(mapped, allow_loopback_for_tests);
            }
            if v6.is_loopback() {
                return if allow_loopback_for_tests {
                    None
                } else {
                    Some("IPv6 loopback ::1 blocked by SSRF guard")
                };
            }
            if v6.is_unspecified() {
                return Some("IPv6 unspecified :: blocked by SSRF guard");
            }
            if v6.is_unicast_link_local() {
                return Some("IPv6 link-local fe80::/10 blocked by SSRF guard");
            }
            if v6.is_unique_local() {
                return Some("IPv6 unique-local fc00::/7 blocked by SSRF guard");
            }
            if v6.is_multicast() {
                return Some("IPv6 multicast blocked by SSRF guard");
            }
            Some("raw IPv6 literal targets are blocked by SSRF guard")
        }
    }
}

fn v4_ssrf_reason(v4: Ipv4Addr, allow_loopback_for_tests: bool) -> Option<&'static str> {
    let octets = v4.octets();
    if v4.is_loopback() {
        return if allow_loopback_for_tests {
            None
        } else {
            Some("loopback 127.0.0.0/8 blocked by SSRF guard")
        };
    }
    if v4.is_link_local() {
        return Some("link-local / cloud metadata 169.254.0.0/16 blocked by SSRF guard");
    }
    if v4.is_private() {
        return Some("private RFC1918 IPv4 range blocked by SSRF guard");
    }
    if v4.is_unspecified() || octets[0] == 0 {
        return Some("unspecified 0.0.0.0/8 IPv4 range blocked by SSRF guard");
    }
    // 100.64.0.0/10 shared address space (CGNAT)
    if octets[0] == 100 && (octets[1] & 0b1100_0000) == 64 {
        return Some("CGNAT 100.64.0.0/10 range blocked by SSRF guard");
    }
    if v4.is_multicast() || v4.is_broadcast() {
        return Some("multicast/broadcast IPv4 blocked by SSRF guard");
    }
    Some("raw IPv4 literal targets are blocked by SSRF guard")
}

/// Check resolved IP addresses against SSRF rules (allows publicly routable IPs,
/// rejects loopback unless `allow_loopback_for_tests`, private RFC1918, link-local/metadata,
/// unspecified, CGNAT, multicast, broadcast, and IPv6 ULA/link-local).
pub fn resolved_ip_ssrf_reason(ip: IpAddr, allow_loopback_for_tests: bool) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => resolved_v4_ssrf_reason(v4, allow_loopback_for_tests),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return resolved_v4_ssrf_reason(mapped, allow_loopback_for_tests);
            }
            if v6.is_loopback() {
                return if allow_loopback_for_tests {
                    None
                } else {
                    Some("IPv6 loopback ::1 blocked by SSRF guard")
                };
            }
            if v6.is_unspecified() {
                return Some("IPv6 unspecified :: blocked by SSRF guard");
            }
            if v6.is_unicast_link_local() {
                return Some("IPv6 link-local fe80::/10 blocked by SSRF guard");
            }
            if v6.is_unique_local() {
                return Some("IPv6 unique-local fc00::/7 blocked by SSRF guard");
            }
            if v6.is_multicast() {
                return Some("IPv6 multicast blocked by SSRF guard");
            }
            let [first, second, ..] = v6.segments();
            if first & 0xe000 != 0x2000
                || (first == 0x2001 && matches!(second, 0x0000..=0x01ff | 0x0db8))
                || first == 0x2002
                || (first == 0x3fff && second < 0x1000)
            {
                return Some("IPv6 special-purpose address blocked by SSRF guard");
            }
            None
        }
    }
}

fn resolved_v4_ssrf_reason(v4: Ipv4Addr, allow_loopback_for_tests: bool) -> Option<&'static str> {
    let octets = v4.octets();
    if v4.is_loopback() {
        return if allow_loopback_for_tests {
            None
        } else {
            Some("loopback 127.0.0.0/8 blocked by SSRF guard")
        };
    }
    if v4.is_link_local() {
        return Some("link-local / cloud metadata 169.254.0.0/16 blocked by SSRF guard");
    }
    if v4.is_private() {
        return Some("private RFC1918 IPv4 range blocked by SSRF guard");
    }
    if v4.is_unspecified() || octets[0] == 0 {
        return Some("unspecified 0.0.0.0/8 IPv4 range blocked by SSRF guard");
    }
    // 100.64.0.0/10 shared address space (CGNAT)
    if octets[0] == 100 && (octets[1] & 0b1100_0000) == 64 {
        return Some("CGNAT 100.64.0.0/10 range blocked by SSRF guard");
    }
    if v4.is_multicast() || v4.is_broadcast() {
        return Some("multicast/broadcast IPv4 blocked by SSRF guard");
    }
    if matches!(
        octets,
        [192, 0, 0 | 2, _]
            | [192, 88, 99, _]
            | [198, 18 | 19, _, _]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
            | [240..=255, _, _, _]
    ) {
        return Some("IPv4 special-purpose address blocked by SSRF guard");
    }
    None
}

/// Pre-flight DNS resolution check rejecting targets that resolve to loopback, private,
/// link-local/metadata, CGNAT, or IPv6 ULA/link-local addresses (anti-DNS-rebinding guard).
pub async fn validate_resolved_ips(
    host: &str,
    port: u16,
    allow_loopback_for_tests: bool,
) -> Result<()> {
    resolve_ssrf_safe(host, port, allow_loopback_for_tests)
        .await
        .map(|_| ())
}

/// Resolve `host` and return its socket addresses only if every address passes the SSRF
/// guard. HTTP clients connect to exactly these addresses (see [`SsrfSafeResolver`]), so a
/// DNS answer that changes between the policy check and the connect (DNS rebinding) cannot
/// steer a request to a private address.
pub async fn resolve_ssrf_safe(
    host: &str,
    port: u16,
    allow_loopback_for_tests: bool,
) -> Result<Vec<SocketAddr>> {
    let normalized = normalize_host(host)?;
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        if let Some(reason) = resolved_ip_ssrf_reason(ip, allow_loopback_for_tests) {
            return Err(PolicyError::SsrfBlocked {
                host: normalized,
                reason: reason.to_string(),
            });
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((normalized.as_str(), port))
        .await
        .map_err(|e| PolicyError::SsrfBlocked {
            host: normalized.clone(),
            reason: format!("DNS resolution failed for '{normalized}': {e}"),
        })?
        .collect();

    check_resolved_addrs(&normalized, &addrs, allow_loopback_for_tests)?;
    Ok(addrs)
}

/// Reject an empty answer or any address the SSRF guard blocks (all-or-nothing).
pub fn check_resolved_addrs(
    host: &str,
    addrs: &[SocketAddr],
    allow_loopback_for_tests: bool,
) -> Result<()> {
    if addrs.is_empty() {
        return Err(PolicyError::SsrfBlocked {
            host: host.to_string(),
            reason: format!("DNS resolution returned no addresses for '{host}'"),
        });
    }
    for addr in addrs {
        if let Some(reason) = resolved_ip_ssrf_reason(addr.ip(), allow_loopback_for_tests) {
            return Err(PolicyError::SsrfBlocked {
                host: host.to_string(),
                reason: format!("{reason} (resolved to {})", addr.ip()),
            });
        }
    }
    Ok(())
}

/// `reqwest` DNS resolver that applies the SSRF guard to every answer it returns, closing the
/// check-then-connect gap of a separate pre-flight lookup.
#[derive(Debug, Clone, Copy, Default)]
pub struct SsrfSafeResolver {
    /// Allow loopback answers (local test suites only).
    pub allow_loopback_for_tests: bool,
}

impl reqwest::dns::Resolve for SsrfSafeResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        let allow = self.allow_loopback_for_tests;
        Box::pin(async move {
            // Port 0: reqwest substitutes the URL's port after resolution.
            let addrs = resolve_ssrf_safe(&host, 0, allow).await?;
            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Deterministic Domain-Lock, SSRF, HTTP method, and URL path policy evaluator.
#[derive(Debug, Clone, Copy, Default)]
pub struct DomainPolicy {
    /// Strictly for automated local test suites and explicitly tagged local-dev handles.
    pub allow_loopback_for_tests: bool,
}

impl DomainPolicy {
    /// Construct a standard production policy (SSRF guard strictly active for all IPs and localhost).
    pub fn strict() -> Self {
        Self {
            allow_loopback_for_tests: false,
        }
    }

    /// Construct a policy permitting `127.0.0.1` / `::1` / `localhost` for local test suites
    /// (still requires explicit inclusion in `allowed_domains` and blocks private/metadata IPs).
    pub fn with_loopback_for_tests(allow_loopback_for_tests: bool) -> Self {
        Self {
            allow_loopback_for_tests,
        }
    }

    /// Evaluate a full target URL + method against a credential's `allowed_domains` and `InjectionPolicy`.
    pub fn evaluate_url(
        &self,
        handle: &str,
        url_str: &str,
        method: &str,
        allowed_domains: &[String],
        policy: &InjectionPolicy,
    ) -> Result<ValidatedTarget> {
        if policy.approval_tier == ApprovalTier::Block {
            return Err(PolicyError::PolicyDenied(format!(
                "handle '{handle}' has approval_tier=block"
            )));
        }

        let parsed = Url::parse(url_str)
            .map_err(|e| PolicyError::Validation(format!("invalid target URL '{url_str}': {e}")))?;

        match parsed.scheme() {
            "http" | "https" => {}
            other => {
                return Err(PolicyError::DomainDenied {
                    handle: handle.to_string(),
                    reason: format!("disallowed URL scheme '{other}'"),
                });
            }
        }

        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(PolicyError::SsrfBlocked {
                host: parsed.host_str().unwrap_or("").to_string(),
                reason: "URLs with embedded userinfo credentials are prohibited".to_string(),
            });
        }

        let raw_host = parsed.host_str().ok_or_else(|| PolicyError::DomainDenied {
            handle: handle.to_string(),
            reason: "target URL has no host".to_string(),
        })?;
        let normalized_host = normalize_host(raw_host)?;

        if let Some(reason) = ssrf_block_reason(&normalized_host, self.allow_loopback_for_tests) {
            return Err(PolicyError::SsrfBlocked {
                host: normalized_host,
                reason: reason.to_string(),
            });
        }

        if parsed.scheme() == "http" && !is_local_test_host(&normalized_host) {
            return Err(PolicyError::DomainDenied {
                handle: handle.to_string(),
                reason: "credentials are only sent over https".to_string(),
            });
        }

        if allowed_domains.is_empty()
            || !allowed_domains
                .iter()
                .any(|pat| host_matches_pattern(&normalized_host, pat))
        {
            return Err(PolicyError::DomainDenied {
                handle: handle.to_string(),
                reason: format!("host '{normalized_host}' is not in allowed_domains"),
            });
        }

        let normalized_method = method.trim().to_ascii_uppercase();
        if !policy.allowed_methods.is_empty()
            && !policy
                .allowed_methods
                .iter()
                .any(|m| m.trim().eq_ignore_ascii_case(&normalized_method))
        {
            return Err(PolicyError::PolicyDenied(format!(
                "HTTP method '{normalized_method}' not allowed for handle '{handle}'"
            )));
        }

        let path = parsed.path().to_string();
        if !policy.allowed_paths.is_empty() {
            let mut builder = GlobSetBuilder::new();
            for pat in &policy.allowed_paths {
                let glob = Glob::new(pat).map_err(|e| {
                    PolicyError::Validation(format!("invalid path glob '{pat}': {e}"))
                })?;
                builder.add(glob);
            }
            let set = builder.build().map_err(|e| {
                PolicyError::Validation(format!("failed to compile allowed_paths globs: {e}"))
            })?;
            if !set.is_match(&path) {
                return Err(PolicyError::PolicyDenied(format!(
                    "URL path '{path}' not allowed for handle '{handle}'"
                )));
            }
        }

        Ok(ValidatedTarget {
            normalized_host,
            method: normalized_method,
            path,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_normalization_and_punycode() {
        assert_eq!(normalize_host("API.OpenAI.COM.").unwrap(), "api.openai.com");
        assert_eq!(
            normalize_host("API.OpenAI.com:443").unwrap(),
            "api.openai.com"
        );
        assert_eq!(normalize_host("[::1]:8443").unwrap(), "::1");
        assert_eq!(normalize_host("münchen.de").unwrap(), "xn--mnchen-3ya.de");
        assert_eq!(normalize_host("example.com。").unwrap(), "example.com");
        assert!(normalize_host("-label.example").is_err());
    }

    #[test]
    fn wildcard_and_evil_suffix_matching() {
        assert!(host_matches_pattern("api.openai.com", "api.openai.com"));
        assert!(host_matches_pattern(
            "generativelanguage.googleapis.com",
            "*.googleapis.com"
        ));
        assert!(host_matches_pattern(
            "a.b.googleapis.com",
            "*.googleapis.com"
        ));
        // Apex does NOT match wildcard
        assert!(!host_matches_pattern("googleapis.com", "*.googleapis.com"));
        // Suffix attack MUST NOT match
        assert!(!host_matches_pattern(
            "googleapis.com.attacker.com",
            "*.googleapis.com"
        ));
        // Bare * MUST NOT validate or match
        assert!(validate_domain_pattern("*").is_err());
        assert!(!host_matches_pattern("example.com", "*"));
    }

    #[test]
    fn ssrf_guard_blocks_metadata_private_ip_loopback_and_userinfo() {
        let strict = DomainPolicy::strict();
        let policy = InjectionPolicy::default();

        for target in [
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:8080/admin",
            "http://localhost/admin",
            "http://[::1]:8080/admin",
            "http://[::ffff:169.254.169.254]/latest",
            "http://10.0.0.5/secret",
            "http://192.168.1.1/router",
            "https://8.8.8.8/dns",
            "https://user:pass@api.openai.com/v1/models",
        ] {
            let res = strict.evaluate_url(
                "test_handle",
                target,
                "GET",
                &[
                    "*".to_string(),
                    "169.254.169.254".to_string(),
                    "api.openai.com".to_string(),
                ],
                &policy,
            );
            assert!(res.is_err(), "expected SSRF guard to block {target}");
        }
    }

    #[test]
    fn credentials_are_never_sent_over_cleartext_http() {
        let domains = vec!["api.openai.com".to_string()];
        for policy in [
            DomainPolicy::strict(),
            DomainPolicy::with_loopback_for_tests(true),
        ] {
            let eval = |url: &str| {
                policy.evaluate_url(
                    "openai_prod",
                    url,
                    "GET",
                    &domains,
                    &InjectionPolicy::default(),
                )
            };
            assert!(eval("https://api.openai.com/v1/models").is_ok());
            let err = eval("http://api.openai.com/v1/models").unwrap_err();
            assert!(err.to_string().contains("only sent over https"), "{err}");
        }
    }

    #[test]
    fn method_and_path_globs_enforced() {
        let strict = DomainPolicy::strict();
        let policy = InjectionPolicy {
            allowed_methods: vec!["GET".to_string(), "POST".to_string()],
            allowed_paths: vec!["/v1/chat/*".to_string()],
            header_template: None,
            approval_tier: ApprovalTier::Autonomous,
            ..Default::default()
        };
        let domains = vec!["api.openai.com".to_string()];

        assert!(
            strict
                .evaluate_url(
                    "openai_prod",
                    "https://api.openai.com/v1/chat/completions",
                    "post",
                    &domains,
                    &policy,
                )
                .is_ok()
        );
        assert!(
            strict
                .evaluate_url(
                    "openai_prod",
                    "https://api.openai.com/v1/chat/completions",
                    "DELETE",
                    &domains,
                    &policy,
                )
                .is_err()
        );
        assert!(
            strict
                .evaluate_url(
                    "openai_prod",
                    "https://api.openai.com/v1/organization/keys",
                    "GET",
                    &domains,
                    &policy,
                )
                .is_err()
        );
    }

    #[test]
    fn resolved_ip_ssrf_blocks_private_and_metadata_while_allowing_public() {
        let blocked = [
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "192.0.2.1",
            "0.0.0.0",
            "::1",
            "::ffff:169.254.169.254",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
        ];
        for ip_str in blocked {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(
                resolved_ip_ssrf_reason(ip, false).is_some(),
                "expected resolved IP {ip_str} to be blocked"
            );
        }

        let public_v4: IpAddr = "93.184.216.34".parse().unwrap();
        let public_v6: IpAddr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();
        assert!(resolved_ip_ssrf_reason(public_v4, false).is_none());
        assert!(resolved_ip_ssrf_reason(public_v6, false).is_none());
    }

    #[tokio::test]
    async fn validate_resolved_ips_rejects_localhost_and_metadata() {
        let res_local = validate_resolved_ips("localhost", 443, false).await;
        assert!(matches!(res_local, Err(PolicyError::SsrfBlocked { .. })));

        let res_meta = validate_resolved_ips("169.254.169.254", 80, false).await;
        assert!(matches!(res_meta, Err(PolicyError::SsrfBlocked { .. })));
    }

    #[tokio::test]
    async fn ssrf_safe_resolver_blocks_loopback_names_at_connect_time() {
        // `localhost` is a DNS name, so it goes through the resolver (unlike an IP literal).
        assert!(resolve_ssrf_safe("localhost", 80, false).await.is_err());
        let addrs = resolve_ssrf_safe("localhost", 80, true)
            .await
            .expect("loopback allowed in test mode");
        assert!(addrs.iter().all(|a| a.ip().is_loopback()));
        assert!(check_resolved_addrs("x.example", &[], true).is_err());
        let mixed = [
            "93.184.215.14:443".parse().unwrap(),
            "169.254.169.254:443".parse().unwrap(),
        ];
        assert!(check_resolved_addrs("rebind.example", &mixed, false).is_err());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                    )
                    .await;
                let _ = sock.shutdown().await;
            }
        });
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = |allow| {
            reqwest::Client::builder()
                .no_proxy()
                .dns_resolver(SsrfSafeResolver {
                    allow_loopback_for_tests: allow,
                })
                .build()
                .unwrap()
        };
        let url = format!("http://localhost:{port}/");
        assert!(client(false).get(&url).send().await.is_err());
        let ok = client(true).get(&url).send().await;
        assert!(ok.is_ok(), "{ok:?}");
    }
}
