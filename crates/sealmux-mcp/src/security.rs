use http::{HeaderMap, Uri};
use sealmux_policy::normalize_host;

/// Validate incoming HTTP `Host` and `Origin` headers to defeat DNS-rebinding and CSRF attacks.
///
/// Permits only loopback hosts (`127.0.0.1`, `localhost`, `::1`) and HTTP loopback origins.
pub fn validate_loopback_host_and_origin(
    headers: &HeaderMap,
    uri: &Uri,
) -> std::result::Result<(), &'static str> {
    let host_raw = if let Some(hv) = headers.get(http::header::HOST) {
        hv.to_str().map_err(|_| "invalid non-UTF8 Host header")?
    } else if let Some(auth) = uri.authority() {
        auth.as_str()
    } else {
        return Err("missing Host header");
    };

    let normalized_host = normalize_host(host_raw).map_err(|_| "malformed Host header")?;
    if !is_loopback_host(&normalized_host) {
        return Err("Host header is not an allowed loopback address (possible DNS rebinding)");
    }

    if let Some(origin_val) = headers.get(http::header::ORIGIN) {
        let origin_str = origin_val
            .to_str()
            .map_err(|_| "invalid non-UTF8 Origin header")?
            .trim();
        let parsed = Uri::try_from(origin_str).map_err(|_| "malformed Origin header")?;
        let scheme = parsed.scheme_str().unwrap_or("");
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return Err("Origin scheme is not allowed");
        }
        let origin_auth = parsed.authority().ok_or("Origin missing authority")?;
        let norm_origin_host =
            normalize_host(origin_auth.as_str()).map_err(|_| "malformed Origin authority")?;
        if !is_loopback_host(&norm_origin_host) {
            return Err("Origin header is not an allowed loopback origin");
        }
    }

    Ok(())
}

fn is_loopback_host(normalized_host: &str) -> bool {
    matches!(normalized_host, "127.0.0.1" | "localhost" | "::1")
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn rejects_dns_rebinding_host_and_evil_origin() {
        let mut h_ok = HeaderMap::new();
        h_ok.insert(
            http::header::HOST,
            HeaderValue::from_static("127.0.0.1:47821"),
        );
        h_ok.insert(
            http::header::ORIGIN,
            HeaderValue::from_static("http://localhost:47821"),
        );
        assert!(validate_loopback_host_and_origin(&h_ok, &Uri::from_static("/mcp")).is_ok());

        let mut h_bad_host = HeaderMap::new();
        h_bad_host.insert(
            http::header::HOST,
            HeaderValue::from_static("evil.com:47821"),
        );
        assert!(validate_loopback_host_and_origin(&h_bad_host, &Uri::from_static("/mcp")).is_err());

        let mut h_bad_origin = HeaderMap::new();
        h_bad_origin.insert(
            http::header::HOST,
            HeaderValue::from_static("127.0.0.1:47821"),
        );
        h_bad_origin.insert(
            http::header::ORIGIN,
            HeaderValue::from_static("https://evil.com"),
        );
        assert!(
            validate_loopback_host_and_origin(&h_bad_origin, &Uri::from_static("/mcp")).is_err()
        );
    }
}
