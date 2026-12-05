use std::{env, net::IpAddr, sync::LazyLock, time::Duration};

use base64::{prelude::BASE64_STANDARD, Engine};
use prost::Message;
use reqwest::{redirect::Policy, Client, Response, Url};
use serde::Serialize;
use xguard_client_proto::xguard::client_types::ClientPlatformInfo;

use crate::version::{CLIENT_PLATFORM_HEADER, CLIENT_VERSION_HEADER, PKG_VERSION};

const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_REQ_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_CLIENT_TIMEOUT: Duration = Duration::from_secs(30);

/// Shared across every proxy request, so the connection pool and TLS session cache survive
/// between them. Redirects are disabled so tokens/cookies are never forwarded to another host.
static HTTP_CLIENT: LazyLock<Client> = LazyLock::new(|| {
    Client::builder()
        .redirect(Policy::none())
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .timeout(HTTP_CLIENT_TIMEOUT)
        .build()
        .unwrap_or_else(|err| {
            error!("Failed to build shared proxy HTTP client: {err}");
            Client::new()
        })
});

#[must_use]
pub fn is_loopback_proxy_url(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => IpAddr::V4(ip).is_loopback(),
        Some(url::Host::Ipv6(ip)) => IpAddr::V6(ip).is_loopback(),
        None => false,
    }
}

/// Validates that a proxy base URL uses HTTPS (or loopback HTTP), specifies a host, and
/// carries no embedded username or password.
pub fn validate_proxy_url(url: &Url) -> Result<(), &'static str> {
    if url.host_str().is_none() {
        return Err("Proxy URL missing host");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("Proxy URL must not contain credentials");
    }
    if url.scheme() == "https" || (url.scheme() == "http" && is_loopback_proxy_url(url)) {
        Ok(())
    } else {
        Err("Proxy URL must use HTTPS (or http:// to localhost)")
    }
}

/// Extracts the lowercase registrable domain (`eTLD+1` over common two-label public suffixes)
/// for DNS hostnames. Returns `None` for single-label hosts or bare public suffixes.
fn registrable_domain(host: &str) -> Option<String> {
    const TWO_LABEL_SUFFIXES: &[&str] = &[
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "gov.au", "edu.au",
        "co.jp", "ne.jp", "or.jp", "com.br", "com.cn", "co.nz", "co.za", "co.in", "com.mx",
        "com.sg", "com.hk", "com.tr", "com.tw", "com.ua", "com.pl", "com.ar", "co.kr", "co.il",
        "co.id", "com.sa", "com.eg", "com.my", "com.ph", "com.vn", "com.ng", "com.pk",
    ];
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 || labels.iter().any(|label| label.is_empty()) {
        return None;
    }
    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    if TWO_LABEL_SUFFIXES.contains(&last_two.as_str()) {
        if labels.len() < 3 {
            return None;
        }
        Some(format!("{}.{last_two}", labels[labels.len() - 3]))
    } else {
        Some(last_two)
    }
}

/// Whether two proxy/instance URLs are both valid HTTP(S) endpoints belonging to the same
/// registrable domain (or both loopback for local development/tests).
#[must_use]
pub fn same_registrable_domain(a: &Url, b: &Url) -> bool {
    if validate_proxy_url(a).is_err() || validate_proxy_url(b).is_err() {
        return false;
    }
    if is_loopback_proxy_url(a) && is_loopback_proxy_url(b) {
        return true;
    }
    let (Some(host_a), Some(host_b)) = (a.host_str(), b.host_str()) else {
        return false;
    };
    let norm_a = host_a.trim_end_matches('.').to_ascii_lowercase();
    let norm_b = host_b.trim_end_matches('.').to_ascii_lowercase();
    let is_ip_a =
        norm_a.parse::<IpAddr>().is_ok() || (norm_a.starts_with('[') && norm_a.ends_with(']'));
    let is_ip_b =
        norm_b.parse::<IpAddr>().is_ok() || (norm_b.starts_with('[') && norm_b.ends_with(']'));
    if is_ip_a || is_ip_b {
        return is_ip_a && is_ip_b && norm_a == norm_b;
    }
    match (registrable_domain(&norm_a), registrable_domain(&norm_b)) {
        (Some(ra), Some(rb)) => ra == rb,
        _ => false,
    }
}

/// Lowercase host without a trailing dot.
fn normalized_host(url: &Url) -> Option<String> {
    url.host_str()
        .map(|host| host.trim_end_matches('.').to_ascii_lowercase())
        .filter(|host| !host.is_empty())
}

/// Normalizes a host the user confirmed (`Core.Corp.Example.` -> `core.corp.example`).
#[must_use]
pub fn normalize_confirmed_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// The FIDO2 relying party ID (host) for an instance, bound to exactly what the user chose:
/// - the instance (Core) host equals the Edge host the user entered or confirmed, or
/// - it equals the host the user explicitly confirmed on the enrollment screen
///   (`confirmed_host`), for deployments where Core and Edge use different hosts.
///
/// Anything else is refused, including other hosts of the same registrable domain, so a
/// server cannot point the ceremony at another relying party (an IdP or a sibling site).
/// Both URLs must be HTTPS (or HTTP to loopback for development), and the relying party must be
/// a domain name. Mirrored by the mobile app (`fido2RpHost` in `lib/data/fido2/protocol.dart`)
/// with the same test vectors.
pub fn fido2_rp_host(
    instance_url: &Url,
    proxy_url: &Url,
    confirmed_host: Option<&str>,
) -> Result<String, &'static str> {
    validate_proxy_url(instance_url).map_err(|_| "the instance URL is not trusted HTTP(S)")?;
    validate_proxy_url(proxy_url).map_err(|_| "the Edge URL is not trusted HTTP(S)")?;
    if instance_url.domain().is_none() {
        return Err("the instance URL has no domain name");
    }
    let host = normalized_host(instance_url).ok_or("the instance URL has no host")?;
    let proxy_host = normalized_host(proxy_url).ok_or("the Edge URL has no host")?;
    if host == proxy_host
        || (is_loopback_proxy_url(instance_url) && is_loopback_proxy_url(proxy_url))
        || confirmed_host.is_some_and(|confirmed| normalize_confirmed_host(confirmed) == host)
    {
        Ok(host)
    } else {
        Err("security keys are bound to the server you enrolled with; the instance host was not confirmed at enrollment")
    }
}

/// The host to confirm at enrollment: the instance host when it differs from the Edge host the
/// user entered (`None` when they match or the URLs are invalid).
#[must_use]
pub fn fido2_host_to_confirm(instance_url: &Url, proxy_url: &Url) -> Option<String> {
    match fido2_rp_host(instance_url, proxy_url, None) {
        Ok(_) => None,
        Err(_) => {
            let host = normalized_host(instance_url)?;
            fido2_rp_host(instance_url, proxy_url, Some(&host))
                .ok()
                .map(|_| host)
        }
    }
}

/// Validates `base` as a proxy URL, strips any query/fragment, ensures a trailing slash on the
/// path so a proxy path prefix is preserved, and joins `endpoint`.
pub fn join_proxy_endpoint(base: &Url, endpoint: &str) -> Result<Url, String> {
    validate_proxy_url(base).map_err(|reason| format!("{reason}: {base}"))?;
    let mut normalized = base.clone();
    normalized.set_query(None);
    normalized.set_fragment(None);
    if !normalized.path().ends_with('/') {
        let with_slash = format!("{}/", normalized.path());
        normalized.set_path(&with_slash);
    }
    normalized
        .join(endpoint.trim_start_matches('/'))
        .map_err(|err| format!("Failed to build endpoint URL '{endpoint}': {err}"))
}

/// The platform does not change while the process runs, and `os_info::get` is a registry probe
/// on Windows and a file read elsewhere - not something to repeat per request.
static PLATFORM_HEADER: LazyLock<String> = LazyLock::new(build_platform_header);

#[must_use]
pub fn http_client() -> &'static Client {
    &HTTP_CLIENT
}

/// A base64-encoded `ClientPlatformInfo` header value, built once.
#[must_use]
pub fn construct_platform_header() -> String {
    PLATFORM_HEADER.clone()
}

fn build_platform_header() -> String {
    let os = os_info::get();

    let platform_info = ClientPlatformInfo {
        os_family: env::consts::FAMILY.to_string(),
        os_type: env::consts::OS.to_string(),
        version: os.version().to_string(),
        edition: os.edition().map(str::to_string),
        codename: os.codename().map(str::to_string),
        bitness: Some(os.bitness().to_string()),
        architecture: Some(env::consts::ARCH.to_string()),
    };

    debug!("Constructed platform info header: {platform_info:?}");

    BASE64_STANDARD.encode(platform_info.encode_to_vec())
}

/// Send a JSON POST request with the standard client version/platform headers and a short timeout.
pub async fn post_with_headers<T: Serialize + ?Sized>(
    url: Url,
    data: &T,
) -> Result<Response, reqwest::Error> {
    http_client()
        .post(url)
        .json(data)
        .header(CLIENT_VERSION_HEADER, PKG_VERSION)
        .header(CLIENT_PLATFORM_HEADER, construct_platform_header())
        .timeout(HTTP_REQ_TIMEOUT)
        .send()
        .await
}

/// Falls back to the status line when the body is absent, empty or not the expected shape.
pub async fn read_error_message(response: Response) -> String {
    let status = response.status();
    response
        .json::<serde_json::Value>()
        .await
        .ok()
        .and_then(|body| {
            body.get("error")
                .and_then(serde_json::Value::as_str)
                .map(String::from)
        })
        .unwrap_or_else(|| format!("HTTP {status}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_proxy_url() {
        assert!(validate_proxy_url(&Url::parse("https://proxy.example.com").unwrap()).is_ok());
        assert!(validate_proxy_url(&Url::parse("http://127.0.0.1:8080/base").unwrap()).is_ok());
        assert!(validate_proxy_url(&Url::parse("http://localhost:8080").unwrap()).is_ok());
        assert!(validate_proxy_url(&Url::parse("http://[::1]:8080").unwrap()).is_ok());

        assert!(validate_proxy_url(&Url::parse("http://proxy.example.com").unwrap()).is_err());
        assert!(
            validate_proxy_url(&Url::parse("https://user:pass@proxy.example.com").unwrap())
                .is_err()
        );
        assert!(
            validate_proxy_url(&Url::parse("https://user@proxy.example.com").unwrap()).is_err()
        );
        assert!(validate_proxy_url(&Url::parse("ftp://proxy.example.com").unwrap()).is_err());
    }

    #[test]
    fn test_join_proxy_endpoint() {
        let base = Url::parse("https://proxy.example.com/edge?foo=1#frag").unwrap();
        let joined = join_proxy_endpoint(&base, "api/v1/test").unwrap();
        assert_eq!(
            joined.as_str(),
            "https://proxy.example.com/edge/api/v1/test"
        );
        assert!(join_proxy_endpoint(
            &Url::parse("http://proxy.example.com").unwrap(),
            "api/v1/test"
        )
        .is_err());
    }

    /// Shared vectors with the mobile app (`test/fido2_protocol_test.dart`).
    #[test]
    fn fido2_rp_host_is_the_exact_enrolled_or_confirmed_host() {
        let u = |s: &str| Url::parse(s).unwrap();
        // Same host as the Edge URL the user entered.
        assert_eq!(
            fido2_rp_host(
                &u("https://vpn.corp.example/"),
                &u("https://VPN.corp.example./x"),
                None
            ),
            Ok("vpn.corp.example".into())
        );
        // Attack: a server points the ceremony at another host of the same registrable domain
        // (or anywhere else) without the user having confirmed it.
        for instance in [
            "https://core.corp.example/",
            "https://idp.corp.example/",
            "https://login.microsoftonline.com/",
            "https://corp.example.evil.com/",
            "https://evil.co.uk/",
        ] {
            assert!(
                fido2_rp_host(&u(instance), &u("https://vpn.corp.example/"), None).is_err(),
                "{instance}"
            );
        }
        // The host the user confirmed at enrollment, and only that one.
        assert_eq!(
            fido2_rp_host(
                &u("https://core.corp.example/"),
                &u("https://vpn.corp.example/"),
                Some("Core.Corp.Example.")
            ),
            Ok("core.corp.example".into())
        );
        assert!(fido2_rp_host(
            &u("https://idp.corp.example/"),
            &u("https://vpn.corp.example/"),
            Some("core.corp.example")
        )
        .is_err());
        // Insecure or non-domain URLs never.
        assert!(fido2_rp_host(
            &u("http://vpn.corp.example/"),
            &u("http://vpn.corp.example/"),
            None
        )
        .is_err());
        assert!(fido2_rp_host(&u("https://10.0.0.1/"), &u("https://10.0.0.1/"), None).is_err());
        assert!(fido2_rp_host(
            &u("https://u:p@vpn.corp.example/"),
            &u("https://vpn.corp.example/"),
            None
        )
        .is_err());
        // Development: both on loopback.
        assert_eq!(
            fido2_rp_host(
                &u("http://localhost:8000/"),
                &u("http://127.0.0.1:8080/"),
                None
            ),
            Ok("localhost".into())
        );

        assert_eq!(
            fido2_host_to_confirm(
                &u("https://core.corp.example/"),
                &u("https://vpn.corp.example/")
            ),
            Some("core.corp.example".into())
        );
        assert_eq!(
            fido2_host_to_confirm(
                &u("https://vpn.corp.example/a"),
                &u("https://vpn.corp.example/")
            ),
            None
        );
        assert_eq!(
            fido2_host_to_confirm(
                &u("http://core.corp.example/"),
                &u("https://vpn.corp.example/")
            ),
            None
        );
    }

    #[test]
    fn test_same_registrable_domain() {
        let u = |s: &str| Url::parse(s).unwrap();
        assert!(same_registrable_domain(
            &u("https://edge.corp.example"),
            &u("https://core.corp.example")
        ));
        assert!(same_registrable_domain(
            &u("https://edge.corp.co.uk"),
            &u("https://idp.corp.co.uk")
        ));
        assert!(same_registrable_domain(
            &u("http://localhost:8000"),
            &u("http://127.0.0.1:8080")
        ));

        assert!(!same_registrable_domain(
            &u("https://a.co.uk"),
            &u("https://b.co.uk")
        ));
        assert!(!same_registrable_domain(
            &u("https://edge.corp.com"),
            &u("https://login.microsoftonline.com")
        ));
        assert!(!same_registrable_domain(
            &u("https://edge.corp.com"),
            &u("https://corp.evil.com")
        ));
        assert!(!same_registrable_domain(
            &u("https://co.uk"),
            &u("https://co.uk")
        ));
        assert!(!same_registrable_domain(
            &u("http://edge.corp.com"),
            &u("https://core.corp.com")
        ));
    }
}
