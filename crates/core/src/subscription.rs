//! Bounded subscription loading and managed import shared by desktop clients.
use crate::subscription_identity::reconcile_catalog_reserved;
pub(crate) use crate::subscription_identity::{reconcile_catalog, validate_catalog};
use crate::{
    config_vault::{ConfigVault, SubscriptionEndpoint, SubscriptionSidecar},
    models::*,
    profile_import::{profile_listener_ports, select_generated_ports},
    profiles::{ProfileDocument, ProfileStore},
    xray,
};
use std::{
    io,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

mod device;

#[cfg(test)]
mod mihomo_subscription_tests {
    #[test]
    fn native_subscription_snapshot_does_not_require_xray_sidecar() {
        use super::*;
        let dir = tempfile::tempdir().unwrap();
        let vault = ConfigVault::new(dir.path().join("configs"));
        let store = ProfileStore::new(dir.path().join("profiles.json"));
        let source = serde_json::json!({"proxies": [], "rules": ["MATCH,DIRECT"]});
        let imported = vault.store_generated_mihomo("native", &source).unwrap();
        let profile = Profile {
            id: "native".into(),
            name: "Native".into(),
            backend: TunnelBackend::Mihomo,
            config_path: imported.config_path,
            mihomo: Some(MihomoProfileOptions::default()),
            subscription: Some(
                serde_json::from_value(serde_json::json!({
                    "url": "https://example.test/subscription",
                    "hwid": "registered-device",
                    "endpointCount": 0,
                    "activeIndex": 0
                }))
                .unwrap(),
            ),
            ..Default::default()
        };
        let document = ProfileDocument {
            version: crate::profiles::PROFILE_DOCUMENT_VERSION,
            profiles: vec![profile.clone()],
        };
        store.save(&document).unwrap();
        assert_eq!(
            migrate_endpoint_ids(&vault, &store, "native").unwrap(),
            profile
        );
        assert_eq!(store.load().unwrap(), document);
    }

    #[tokio::test]
    async fn native_fetch_sends_client_identity_and_keeps_document() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 8192];
            let size = stream.read(&mut request).await.unwrap();
            let body = "proxies: []\nproxy-groups: []\nrules: ['MATCH,DIRECT']\n";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).await.unwrap();
            String::from_utf8(request[..size].to_vec())
                .unwrap()
                .to_lowercase()
        });
        let (document, fetched) =
            super::fetch_mihomo(&format!("http://{addr}/source"), "device-id")
                .await
                .unwrap();
        let request = server.await.unwrap();
        assert!(request.lines().any(|line| {
            line.starts_with("user-agent: clash.meta/") && line.contains(" netorch/")
        }));
        assert!(request.contains("x-hwid: device-id"));
        assert!(request.contains("x-device-os:"));
        assert!(fetched.body.contains("proxy-groups:"));
        assert!(document["proxy-groups"].is_array());
    }

    #[tokio::test]
    async fn native_dataset_fetch_keeps_binary_bytes() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n\xff\x00",
                )
                .await
                .unwrap();
        });
        let bytes = super::fetch_mihomo_dataset(&format!("http://{addr}/dataset"))
            .await
            .unwrap();
        assert_eq!(bytes, [0xff, 0]);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn provider_headers_are_not_forwarded_across_origins() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let source = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let source_addr = source.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut upstream, _) = source.accept().await.unwrap();
            let mut request = [0; 8192];
            let read = upstream.read(&mut request).await.unwrap();
            assert!(String::from_utf8_lossy(&request[..read])
                .to_lowercase()
                .contains("x-token: secret"));
            upstream.write_all(format!("HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/data\r\nContent-Length: 0\r\n\r\n").as_bytes()).await.unwrap();
            let (mut downstream, _) = target.accept().await.unwrap();
            let read = downstream.read(&mut request).await.unwrap();
            let forwarded = String::from_utf8_lossy(&request[..read]).to_lowercase();
            downstream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx")
                .await
                .unwrap();
            forwarded
        });
        let headers = std::collections::BTreeMap::from([("x-token".into(), vec!["secret".into()])]);
        super::fetch_mihomo_dataset_with_headers(&format!("http://{source_addr}/data"), &headers)
            .await
            .unwrap();
        assert!(!server.await.unwrap().contains("x-token"));
    }
}

fn referenced_ids(profile: &Profile) -> std::collections::HashSet<String> {
    let mut keys = profile.named_exit_keys();
    if let Some(meta) = &profile.subscription {
        keys.extend(meta.active_key.iter().cloned());
        keys.extend(
            meta.backup_keys
                .iter()
                .chain(&meta.pool_keys)
                .map(|entry| entry.key.clone()),
        );
    }
    keys.extend(
        profile
            .routing
            .iter()
            .filter_map(|rule| rule.target.endpoint_key().map(str::to_owned)),
    );
    keys.extend(profile.xray_dns.outbound_key.iter().cloned());
    keys.extend(
        profile
            .xray_service_checks
            .iter()
            .map(|check| check.endpoint_key.clone()),
    );
    keys
}

/// Migrate legacy URL-derived references before taking a profile snapshot.
pub fn migrate_endpoint_ids(
    vault: &ConfigVault,
    store: &ProfileStore,
    id: &str,
) -> io::Result<Profile> {
    let current = store
        .load()?
        .profiles
        .into_iter()
        .find(|p| p.id == id)
        .ok_or_else(|| invalid("Profile not found"))?;
    if current.backend != TunnelBackend::Xray || current.subscription.is_none() {
        return Ok(current);
    }
    let sidecar = vault.read_subscription_sidecar(id)?;
    if sidecar.version != 0 && !sidecar.migration_pending {
        return Ok(current);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let owner = std::fs::metadata(vault.root().join(id).join("subscription.json"))?.uid();
        if unsafe { libc::geteuid() } == 0
            && (owner != 0 || store.owner_uid()? != 0 || std::env::var_os("SUDO_UID").is_some())
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "subscription identity migration must run as the profile owner",
            ));
        }
    }
    let _guard = store.lock()?;
    let mut document = store.load()?;
    let profile = document
        .profiles
        .iter_mut()
        .find(|p| p.id == id)
        .ok_or_else(|| invalid("Profile not found"))?;
    if profile.backend != TunnelBackend::Xray || profile.subscription.is_none() {
        return Ok(profile.clone());
    }
    let old = vault.read_subscription_sidecar(id)?;
    if old.version != 0 && !old.migration_pending {
        return Ok(profile.clone());
    }
    let mut new = if old.migration_pending {
        old.clone()
    } else {
        let mut reserved = referenced_ids(profile);
        reserved.extend(
            old.endpoints
                .iter()
                .map(|endpoint| legacy_endpoint_key(&endpoint.url)),
        );
        reconcile_catalog_reserved(None, &old.endpoints, &reserved)?
    };
    new.migration_pending = true;
    let resolve = |key: &str, name: Option<&str>| -> Option<String> {
        let matches: Vec<_> = old
            .endpoints
            .iter()
            .enumerate()
            .filter(|(_, endpoint)| legacy_endpoint_key(&endpoint.url) == key)
            .collect();
        let chosen = if matches.len() == 1 {
            Some(matches[0].0)
        } else if let Some(name) = name {
            let named: Vec<_> = matches
                .iter()
                .filter(|(_, endpoint)| endpoint.name == name)
                .collect();
            if named.len() == 1 {
                Some(named[0].0)
            } else {
                None
            }
        } else {
            None
        };
        chosen.map(|index| new.endpoints[index].id.clone())
    };
    let saved_config = crate::config_security::read_xray_config(&profile.config_path, &profile.id)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
    let selected_by_config = profile
        .subscription
        .as_ref()
        .and_then(|meta| meta.active_key.as_ref())
        .and_then(|key| {
            let mut matches = old.endpoints.iter().enumerate().filter(|(_, endpoint)| {
                legacy_endpoint_key(&endpoint.url) == *key
                    && saved_config.as_ref().is_some_and(|saved| {
                        xray::generate_share_link_config_with_http(
                            &endpoint.url,
                            profile.xray_socks_port.unwrap_or(10808),
                            profile.xray_http_port.unwrap_or(10809),
                        )
                        .is_ok_and(|generated| &generated == saved)
                    })
            });
            let (index, _) = matches.next()?;
            if matches.next().is_none() {
                Some(new.endpoints[index].id.clone())
            } else {
                None
            }
        });
    let meta = profile.subscription.as_mut().expect("subscription checked");
    if let Some(key) = meta.active_key.as_mut() {
        if let Some(id) = resolve(key, None).or(selected_by_config) {
            *key = id;
        }
    } else if let Some(endpoint) = new.endpoints.get(meta.active_index) {
        meta.active_key = Some(endpoint.id.clone());
    }
    for reference in meta.backup_keys.iter_mut().chain(meta.pool_keys.iter_mut()) {
        if let Some(id) = resolve(&reference.key, Some(&reference.name)) {
            reference.key = id;
        }
    }
    for rule in profile.routing.iter_mut() {
        if let RoutingTarget::Node { endpoint_key, .. } = &mut rule.target {
            if let Some(id) = resolve(endpoint_key, None) {
                *endpoint_key = id;
            }
        }
    }
    if let Some(key) = &mut profile.xray_dns.outbound_key {
        if let Some(id) = resolve(key, None) {
            *key = id;
        }
    }
    for check in &mut profile.xray_service_checks {
        if let Some(id) = resolve(&check.endpoint_key, None) {
            check.endpoint_key = id;
        }
    }
    for exit in &mut profile.xray_proxy_exits {
        match &mut exit.target {
            ProxyTarget::Node { endpoint_key } => {
                if let Some(id) = resolve(endpoint_key, None) {
                    *endpoint_key = id;
                }
            }
            ProxyTarget::Pool { endpoint_keys } => {
                for key in endpoint_keys {
                    if let Some(id) = resolve(key, None) {
                        *key = id;
                    }
                }
            }
            _ => {}
        }
    }
    sync_endpoint_refs(profile, &new.endpoints);
    let result = profile.clone();
    if let Err(error) = vault.store_subscription_sidecar(id, &new) {
        if vault.store_subscription_sidecar(id, &old).is_err() {
            return Err(failure("subscription identity migration rollback failed"));
        }
        return Err(error);
    }
    if let Err(error) = store.save_locked(&document) {
        if vault.store_subscription_sidecar(id, &old).is_err() {
            return Err(failure("subscription identity migration rollback failed"));
        }
        return Err(error);
    }
    new.migration_pending = false;
    vault
        .store_subscription_sidecar(id, &new)
        .map_err(|_| failure("subscription identity migration finalization failed"))?;
    Ok(result)
}

/// Panels that serve full Xray JSON configs send ~20–40 KiB per server.
pub const MAX_SUBSCRIPTION_BODY_BYTES: usize = 4 * 1024 * 1024;
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn failure(message: &str) -> io::Error {
    io::Error::other(message)
}

/// Keep the format marker first: panels such as Remnawave and Marzban match
/// User-Agent prefixes to choose a subscription format.
pub const SUBSCRIPTION_USER_AGENT: &str =
    concat!("v2rayN/7.13.8 NetOrch/", env!("CARGO_PKG_VERSION"));
pub const MIHOMO_SUBSCRIPTION_USER_AGENT: &str =
    concat!("clash.meta/1.19.34 NetOrch/", env!("CARGO_PKG_VERSION"));

pub fn mihomo_http_client() -> io::Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(MIHOMO_SUBSCRIPTION_USER_AGENT)
        .build()
        .map_err(|_| failure("Could not create the subscription HTTP client"))
}

pub async fn fetch_mihomo(
    source: &str,
    hwid: &str,
) -> io::Result<(serde_json::Value, FetchedSubscription)> {
    let client = mihomo_http_client()?;
    let fetched = fetch(&client, source, hwid).await?;
    let config = crate::mihomo::parse_config(fetched.body.as_bytes())?;
    Ok((config, fetched))
}

pub async fn fetch_mihomo_dataset(source: &str) -> io::Result<Vec<u8>> {
    fetch_mihomo_dataset_with_headers(source, &std::collections::BTreeMap::new()).await
}

pub async fn fetch_mihomo_dataset_with_headers(
    source: &str,
    headers: &std::collections::BTreeMap<String, Vec<String>>,
) -> io::Result<Vec<u8>> {
    async fn download(
        source: &str,
        headers: &std::collections::BTreeMap<String, Vec<String>>,
    ) -> io::Result<Vec<u8>> {
        let client = mihomo_http_client()?;
        let mut url = validate_url(source)?;
        let original = url.origin();
        let mut forward_headers = true;
        let mut safe_headers = reqwest::header::HeaderMap::new();
        for (name, values) in headers {
            let name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| invalid("Invalid Mihomo provider header"))?;
            if matches!(
                name.as_str(),
                "host"
                    | "content-length"
                    | "transfer-encoding"
                    | "connection"
                    | "proxy-authorization"
            ) {
                return Err(invalid("Unsafe Mihomo provider header"));
            }
            for value in values {
                let mut value = reqwest::header::HeaderValue::from_str(value)
                    .map_err(|_| invalid("Invalid Mihomo provider header"))?;
                value.set_sensitive(true);
                safe_headers.append(name.clone(), value);
            }
        }
        for redirect in 0..=5 {
            let mut request = client.get(url.clone());
            if forward_headers {
                request = request.headers(safe_headers.clone());
            }
            let mut response = request
                .send()
                .await
                .map_err(|_| failure("Could not fetch the Mihomo dataset"))?;
            if matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
                if redirect == 5 {
                    return Err(failure("Mihomo dataset redirected too many times"));
                }
                let next = response
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|h| h.to_str().ok())
                    .and_then(|location| url.join(location).ok())
                    .ok_or_else(|| invalid("Invalid Mihomo dataset redirect"))?;
                validate_url(next.as_str())?;
                if url.scheme() == "https" && next.scheme() != "https" {
                    return Err(invalid("Insecure Mihomo dataset redirect was rejected"));
                }
                forward_headers &= next.origin() == original;
                url = next;
                continue;
            }
            if !response.status().is_success() {
                return Err(failure("Mihomo dataset request failed"));
            }
            let mut bytes = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|_| failure("Could not read the Mihomo dataset"))?
            {
                if chunk.len() > MAX_SUBSCRIPTION_BODY_BYTES - bytes.len() {
                    return Err(invalid("Mihomo dataset exceeds the 4 MiB limit"));
                }
                bytes.extend_from_slice(&chunk);
            }
            return Ok(bytes);
        }
        Err(failure("Mihomo dataset redirected too many times"))
    }
    tokio::time::timeout(Duration::from_secs(30), download(source, headers))
        .await
        .map_err(|_| failure("Mihomo dataset request timed out"))?
}

pub const UNSUPPORTED_CLIENT_MESSAGE: &str =
    "The subscription server returned a placeholder instead of servers. It may not recognize this app or require an HWID.";

/// Stable, privacy-preserving device HWID for the `X-HWID` header. Panels with
/// a device limit (e.g. Remnawave) refuse subscriptions without one; deriving
/// it from a machine identifier keeps it identical across imports on this
/// device while never revealing the identifier itself.
pub fn derive_hwid(machine_id: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("network-orchestrator-hwid-v1:{machine_id}").as_bytes());
    let hex: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// True when every link is a panel placeholder such as "App not supported".
pub fn is_unsupported_client_placeholder(urls: &[String]) -> bool {
    const MARKERS: [&str; 4] = [
        "not supported",
        "unsupported",
        "не поддерживается",
        "обновите приложение",
    ];
    !urls.is_empty()
        && urls.iter().all(|url| {
            crate::xray::share_link_name(url).is_some_and(|name| {
                let name = name.to_lowercase();
                MARKERS.iter().any(|marker| name.contains(marker))
            })
        })
}

/// Supported entries of a subscription body (share links or full Xray JSON
/// configs), the number of unsupported entries, and their distinct schemes.
pub fn parse_subscription_body_detailed(body: &str) -> (Vec<String>, usize, Vec<String>) {
    let decoded = base64_decode(body.trim()).unwrap_or_else(|| body.to_string());
    let mut urls = Vec::new();
    let mut skipped = 0;
    let mut schemes: Vec<String> = Vec::new();
    let mut note = |scheme: &str| {
        if !schemes.iter().any(|known| known == scheme) {
            schemes.push(scheme.to_string());
        }
    };
    let trimmed = decoded.trim();
    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) {
            let configs = match value {
                serde_json::Value::Array(items) => items,
                other => vec![other],
            };
            for config in &configs {
                match crate::xray::xray_json_entry(config) {
                    Ok(entry) => urls.push(entry),
                    Err(_) => {
                        skipped += 1;
                        note("json");
                    }
                }
            }
            return (urls, skipped, schemes);
        }
    }
    for line in decoded
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        if line.starts_with("vless://")
            || line.starts_with("hysteria2://")
            || line.starts_with("hy2://")
        {
            urls.push(line.to_string());
        } else {
            skipped += 1;
            note(
                line.split_once("://")
                    .map(|(scheme, _)| scheme)
                    .unwrap_or("unknown"),
            );
        }
    }
    (urls, skipped, schemes)
}

/// Supported entries and the distinct schemes of skipped lines.
pub fn parse_subscription_body(body: &str) -> (Vec<String>, Vec<String>) {
    let (urls, _, schemes) = parse_subscription_body_detailed(body);
    (urls, schemes)
}

pub fn parse_subscription_userinfo(value: &str) -> Option<SubscriptionUserInfo> {
    if value.len() > 512 {
        return None;
    }
    let mut upload = None;
    let mut download = None;
    let mut total = None;
    let mut expire = None;
    for field in value.split(';').take(16) {
        let Some((key, raw)) = field.trim().split_once('=') else {
            continue;
        };
        if !matches!(key.trim(), "upload" | "download" | "total" | "expire") {
            continue;
        }
        let number = raw.trim().parse::<u64>().ok()?;
        if number > 9_007_199_254_740_991 {
            return None;
        }
        match key.trim() {
            "upload" => upload = Some(number),
            "download" => download = Some(number),
            "total" => total = Some(number),
            "expire" => expire = Some(number),
            _ => {}
        }
    }
    Some(SubscriptionUserInfo {
        upload_bytes: upload?,
        download_bytes: download?,
        total_bytes: total.filter(|total| *total > 0),
        expires_at_unix: expire.filter(|expire| *expire > 0 && *expire <= 253_402_300_799),
    })
}

/// Best-effort standard base64 decoder that tolerates missing padding and
/// whitespace. Returns `None` if the input is not valid base64.
pub fn base64_decode(input: &str) -> Option<String> {
    use base64::Engine;
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return None;
    }
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
        .iter()
        .find_map(|engine| {
            engine
                .decode(&cleaned)
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok())
        })
}

pub fn http_client() -> io::Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(SUBSCRIPTION_USER_AGENT)
        .build()
        .map_err(|_| failure("Could not create the subscription HTTP client"))
}
pub fn validate_url(value: &str) -> io::Result<reqwest::Url> {
    let url = reqwest::Url::parse(value.trim())
        .map_err(|_| invalid("Enter a valid HTTP or HTTPS subscription URL"))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(invalid("Enter a valid HTTP or HTTPS subscription URL"));
    }
    Ok(url)
}
pub struct FetchedSubscription {
    pub body: String,
    pub content_type: Option<String>,
    /// Response header names only (never values), for diagnostics.
    pub header_names: Vec<String>,
    pub meta: ResponseMeta,
}

/// Optional metadata a subscription response announces alongside the body.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResponseMeta {
    pub user_info: Option<SubscriptionUserInfo>,
    pub provider_title: Option<String>,
    pub announce: Option<String>,
    pub support_url: Option<String>,
    pub web_page_url: Option<String>,
    pub update_interval_hours: Option<u32>,
}

/// Decode a textual subscription header (`Profile-Title`, `Announce`): plain,
/// percent-encoded or `base64:`-prefixed. Rejects oversized values and control
/// characters; only announcements may contain newlines.
pub fn parse_text_header(value: &str, max_chars: usize, allow_newlines: bool) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > max_chars * 2 {
        return None;
    }
    let decoded = if let Some(encoded) = trimmed.strip_prefix("base64:") {
        base64_decode(encoded.trim())?
    } else {
        xray::percent_decode(trimmed)
    };
    let text = decoded.trim();
    if text.is_empty() || text.chars().count() > max_chars {
        return None;
    }
    if text
        .chars()
        .any(|c| char::is_control(c) && !(allow_newlines && c == '\n'))
    {
        return None;
    }
    Some(text.to_string())
}

pub fn parse_provider_title(value: &str) -> Option<String> {
    parse_text_header(value, 200, false)
}

/// Accept only http(s) links for `Support-Url` / `Profile-Web-Page-Url`;
/// they end up behind clickable links in the UI.
pub fn parse_url_header(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 300 {
        return None;
    }
    let url = reqwest::Url::parse(trimmed).ok()?;
    matches!(url.scheme(), "https" | "http").then(|| trimmed.to_string())
}

/// Collect every supported metadata header, falling back to `#key: value`
/// comment lines in the body for panels that announce metadata there.
pub fn response_meta(headers: &[(String, String)], body: &str) -> ResponseMeta {
    let decoded = base64_decode(body.trim()).unwrap_or_else(|| body.to_string());
    let get = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.clone())
            .or_else(|| {
                decoded.lines().find_map(|line| {
                    let rest = line.trim().strip_prefix('#')?.trim_start();
                    let (key, value) = rest.split_once(':')?;
                    key.trim()
                        .eq_ignore_ascii_case(name)
                        .then(|| value.trim().to_string())
                })
            })
    };
    ResponseMeta {
        user_info: get("subscription-userinfo")
            .as_deref()
            .and_then(parse_subscription_userinfo),
        provider_title: get("profile-title")
            .as_deref()
            .and_then(parse_provider_title),
        announce: get("announce")
            .as_deref()
            .and_then(|value| parse_text_header(value, 2000, true)),
        support_url: get("support-url").as_deref().and_then(parse_url_header),
        web_page_url: get("profile-web-page-url")
            .as_deref()
            .and_then(parse_url_header),
        update_interval_hours: get("profile-update-interval")
            .and_then(|value| value.trim().parse::<u32>().ok())
            .filter(|hours| (1..=24 * 365).contains(hours)),
    }
}

/// [`response_meta`] for a reqwest header map.
pub fn response_meta_from_headers(
    headers: &reqwest::header::HeaderMap,
    body: &str,
) -> ResponseMeta {
    let pairs: Vec<(String, String)> = headers
        .iter()
        .filter_map(|(name, value)| {
            Some((name.as_str().to_string(), value.to_str().ok()?.to_string()))
        })
        .collect();
    response_meta(&pairs, body)
}

/// Compose the profile display name as `{provider} · {endpoint}`. When the
/// endpoint name already carries the provider prefix (with any separator)
/// it is re-joined with ` · `.
pub fn subscription_profile_name(provider_title: Option<&str>, endpoint_name: &str) -> String {
    let Some(title) = provider_title
        .map(str::trim)
        .filter(|title| !title.is_empty())
    else {
        return endpoint_name.to_string();
    };
    if let Some(rest) = endpoint_name.strip_prefix(title) {
        let rest = rest.trim_start();
        if rest.starts_with(['-', '–', '—', '|', '·', '•']) {
            let stripped = rest
                .trim_start_matches(['-', '–', '—', '|', '·', '•', ' '])
                .trim();
            return if stripped.is_empty() {
                title.to_string()
            } else {
                format!("{title} · {stripped}")
            };
        }
    }
    if endpoint_name == title {
        return title.to_string();
    }
    format!("{title} · {endpoint_name}")
}

/// The last ` · ` / ` - ` / ` – ` / ` — ` / ` | `-delimited segment of an
/// endpoint name — "AcmeVPN · ⚡ NL" → "⚡ NL". Returns the whole name when
/// no separator is present.
fn endpoint_tail(endpoint_name: &str) -> &str {
    for sep in [" · ", " • ", " - ", " – ", " — ", " | "] {
        if let Some((_, tail)) = endpoint_name.rsplit_once(sep) {
            let tail = tail.trim();
            if !tail.is_empty() {
                return tail;
            }
        }
    }
    endpoint_name
}

/// True when `profile_name` is the auto-generated name of `endpoint_name` —
/// bare, provider-prefixed, or the provider-less tail of a prefixed name.
/// Separator-insensitive, so names from older releases still follow the
/// selected server.
fn auto_profile_name_matches(
    provider_title: Option<&str>,
    endpoint_name: &str,
    profile_name: &str,
) -> bool {
    endpoint_name == profile_name
        || subscription_profile_name(provider_title, endpoint_name) == profile_name
        || endpoint_tail(endpoint_name) == profile_name
        || subscription_profile_name(provider_title, profile_name)
            == subscription_profile_name(provider_title, endpoint_name)
}

/// A profile name the app generated from one of its servers (optionally with
/// the provider prefix); such names follow the selected server, a name the
/// user typed is kept.
fn is_generated_name(
    name: &str,
    provider_title: Option<&str>,
    endpoints: &[SubscriptionEndpoint],
) -> bool {
    endpoints
        .iter()
        .any(|endpoint| auto_profile_name_matches(provider_title, &endpoint.name, name))
}

/// Secret-free description of a subscription response for diagnostics:
/// format, size, line count and share-link schemes. Never includes hosts,
/// credentials, names or any other part of the body.
pub fn summarize_subscription_body(body: &str, content_type: Option<&str>) -> String {
    let trimmed = body.trim();
    let decoded = base64_decode(trimmed);
    let text = decoded.as_deref().unwrap_or(trimmed);
    let format = if decoded.is_some() {
        "base64"
    } else if trimmed.starts_with('{') || trimmed.starts_with('[') {
        "json"
    } else if trimmed.to_ascii_lowercase().starts_with("<!doctype")
        || trimmed.to_ascii_lowercase().starts_with("<html")
    {
        "html"
    } else if text.lines().any(|line| line.starts_with("proxies:")) {
        "yaml"
    } else {
        "plain"
    };
    let mut schemes = std::collections::BTreeMap::<String, usize>::new();
    let mut lines = 0;
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        lines += 1;
        let scheme = line
            .split_once("://")
            .map(|(scheme, _)| scheme)
            .filter(|scheme| {
                !scheme.is_empty()
                    && scheme.len() <= 16
                    && scheme
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-')
            })
            .map(|scheme| scheme.to_ascii_lowercase())
            .unwrap_or_else(|| "other".into());
        *schemes.entry(scheme).or_default() += 1;
    }
    let schemes = schemes
        .iter()
        .map(|(scheme, count)| format!("{scheme}×{count}"))
        .collect::<Vec<_>>()
        .join(", ");
    let content_type = content_type
        .map(|value| value.split(';').next().unwrap_or("").trim().to_string())
        .filter(|value| {
            value.len() <= 64
                && value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "/+-.".contains(c))
        })
        .unwrap_or_else(|| "-".into());
    format!(
        "format={format} bytes={} lines={lines} content-type={content_type} schemes: {}",
        body.len(),
        if schemes.is_empty() { "-" } else { &schemes }
    )
}
/// Use a subscription HTTP client with automatic redirects disabled.
pub async fn fetch(
    client: &reqwest::Client,
    source: &str,
    hwid: &str,
) -> io::Result<FetchedSubscription> {
    tokio::time::timeout(Duration::from_secs(30), fetch_inner(client, source, hwid))
        .await
        .map_err(|_| failure("Subscription request timed out"))?
}
async fn fetch_inner(
    client: &reqwest::Client,
    source: &str,
    hwid: &str,
) -> io::Result<FetchedSubscription> {
    let original = validate_url(source)?;
    let hwid = if hwid.is_empty() {
        None
    } else {
        let mut header = reqwest::header::HeaderValue::from_str(hwid)
            .map_err(|_| invalid("Invalid subscription HWID"))?;
        header.set_sensitive(true);
        Some(header)
    };
    let device_headers = device::headers().await;
    let mut url = original.clone();
    let mut forward_device = true;
    for redirect in 0..=5 {
        let mut request = client.get(url.clone());
        if forward_device {
            for (name, value) in device_headers {
                request = request.header(name, value.clone());
            }
            if let Some(hwid) = &hwid {
                request = request.header("X-HWID", hwid.clone());
            }
        }
        let mut response = request.send().await.map_err(|_| {
            failure("Could not fetch the subscription. Check the URL and network connection.")
        })?;
        if matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
            if redirect == 5 {
                return Err(failure("Subscription redirected too many times"));
            }
            let next = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|h| h.to_str().ok())
                .and_then(|location| url.join(location).ok())
                .ok_or_else(|| invalid("Invalid subscription redirect"))?;
            validate_url(next.as_str())?;
            if url.scheme() == "https" && next.scheme() != "https" {
                return Err(invalid("Insecure subscription redirect was rejected"));
            }
            forward_device &= next.origin() == original.origin();
            url = next;
            continue;
        }
        if !response.status().is_success() {
            return Err(failure(&format!(
                "Subscription server returned HTTP {}",
                response.status().as_u16()
            )));
        }
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|h| h.to_str().ok())
            .map(str::to_string);
        let header_names: Vec<String> = response
            .headers()
            .keys()
            .map(|name| name.as_str().to_string())
            .collect();
        let headers = response.headers().clone();
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| failure("Could not read the subscription response"))?
        {
            if chunk.len() > MAX_SUBSCRIPTION_BODY_BYTES - bytes.len() {
                return Err(invalid("Subscription response exceeds the 4 MiB limit"));
            }
            bytes.extend_from_slice(&chunk);
        }
        let body =
            String::from_utf8(bytes).map_err(|_| invalid("Subscription response is not UTF-8"))?;
        let meta = response_meta_from_headers(&headers, &body);
        return Ok(FetchedSubscription {
            body,
            content_type,
            header_names,
            meta,
        });
    }
    Err(failure("Subscription redirected too many times"))
}

pub struct SubscriptionImport<'a> {
    pub id: &'a str,
    pub url: &'a str,
    pub hwid: &'a str,
    pub name: &'a str,
    pub refresh_interval_minutes: Option<u32>,
}
pub fn import_body(
    vault: &ConfigVault,
    store: &ProfileStore,
    request: &SubscriptionImport<'_>,
    body: &str,
    meta: ResponseMeta,
    xray_mode: XrayMode,
    available: impl Fn(u16) -> bool,
) -> io::Result<BatchImportResult> {
    crate::config_vault::sanitize_profile_id(request.id)?;
    validate_url(request.url)?;
    if body.len() > MAX_SUBSCRIPTION_BODY_BYTES {
        return Err(invalid("Subscription response exceeds the 4 MiB limit"));
    }
    if request
        .refresh_interval_minutes
        .is_some_and(|m| !matches!(m, 15 | 60 | 360))
    {
        return Err(invalid("unsupported subscription refresh interval"));
    }
    let document = store.load()?;
    if document.profiles.iter().any(|p| p.id == request.id) {
        return Err(invalid("A profile with this identifier already exists"));
    }
    let (urls, unsupported, skipped_protocols) = parse_subscription_body_detailed(body);
    if urls.is_empty() {
        return Err(invalid("Subscription contained no supported share links"));
    }
    if is_unsupported_client_placeholder(&urls) {
        return Err(invalid(UNSUPPORTED_CLIENT_MESSAGE));
    }
    let used = profile_listener_ports(&document.profiles, "");
    let (socks, http) = select_generated_ports(None, None, &used, available)?;
    let mut errors = Vec::new();
    if unsupported != 0 {
        errors.push(BatchImportError {
            path: "Subscription".into(),
            error: format!("{unsupported} unsupported share link(s) skipped"),
        });
    }
    let mut endpoints = Vec::new();
    let mut first_config = None;
    for (index, uri) in urls.into_iter().enumerate() {
        match xray::generate_share_link_config_with_http(&uri, socks, http) {
            Ok(config) => {
                if first_config.is_none() {
                    first_config = Some(config);
                }
                let name = xray::share_link_name(&uri)
                    .unwrap_or_else(|| format!("Endpoint {}", endpoints.len() + 1));
                endpoints.push(SubscriptionEndpoint {
                    id: String::new(),
                    url: uri,
                    name,
                });
            }
            Err(_) => errors.push(BatchImportError {
                path: format!("Endpoint {}", index + 1),
                error: "Invalid or unsupported share link".into(),
            }),
        }
    }
    let sidecar = reconcile_catalog(None, &endpoints)?;
    let endpoints = &sidecar.endpoints;
    let first_config =
        first_config.ok_or_else(|| invalid("Subscription contained no valid share links"))?;
    let body = serde_json::to_vec_pretty(&first_config)?;
    let imported = vault.store_generated_xray(request.id, &body)?;
    let result = (|| {
        vault.store_subscription_sidecar(request.id, &sidecar)?;
        let profile = Profile {
            id: request.id.into(),
            name: if request.name.trim().is_empty() {
                subscription_profile_name(meta.provider_title.as_deref(), &endpoints[0].name)
            } else {
                request.name.trim().into()
            },
            backend: TunnelBackend::Xray,
            config_path: imported.config_path,
            xray_socks_port: Some(socks),
            xray_http_port: Some(http),
            xray_mode,
            subscription: Some(SubscriptionMeta {
                url: request.url.trim().into(),
                hwid: request.hwid.into(),
                endpoint_count: endpoints.len(),
                active_index: 0,
                refresh_interval_minutes: request.refresh_interval_minutes,
                last_refresh_at_unix: Some(
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs(),
                ),
                last_refresh_error: None,
                user_info: meta.user_info,
                provider_title: meta.provider_title,
                announce: meta.announce,
                support_url: meta.support_url,
                web_page_url: meta.web_page_url,
                update_interval_hours: meta.update_interval_hours,
                skipped_protocols,
                active_key: Some(endpoints[0].id.clone()),
                backup_keys: Vec::new(),
                auto_return_primary: None,
                probe_url: None,
                node_pool: None,
                pool_keys: Vec::new(),
            }),
            ..Profile::default()
        };
        store.upsert(profile)
    })();
    match result {
        Ok(document) => Ok(BatchImportResult {
            profiles: document.profiles,
            errors,
        }),
        Err(error) => {
            let _ = vault.remove_profile(request.id);
            Err(error)
        }
    }
}

pub fn switch_endpoint(
    vault: &ConfigVault,
    store: &ProfileStore,
    id: &str,
    index: usize,
    available: impl Fn(u16) -> bool,
) -> io::Result<ProfileDocument> {
    migrate_endpoint_ids(vault, store, id)?;
    let endpoints = vault.read_subscription_endpoints(id)?;
    let key = endpoints
        .get(index)
        .ok_or_else(|| invalid("Invalid endpoint index"))?
        .id
        .clone();
    switch_endpoint_key(vault, store, id, &key, available)
}

/// Select the primary endpoint by its persisted ID.
/// The key must resolve to a current endpoint — a key the refresh dropped
/// is rejected instead of retargeted to whatever took its position.
pub fn switch_endpoint_key(
    vault: &ConfigVault,
    store: &ProfileStore,
    id: &str,
    key: &str,
    available: impl Fn(u16) -> bool,
) -> io::Result<ProfileDocument> {
    migrate_endpoint_ids(vault, store, id)?;
    let document = store.load()?;
    let profile = prepare_endpoint_switch(vault, &document.profiles, id, key, available)?;
    let old_path = &document
        .profiles
        .iter()
        .find(|stored| stored.id == id)
        .expect("the prepared profile came from this document")
        .config_path;
    let new_path = profile.config_path.clone();
    match store.upsert(profile) {
        Ok(document) => {
            if vault.is_managed_profile_path(id, old_path) {
                vault.remove_revision_for_config(old_path)?;
            }
            Ok(document)
        }
        Err(error) => {
            let _ = vault.remove_revision_for_config(&new_path);
            Err(error)
        }
    }
}

/// Build a candidate revision and selection without changing the store or
/// removing its current revision. A live switch commits only after connecting.
pub fn prepare_endpoint_switch(
    vault: &ConfigVault,
    profiles: &[Profile],
    id: &str,
    key: &str,
    available: impl Fn(u16) -> bool,
) -> io::Result<Profile> {
    if !valid_endpoint_key(key) {
        return Err(invalid("Invalid endpoint key"));
    }
    let mut profile = profiles
        .iter()
        .find(|p| p.id == id)
        .cloned()
        .ok_or_else(|| invalid("Profile not found"))?;
    let subscription = profile
        .subscription
        .as_mut()
        .ok_or_else(|| invalid("Profile is not a subscription"))?;
    let endpoints = vault.read_subscription_endpoints(id)?;
    let index = key_index(&endpoints, key)
        .ok_or_else(|| invalid("Endpoint is no longer part of the subscription"))?;
    let endpoint = &endpoints[index];
    let used = profile_listener_ports(profiles, id);
    let (socks, http) = select_generated_ports(
        profile.xray_socks_port,
        profile.xray_http_port,
        &used,
        |port| profile.xray_mode == XrayMode::Tun || available(port),
    )?;
    let config = xray::generate_share_link_config_with_http(&endpoint.url, socks, http)
        .map_err(|_| invalid("Invalid or unsupported share link"))?;
    let imported = vault.store_generated_xray(id, &serde_json::to_vec_pretty(&config)?)?;
    profile.config_path = imported.config_path;
    profile.xray_socks_port = Some(socks);
    profile.xray_http_port = Some(http);
    // Generated names follow the selection; a user-chosen name is kept.
    let title = subscription.provider_title.clone();
    if is_generated_name(&profile.name, title.as_deref(), &endpoints) {
        profile.name = subscription_profile_name(title.as_deref(), &endpoint.name);
    }
    subscription.active_index = index;
    subscription.active_key = Some(key.to_string());
    subscription.endpoint_count = endpoints.len();
    Ok(profile)
}

/// Endpoint rows for clients: real endpoints first (key + flags), then
/// `is_missing` rows for unavailable saved choices.
pub fn list_endpoints(
    vault: &ConfigVault,
    store: &ProfileStore,
    id: &str,
) -> io::Result<Vec<SubscriptionEndpointInfo>> {
    let profile = migrate_endpoint_ids(vault, store, id)?;
    let subscription = profile
        .subscription
        .as_ref()
        .ok_or_else(|| invalid("Profile is not a subscription"))?;
    let SubscriptionSidecar {
        endpoints, history, ..
    } = vault.read_subscription_sidecar(id)?;
    let active_key = stored_active_key(&profile).or_else(|| {
        endpoints
            .get(subscription.active_index)
            .map(|endpoint| endpoint.id.clone())
    });
    let backup: std::collections::HashSet<&str> = subscription
        .backup_keys
        .iter()
        .map(|backup| backup.key.as_str())
        .collect();
    let named = profile.named_exit_keys();
    let pooled: std::collections::HashSet<&str> = subscription
        .pool_keys
        .iter()
        .filter(|member| {
            subscription.node_pool.is_some()
                && active_key.as_deref() != Some(member.key.as_str())
                && !backup.contains(member.key.as_str())
                && !profile
                    .routing
                    .iter()
                    .any(|rule| rule.target.endpoint_key() == Some(member.key.as_str()))
                && profile.xray_dns.outbound_key.as_deref() != Some(member.key.as_str())
                && !named.contains(member.key.as_str())
        })
        .map(|member| member.key.as_str())
        .collect();
    let mut rows: Vec<SubscriptionEndpointInfo> = endpoints
        .iter()
        .map(|endpoint| {
            let key = endpoint.id.clone();
            SubscriptionEndpointInfo {
                name: endpoint.name.clone(),
                active: active_key.as_deref() == Some(key.as_str()),
                protocol: xray::endpoint_protocol(&endpoint.url),
                key: key.clone(),
                is_backup: backup.contains(key.as_str()),
                is_missing: false,
                in_pool: pooled.contains(key.as_str()),
            }
        })
        .collect();
    if let Some(key) = active_key.filter(|key| !rows.iter().any(|row| row.key == *key)) {
        rows.push(SubscriptionEndpointInfo {
            name: key.clone(),
            active: true,
            protocol: None,
            is_backup: backup.contains(key.as_str()),
            is_missing: true,
            in_pool: false,
            key,
        });
    }
    for stored in subscription.backup_keys.iter().chain(
        subscription
            .pool_keys
            .iter()
            .filter(|member| pooled.contains(member.key.as_str())),
    ) {
        if key_index(&endpoints, &stored.key).is_none()
            && !rows.iter().any(|row| row.key == stored.key)
        {
            rows.push(SubscriptionEndpointInfo {
                name: stored.name.clone(),
                active: false,
                protocol: None,
                key: stored.key.clone(),
                is_backup: backup.contains(stored.key.as_str()),
                is_missing: true,
                in_pool: pooled.contains(stored.key.as_str()),
            });
        }
    }
    for key in profile
        .xray_proxy_exits
        .iter()
        .flat_map(|exit| exit.target.endpoint_keys())
    {
        if rows.iter().any(|row| row.key == *key) {
            continue;
        }
        let name = history
            .iter()
            .find(|entry| entry.id == *key && !entry.last_name.is_empty())
            .map(|entry| crate::vpn::redact_runtime_log(&entry.last_name))
            .unwrap_or_else(|| key.clone());
        rows.push(SubscriptionEndpointInfo {
            name,
            key: key.clone(),
            active: false,
            protocol: None,
            is_backup: false,
            is_missing: true,
            in_pool: false,
        });
    }
    Ok(rows)
}

/// Ordered failover candidates behind the primary. Well-formed keys that do
/// not resolve are kept (`EndpointRef.name` keeps the last known name):
/// they may reappear, and dropping them would silently lose a user choice.
/// The primary's own key inside the list is ignored.
pub fn set_backup_endpoints(
    vault: &ConfigVault,
    store: &ProfileStore,
    id: &str,
    keys: &[String],
) -> io::Result<ProfileDocument> {
    if keys.len() >= MAX_FAILOVER_NODES {
        return Err(invalid("At most seven backup endpoints can be selected"));
    }
    let mut profile = migrate_endpoint_ids(vault, store, id)?;
    if profile.subscription.is_none() {
        return Err(invalid("Profile is not a subscription"));
    }
    let endpoints = vault.read_subscription_endpoints(id)?;
    let mut refs = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for key in keys {
        if !valid_endpoint_key(key) {
            return Err(invalid("Invalid endpoint key"));
        }
        if !seen.insert(key.as_str()) {
            return Err(invalid("Duplicate failover endpoint"));
        }
        let name = key_index(&endpoints, key)
            .map(|index| endpoints[index].name.clone())
            .unwrap_or_else(|| key.clone());
        refs.push(EndpointRef {
            key: key.clone(),
            name,
        });
    }
    let active = stored_active_key(&profile).or_else(|| {
        profile
            .subscription
            .as_ref()
            .and_then(|subscription| endpoints.get(subscription.active_index))
            .map(|endpoint| endpoint.id.clone())
    });
    refs.retain(|reference| Some(reference.key.as_str()) != active.as_deref());
    profile
        .subscription
        .as_mut()
        .expect("checked above")
        .backup_keys = refs;
    store.upsert(profile)
}

/// Whether the daemon steers the tunnel back to the primary once it probes
/// healthy again after a failover.
pub fn set_auto_return_primary(
    store: &ProfileStore,
    id: &str,
    enabled: bool,
) -> io::Result<ProfileDocument> {
    let mut profile = subscription_profile(store, id)?;
    profile
        .subscription
        .as_mut()
        .expect("checked above")
        .auto_return_primary = Some(enabled);
    store.upsert(profile)
}

/// Replace the profile's pinned routes wholesale. Keys are validated for
/// shape only: a pinned node that left the subscription stays configured
/// and fail-closed (marked `missing`), never rerouted. Selector syntax is
/// the same as `DomainPolicy` domain rules — no IP selectors.
pub fn set_pinned_routes(
    vault: &ConfigVault,
    store: &ProfileStore,
    id: &str,
    routes: Vec<PinnedRoute>,
) -> io::Result<ProfileDocument> {
    let mut profile = migrate_endpoint_ids(vault, store, id)?;
    if profile.subscription.is_none() {
        return Err(invalid("Profile is not a subscription"));
    }
    let endpoints = vault.read_subscription_endpoints(id)?;
    for route in &routes {
        if !valid_endpoint_key(&route.endpoint_key) {
            return Err(invalid("Invalid pinned endpoint key"));
        }
        if route.selectors.is_empty() || route.selectors.len() > 128 {
            return Err(invalid("A pinned route needs 1-128 selectors"));
        }
        xray::validate_routing_policy_selectors(&[DomainPolicy {
            domains: route.selectors.clone(),
            target: DomainRouteTarget::Direct,
        }])?;
        for selector in &route.selectors {
            if let Some(("ip", _)) = xray::classify_routing_selector(selector)? {
                return Err(invalid("Pinned routes take domain selectors only"));
            }
        }
    }
    let mut routes = routes.into_iter();
    let mut user = Vec::with_capacity(profile.routing.user.len());
    for rule in profile.routing.user.drain(..) {
        if matches!(rule.target, RoutingTarget::Node { .. }) {
            if let Some(route) = routes.next() {
                user.push(RoutingRule::from(route));
            }
        } else {
            user.push(rule);
        }
    }
    user.extend(routes.map(RoutingRule::from));
    profile.routing.user = user;
    sync_endpoint_refs(&mut profile, &endpoints);
    store.upsert(profile)
}

/// Ordered failover candidates for a connect: the primary first, then the
/// stored backups that still resolve, then the verified auto-pool members
/// (the pool extends the ordered list, never reorders it). Missing backups
/// are skipped (they are kept in `backup_keys`/`pool_keys` and may
/// reappear); pinned routes are returned separately with their missing
/// flag refreshed.
pub fn failover_plan(
    vault: &ConfigVault,
    profile: &Profile,
) -> io::Result<(Vec<SubscriptionEndpoint>, Vec<PinnedRoute>)> {
    let subscription = profile
        .subscription
        .as_ref()
        .ok_or_else(|| invalid("Profile is not a subscription"))?;
    let endpoints = vault.read_subscription_endpoints(&profile.id)?;
    let active_key = stored_active_key(profile).or_else(|| {
        endpoints
            .get(subscription.active_index)
            .map(|endpoint| endpoint.id.clone())
    });
    let primary_index = active_key
        .as_deref()
        .and_then(|key| key_index(&endpoints, key))
        .ok_or_else(|| invalid("The selected endpoint left the subscription"))?;
    let mut nodes = vec![endpoints[primary_index].clone()];
    let named = profile.named_exit_keys();
    for backup in subscription
        .backup_keys
        .iter()
        .chain(subscription.pool_keys.iter().filter(|node| {
            subscription.node_pool.is_some()
                && !profile
                    .routing
                    .iter()
                    .any(|rule| rule.target.endpoint_key() == Some(node.key.as_str()))
                && profile.xray_dns.outbound_key.as_deref() != Some(node.key.as_str())
                && !named.contains(node.key.as_str())
        }))
    {
        if nodes.len() == MAX_FAILOVER_NODES {
            break;
        }
        if let Some(index) = key_index(&endpoints, &backup.key) {
            if !nodes.iter().any(|node| node.id == endpoints[index].id) {
                nodes.push(endpoints[index].clone());
            }
        }
    }
    let pinned = profile
        .routing
        .iter()
        .filter_map(|rule| match &rule.target {
            RoutingTarget::Node { endpoint_key, .. } => Some(PinnedRoute {
                selectors: rule.selectors.clone(),
                endpoint_key: endpoint_key.clone(),
                missing: key_index(&endpoints, endpoint_key).is_none(),
            }),
            _ => None,
        })
        .collect();
    Ok((nodes, pinned))
}

/// Maximum failover candidates (primary + backups): bounds the loopback
/// probe listeners the daemon creates per tunnel.
pub const MAX_FAILOVER_NODES: usize = 8;

/// Auto-refresh cadences the clients offer, in minutes.
pub const REFRESH_INTERVALS: [u32; 3] = [15, 60, 360];

/// Whether an auto-refreshing subscription is due (its interval elapsed since
/// the last attempt, successful or not).
pub fn refresh_due(subscription: &SubscriptionMeta, now: u64) -> bool {
    let Some(minutes) = subscription.refresh_interval_minutes else {
        return false;
    };
    REFRESH_INTERVALS.contains(&minutes)
        && subscription
            .last_refresh_at_unix
            .is_none_or(|last| now.saturating_sub(last) >= u64::from(minutes) * 60)
}

fn subscription_profile(store: &ProfileStore, id: &str) -> io::Result<Profile> {
    store
        .load()?
        .profiles
        .into_iter()
        .find(|p| p.id == id && p.subscription.is_some())
        .ok_or_else(|| invalid("Profile is not a subscription"))
}

/// Store a replacement source without fetching it or modifying cached configs.
pub fn set_url(store: &ProfileStore, id: &str, value: &str) -> io::Result<()> {
    let url = validate_url(value)?;
    store
        .update_profile(id, |profile| {
            if !matches!(profile.backend, TunnelBackend::Xray | TunnelBackend::Mihomo) {
                return Err(invalid("Profile is not a subscription"));
            }
            let subscription = profile
                .subscription
                .as_mut()
                .ok_or_else(|| invalid("Profile is not a subscription"))?;
            subscription.url = url.into();
            Ok(())
        })
        .map(drop)
        .map_err(|_| failure("Could not save the subscription URL"))
}

/// Set (or clear) the auto-refresh interval; the clock restarts now.
pub fn set_refresh_interval(
    store: &ProfileStore,
    id: &str,
    minutes: Option<u32>,
    now: u64,
) -> io::Result<ProfileDocument> {
    if minutes.is_some_and(|m| !REFRESH_INTERVALS.contains(&m)) {
        return Err(invalid("unsupported subscription refresh interval"));
    }
    let mut profile = subscription_profile(store, id)?;
    let subscription = profile.subscription.as_mut().expect("checked above");
    subscription.refresh_interval_minutes = minutes;
    subscription.last_refresh_at_unix = Some(now);
    store.upsert(profile)
}

/// Remember a failed refresh so auto-refresh waits a full interval.
pub fn record_refresh_failure(store: &ProfileStore, id: &str, now: u64) -> io::Result<()> {
    let mut profile = subscription_profile(store, id)?;
    let subscription = profile.subscription.as_mut().expect("checked above");
    subscription.last_refresh_at_unix = Some(now);
    subscription.last_refresh_error = Some("Refresh failed".into());
    store.upsert(profile).map(|_| ())
}

/// Key format: 16 lowercase hex characters of a SHA-256 digest.
pub fn valid_endpoint_key(key: &str) -> bool {
    key.len() == 16
        && key
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn key_digest(identity: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(identity.as_bytes())
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Legacy URL-derived key, used only to migrate pre-identity profiles.
pub fn legacy_endpoint_key(url: &str) -> String {
    let trimmed = url.trim();
    if trimmed.starts_with(xray::XRAY_JSON_PREFIX) {
        let identity = xray::xray_json_identity(trimmed).unwrap_or_else(|| trimmed.to_string());
        return key_digest(&identity);
    }
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return key_digest(trimmed);
    };
    let rest = rest.split_once('#').map(|(link, _)| link).unwrap_or(rest);
    let (authority, query) = match rest.split_once('?') {
        Some((authority, query)) => (authority, query),
        None => (rest, ""),
    };
    // Userinfo is stripped at the last '@' (a '@' inside it is always
    // percent-encoded), leaving `host:port` only.
    let host = authority
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(authority);
    let mut params: Vec<&str> = query.split('&').filter(|part| !part.is_empty()).collect();
    params.sort_unstable();
    key_digest(&format!(
        "{}|{}|{}",
        scheme.to_ascii_lowercase(),
        host.to_ascii_lowercase(),
        params.join("&")
    ))
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshOutcome {
    pub endpoint_count: usize,
    pub active_index: usize,
    pub skipped_count: usize,
    pub fallback_used: bool,
    pub cleanup_failed: bool,
}

/// Replace a subscription's endpoints with a freshly fetched body, keeping
/// the selected server when it still exists. Placeholder-only bodies are
/// rejected and every write is rolled back on failure.
/// With `preserve_selected`, occupied configured listener ports are retained,
/// and a removed primary keeps its saved config/key rather than selecting a
/// different server. Already-running children continue using their own snapshot.
pub fn refresh_body(
    vault: &ConfigVault,
    store: &ProfileStore,
    id: &str,
    body: &str,
    meta: ResponseMeta,
    preserve_selected: bool,
    available: impl Fn(u16) -> bool,
) -> io::Result<RefreshOutcome> {
    if body.len() > MAX_SUBSCRIPTION_BODY_BYTES {
        return Err(invalid("Subscription response exceeds the 4 MiB limit"));
    }
    migrate_endpoint_ids(vault, store, id)?;
    let _guard = store.lock()?;
    let mut document = store.load()?;
    let mut profile = document
        .profiles
        .iter()
        .find(|p| p.id == id)
        .cloned()
        .ok_or_else(|| invalid("Profile not found"))?;
    let old_index = profile
        .subscription
        .as_ref()
        .ok_or_else(|| invalid("Profile is not a subscription"))?
        .active_index;
    // TUN replaces the generated proxy listeners instead of binding their ports.
    let tun = profile.xray_mode == XrayMode::Tun;
    let used = if tun {
        Default::default()
    } else {
        profile_listener_ports(&document.profiles, id)
    };
    let (socks, http) = select_generated_ports(
        profile.xray_socks_port,
        profile.xray_http_port,
        &used,
        |port| {
            tun || (preserve_selected
                && (profile.xray_socks_port == Some(port) || profile.xray_http_port == Some(port)))
                || available(port)
        },
    )?;
    let previous_sidecar = vault.read_subscription_sidecar(id)?;
    let previous = &previous_sidecar.endpoints;
    // The stored key wins; a profile saved before `active_key` existed
    // resolves its index against the previous endpoint list instead.
    let selected =
        stored_active_key(&profile).or_else(|| previous.get(old_index).map(|e| e.id.clone()));

    let (urls, mut skipped_count, skipped_protocols) = parse_subscription_body_detailed(body);
    if is_unsupported_client_placeholder(&urls) {
        return Err(invalid(UNSUPPORTED_CLIENT_MESSAGE));
    }
    let mut endpoints = Vec::new();
    let mut configs = Vec::new();
    for uri in urls {
        match xray::generate_share_link_config_with_http(&uri, socks, http) {
            Ok(config) => {
                let name = xray::share_link_name(&uri)
                    .unwrap_or_else(|| format!("Endpoint {}", endpoints.len() + 1));
                endpoints.push(SubscriptionEndpoint {
                    id: String::new(),
                    url: uri,
                    name,
                });
                configs.push(config);
            }
            Err(_) => skipped_count += 1,
        }
    }
    if endpoints.is_empty() {
        return Err(invalid(&format!(
            "subscription refresh contained no valid share links ({skipped_count} skipped)"
        )));
    }
    let next_sidecar = reconcile_catalog_reserved(
        Some(&previous_sidecar),
        &endpoints,
        &referenced_ids(&profile),
    )?;
    let endpoints = &next_sidecar.endpoints;
    let new_index = selected.as_ref().and_then(|key| key_index(endpoints, key));
    let keep_missing = selected.is_some() && new_index.is_none();
    let fallback_used = new_index.is_none() && !keep_missing;
    let active_index = new_index.unwrap_or_else(|| {
        if keep_missing {
            old_index.min(endpoints.len() - 1)
        } else {
            0
        }
    });
    let old_path = profile.config_path.clone();
    let new_path = if keep_missing {
        old_path.clone()
    } else {
        vault
            .store_generated_xray(id, &serde_json::to_vec_pretty(&configs[active_index])?)?
            .config_path
    };
    let rollback = || {
        let restored = vault
            .store_subscription_sidecar(id, &previous_sidecar)
            .is_ok();
        let removed = new_path == old_path || vault.remove_revision_for_config(&new_path).is_ok();
        restored && removed
    };
    let failure_message = |message: &str| {
        if rollback() {
            invalid(message)
        } else {
            failure("subscription refresh failed; rollback incomplete")
        }
    };
    if vault.store_subscription_sidecar(id, &next_sidecar).is_err() {
        return Err(failure_message("failed to store refreshed endpoints"));
    }
    // Missing headers keep the stored provider metadata.
    let stored_title = profile
        .subscription
        .as_ref()
        .and_then(|s| s.provider_title.clone());
    let title = meta.provider_title.clone().or(stored_title.clone());
    if !keep_missing && is_generated_name(&profile.name, stored_title.as_deref(), previous) {
        profile.name = subscription_profile_name(title.as_deref(), &endpoints[active_index].name);
    }
    profile.config_path = new_path.clone();
    profile.xray_socks_port = Some(socks);
    profile.xray_http_port = Some(http);
    let subscription = profile.subscription.as_mut().expect("checked above");
    subscription.endpoint_count = endpoints.len();
    subscription.active_index = active_index;
    subscription.active_key = if keep_missing {
        selected
    } else {
        Some(endpoints[active_index].id.clone())
    };
    subscription.last_refresh_at_unix = Some(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    );
    subscription.last_refresh_error = None;
    if meta.user_info.is_some() {
        subscription.user_info = meta.user_info;
    }
    if meta.provider_title.is_some() {
        subscription.provider_title = meta.provider_title;
    }
    if meta.announce.is_some() {
        subscription.announce = meta.announce;
    }
    if meta.support_url.is_some() {
        subscription.support_url = meta.support_url;
    }
    if meta.web_page_url.is_some() {
        subscription.web_page_url = meta.web_page_url;
    }
    if meta.update_interval_hours.is_some() {
        subscription.update_interval_hours = meta.update_interval_hours;
    }
    subscription.skipped_protocols = skipped_protocols;
    sync_endpoint_refs(&mut profile, endpoints);
    *document
        .profiles
        .iter_mut()
        .find(|stored| stored.id == id)
        .expect("profile loaded") = profile;
    if store.save_locked(&document).is_err() {
        return Err(failure_message("failed to store refreshed profile"));
    }
    let cleanup_failed = new_path != old_path
        && vault.is_managed_profile_path(id, &old_path)
        && vault.remove_revision_for_config(&old_path).is_err();
    Ok(RefreshOutcome {
        endpoint_count: endpoints.len(),
        active_index,
        skipped_count,
        fallback_used,
        cleanup_failed,
    })
}
/// Resolve only an unambiguous persisted identity.
pub fn key_index(endpoints: &[SubscriptionEndpoint], key: &str) -> Option<usize> {
    let mut matches = endpoints
        .iter()
        .enumerate()
        .filter(|(_, endpoint)| endpoint.id == key);
    let (index, _) = matches.next()?;
    if matches.next().is_some() {
        None
    } else {
        Some(index)
    }
}

/// Explicit keys, including malformed ones, must never fall back to an index.
fn stored_active_key(profile: &Profile) -> Option<String> {
    profile
        .subscription
        .as_ref()
        .and_then(|subscription| subscription.active_key.clone())
}

/// Reconcile stored key references with a fresh endpoint list: backup refs
/// take the names the panel sent, pinned routes learn whether their node
/// still exists. Missing keys stay stored — a refresh must never silently
/// retarget or drop a user choice.
fn sync_endpoint_refs(profile: &mut Profile, endpoints: &[SubscriptionEndpoint]) {
    if let Some(subscription) = profile.subscription.as_mut() {
        for backup in subscription
            .backup_keys
            .iter_mut()
            .chain(subscription.pool_keys.iter_mut())
        {
            if let Some(index) = key_index(endpoints, &backup.key) {
                backup.name = endpoints[index].name.clone();
            }
        }
    }
    for rule in profile.routing.iter_mut() {
        if let RoutingTarget::Node {
            endpoint_key,
            missing,
        } = &mut rule.target
        {
            *missing = key_index(endpoints, endpoint_key).is_none();
        }
    }
}

pub const DELAY_PROBE_URL: &str = "https://connectivitycheck.gstatic.com/generate_204";
pub const DELAY_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct TemporaryXray(tokio::process::Child);

impl TemporaryXray {
    pub(crate) async fn stop(&mut self) -> Result<(), String> {
        tokio::time::timeout(Duration::from_secs(2), self.0.kill())
            .await
            .map_err(|_| "temporary Xray cleanup timed out".to_string())?
            .map_err(|_| "temporary Xray cleanup failed".to_string())
    }
}

impl Drop for TemporaryXray {
    fn drop(&mut self) {
        let _ = self.0.start_kill();
    }
}

/// Maximum additional initialization time for a provider observer.
pub(crate) const OBSERVATION_STARTUP_LIMIT: Duration = Duration::from_secs(60);

pub(crate) fn observation_startup(config: &serde_json::Value) -> Result<Duration, String> {
    fn interval(value: Option<&serde_json::Value>, default: &str) -> Result<Duration, String> {
        let text = match value {
            Some(value) => value
                .as_str()
                .ok_or_else(|| "unsupported observation interval".to_string())?,
            None => default,
        };
        let (number, multiplier) = if let Some(n) = text.strip_suffix("ms") {
            (n, 1u64)
        } else if let Some(n) = text.strip_suffix('s') {
            (n, 1000)
        } else if let Some(n) = text.strip_suffix('m') {
            (n, 60_000)
        } else {
            return Err("unsupported observation interval".into());
        };
        let millis = number
            .parse::<u64>()
            .ok()
            .and_then(|n| n.checked_mul(multiplier))
            .filter(|n| *n > 0 && *n <= OBSERVATION_STARTUP_LIMIT.as_millis() as u64)
            .ok_or_else(|| "unsupported observation interval".to_string())?;
        Ok(Duration::from_millis(millis))
    }
    let mut startup = Duration::ZERO;
    if let Some(observer) = config.get("observatory").filter(|value| !value.is_null()) {
        startup = startup.max(interval(observer.get("probeInterval"), "10s")?);
    }
    if let Some(observer) = config
        .get("burstObservatory")
        .filter(|value| !value.is_null())
    {
        startup = startup.max(interval(observer["pingConfig"].get("interval"), "10s")?);
    }
    Ok(startup)
}

/// Spawn a temporary unprivileged Xray on a free loopback SOCKS port.
/// Return its client and bounded observation warm-up separately so listener
/// startup retains its own deadline. The caller owns and reaps the process.
pub(crate) async fn temporary_socks_client(
    build_config: impl FnOnce(u16) -> Result<serde_json::Value, String>,
    mut command: tokio::process::Command,
    timeout: std::time::Duration,
    process: &mut Option<TemporaryXray>,
) -> Result<(reqwest::Client, Duration), String> {
    use tokio::io::AsyncWriteExt;

    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .map_err(|_| "failed to reserve delay probe port".to_string())?;
    let socks_port = listener
        .local_addr()
        .map_err(|_| "failed to reserve delay probe port".to_string())?
        .port();
    let config = build_config(socks_port)?;
    let observation_wait = observation_startup(&config)?;
    let config = serde_json::to_vec(&config)
        .map_err(|_| "failed to encode delay probe config".to_string())?;
    drop(listener);

    command
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    *process = Some(TemporaryXray(
        command
            .spawn()
            .map_err(|_| "failed to start delay probe".to_string())?,
    ));
    let child = &mut process.as_mut().expect("probe process was assigned").0;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "failed to send delay probe config".to_string())?;
    let listener_deadline = tokio::time::Instant::now() + timeout;
    tokio::time::timeout_at(listener_deadline, stdin.write_all(&config))
        .await
        .map_err(|_| "delay probe listener timed out".to_string())?
        .map_err(|_| "failed to send delay probe config".to_string())?;
    drop(stdin);
    loop {
        if tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, socks_port))
            .await
            .is_ok()
        {
            break;
        }
        if child
            .try_wait()
            .map_err(|_| "delay probe process failed".to_string())?
            .is_some()
        {
            return Err("delay probe process exited before proxy was ready".into());
        }
        if tokio::time::Instant::now() >= listener_deadline {
            return Err("delay probe listener timed out".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{socks_port}"))
        .map_err(|_| "failed to configure delay probe proxy".to_string())?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .proxy(proxy)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(timeout)
        .build()
        .map_err(|_| "failed to build delay probe client".to_string())?;
    Ok((client, observation_wait))
}

/// Measure HTTP latency through a temporary Xray that runs one endpoint on a
/// free loopback SOCKS port; the process is always reaped, errors never echo
/// the share link.
pub async fn measure_delay_with_command(
    uri: &str,
    command: tokio::process::Command,
    probe_url: &str,
    timeout: std::time::Duration,
) -> Result<u64, String> {
    measure_delay_with_config(
        |socks_port| {
            xray::endpoint_probe_config(uri, socks_port)
                .map_err(|_| "invalid subscription endpoint".to_string())
        },
        command,
        probe_url,
        timeout,
    )
    .await
}

/// Like [`measure_delay_with_command`], with the probe's config built by the
/// caller for the reserved SOCKS port, so the probe can run the very config a
/// connection will use.
pub async fn measure_delay_with_config(
    build_config: impl FnOnce(u16) -> Result<serde_json::Value, String>,
    command: tokio::process::Command,
    probe_url: &str,
    timeout: std::time::Duration,
) -> Result<u64, String> {
    let mut process = None;
    let deadline = tokio::time::Instant::now() + timeout;
    let result = async {
        let (client, observation_wait) = tokio::time::timeout_at(
            deadline,
            temporary_socks_client(build_config, command, timeout, &mut process),
        )
        .await
        .map_err(|_| "delay probe timed out".to_string())??;
        tokio::time::timeout_at(deadline + observation_wait, async {
            tokio::time::sleep(observation_wait).await;
            let started = std::time::Instant::now();
            let response = client
                .get(probe_url)
                .send()
                .await
                .map_err(|_| "delay probe request failed".to_string())?;
            if response.status() != reqwest::StatusCode::NO_CONTENT {
                return Err("delay probe returned an unexpected status".into());
            }
            Ok(started.elapsed().as_millis().max(1) as u64)
        })
        .await
        .map_err(|_| "delay probe timed out".to_string())?
    }
    .await;
    if let Some(mut process) = process {
        process.stop().await?;
    }
    result
}

/// Delay to one endpoint using the given Xray executable.
pub async fn measure_endpoint_delay(
    executable: &std::path::Path,
    uri: &str,
    timeout: Duration,
) -> Result<u64, String> {
    let mut command = tokio::process::Command::new(executable);
    command.args(["run", "-config", "stdin:"]);
    measure_delay_with_command(uri, command, DELAY_PROBE_URL, timeout).await
}

pub fn public_profiles(mut profiles: Vec<Profile>) -> Vec<Profile> {
    for profile in &mut profiles {
        if let Some(subscription) = &mut profile.subscription {
            subscription.url.clear();
            subscription.hwid.clear();
        }
    }
    profiles
}

#[cfg(test)]
mod tests {
    #[test]
    fn observation_startup_is_bounded_and_does_not_shorten_source_interval() {
        use super::*;
        assert_eq!(
            observation_startup(&serde_json::json!({})).unwrap(),
            Duration::ZERO
        );
        assert_eq!(
            observation_startup(
                &serde_json::json!({"burstObservatory":{"pingConfig":{"interval":"30s"}}})
            )
            .unwrap(),
            Duration::from_secs(30)
        );
        assert!(observation_startup(
            &serde_json::json!({"burstObservatory":{"pingConfig":{"interval":"120s"}}})
        )
        .is_err());
    }

    #[test]
    fn changing_subscription_url_preserves_cached_xray_and_mihomo_profiles() {
        use super::*;
        let dir = tempfile::tempdir().unwrap();
        let (vault, store) = import_panel(dir.path(), &["NL", "DE"]);
        switch_endpoint(&vault, &store, "panel", 1, |_| true).unwrap();
        let mut xray = store.load().unwrap().profiles.remove(0);
        let xray_endpoints = vault.read_subscription_endpoints("panel").unwrap();

        let source = br#"{"proxies":[],"proxy-groups":[{"name":"Available","type":"select","proxies":["DIRECT"]}],"rules":["MATCH,Available"]}"#;
        let cached = vault.store_mihomo_source("native", source).unwrap();
        let mut mihomo = Profile {
            id: "native".into(),
            name: "Native".into(),
            backend: TunnelBackend::Mihomo,
            config_path: cached.config_path,
            subscription: Some(
                serde_json::from_value(serde_json::json!({
                    "url": "https://old.example.test/source",
                    "hwid": "test-device",
                    "endpointCount": 0,
                    "activeIndex": 0
                }))
                .unwrap(),
            ),
            ..Profile::default()
        };
        store.upsert(mihomo.clone()).unwrap();
        let normal = Profile {
            id: "plain".into(),
            name: "Plain".into(),
            ..Profile::default()
        };
        store.upsert(normal.clone()).unwrap();

        for profile in [&mut xray, &mut mihomo] {
            set_url(
                &store,
                &profile.id,
                " https://new.example.test/source?key=fixture ",
            )
            .unwrap();
            profile.subscription.as_mut().unwrap().url =
                "https://new.example.test/source?key=fixture".into();
            for invalid in [
                "",
                "file:///tmp/config",
                "https://user:pass@new.example.test/",
            ] {
                assert!(set_url(&store, &profile.id, invalid).is_err());
            }
        }
        assert!(set_url(&store, "plain", "https://new.example.test/source").is_err());
        assert!(set_url(&store, "missing", "https://new.example.test/source").is_err());
        assert_eq!(
            store.load().unwrap().profiles,
            vec![xray, mihomo.clone(), normal]
        );
        assert!(vault.read_subscription_endpoints("panel").unwrap() == xray_endpoints);
        assert!(std::fs::read(&mihomo.config_path).unwrap() == source);
    }

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect()
    }

    #[test]
    fn response_meta_reads_headers_and_decodes_base64_values() {
        use base64::Engine;
        let announce =
            base64::engine::general_purpose::STANDARD.encode("Привет!\nСерверы обновлены.");
        let meta = response_meta(
            &headers(&[
                ("Profile-Title", "My%20panel"),
                ("announce", &format!("base64:{announce}")),
                ("support-url", "https://t.me/support"),
                ("profile-web-page-url", "javascript:alert(1)"),
                ("profile-update-interval", "12"),
            ]),
            "vless://id@h:1#A",
        );
        assert_eq!(meta.provider_title.as_deref(), Some("My panel"));
        assert_eq!(
            meta.announce.as_deref(),
            Some("Привет!\nСерверы обновлены.")
        );
        assert_eq!(meta.support_url.as_deref(), Some("https://t.me/support"));
        assert_eq!(meta.web_page_url, None);
        assert_eq!(meta.update_interval_hours, Some(12));
    }

    #[test]
    fn response_meta_falls_back_to_body_comments_and_rejects_bad_text() {
        let body = "#profile-title: Body title\n#announce: bad\u{7}text\nvless://id@h:1#A\n";
        let meta = response_meta(&[], body);
        assert_eq!(meta.provider_title.as_deref(), Some("Body title"));
        assert_eq!(meta.announce, None);
        assert_eq!(
            response_meta(&[], "vless://id@h:1#A"),
            ResponseMeta::default()
        );
    }

    #[test]
    fn comment_lines_are_not_counted_as_skipped_links() {
        let (urls, skipped) =
            parse_subscription_body("#announce: hi\nvless://id@h:1#A\ntrojan://x@h:1\nss://y@h:1");
        assert_eq!(urls.len(), 1);
        assert_eq!(skipped, vec!["trojan", "ss"]);
    }

    #[test]
    fn provider_metadata_is_stored_and_kept_when_refresh_omits_it() {
        let dir = tempfile::tempdir().unwrap();
        let vault = ConfigVault::new(dir.path().join("configs"));
        let store = ProfileStore::new(dir.path().join("profiles.json"));
        let request = SubscriptionImport {
            id: "panel",
            url: "https://sub.example.test/token",
            hwid: "",
            name: "",
            refresh_interval_minutes: None,
        };
        let meta = ResponseMeta {
            provider_title: Some("Panel".into()),
            announce: Some("News".into()),
            ..Default::default()
        };
        import_body(
            &vault,
            &store,
            &request,
            &panel_body(&["NL", "DE"]),
            meta,
            XrayMode::Socks,
            |_| true,
        )
        .unwrap();
        let profile = store.load().unwrap().profiles.remove(0);
        assert_eq!(profile.name, "Panel · NL");
        let subscription = profile.subscription.unwrap();
        assert_eq!(subscription.provider_title.as_deref(), Some("Panel"));
        assert_eq!(subscription.announce.as_deref(), Some("News"));
        switch_endpoint(&vault, &store, "panel", 1, |_| true).unwrap();
        assert_eq!(store.load().unwrap().profiles[0].name, "Panel · DE");
        refresh_body(
            &vault,
            &store,
            "panel",
            &panel_body(&["NL", "DE"]),
            ResponseMeta::default(),
            false,
            |_| true,
        )
        .unwrap();
        let profile = store.load().unwrap().profiles.remove(0);
        assert_eq!(profile.name, "Panel · DE");
        assert_eq!(
            profile.subscription.unwrap().announce.as_deref(),
            Some("News")
        );
    }

    fn panel_body(names: &[&str]) -> String {
        serde_json::Value::Array(
            names
                .iter()
                .map(|name| {
                    serde_json::json!({
                        "remarks": name,
                        "outbounds": [{"tag": "proxy", "protocol": "vless", "settings": {"n": name}}]
                    })
                })
                .collect(),
        )
        .to_string()
    }

    fn import_panel(dir: &std::path::Path, names: &[&str]) -> (ConfigVault, ProfileStore) {
        let vault = ConfigVault::new(dir.join("configs"));
        let store = ProfileStore::new(dir.join("profiles.json"));
        let request = SubscriptionImport {
            id: "panel",
            url: "https://sub.example.test/token",
            hwid: "hwid",
            name: "My VPN",
            refresh_interval_minutes: None,
        };
        import_body(
            &vault,
            &store,
            &request,
            &panel_body(names),
            ResponseMeta::default(),
            XrayMode::Socks,
            |_| true,
        )
        .unwrap();
        (vault, store)
    }

    #[test]
    fn distinct_full_configs_sharing_first_hop_have_distinct_keys() {
        let dir = tempfile::tempdir().unwrap();
        let vault = ConfigVault::new(dir.path().join("configs"));
        let store = ProfileStore::new(dir.path().join("profiles.json"));
        let body = serde_json::json!([
            {"remarks":"Auto","outbounds":[{"tag":"proxy","protocol":"vless",
                "settings":{"vnext":[{"address":"same.test","port":443,"users":[{"id":"secret"}]}]}}],
                "routing":{"rules":[{"type":"field","domain":["geosite:uk"],"outboundTag":"proxy"}]}},
            {"remarks":"UK","outbounds":[{"tag":"proxy","protocol":"vless",
                "settings":{"vnext":[{"address":"same.test","port":443,"users":[{"id":"secret"}]}]}}],
                "routing":{"rules":[]}}
        ]).to_string();
        import_body(
            &vault,
            &store,
            &SubscriptionImport {
                id: "nodes",
                url: "https://example.test/sub",
                hwid: "",
                name: "Nodes",
                refresh_interval_minutes: None,
            },
            &body,
            ResponseMeta::default(),
            XrayMode::Socks,
            |_| true,
        )
        .unwrap();
        let rows = list_endpoints(&vault, &store, "nodes").unwrap();
        assert_ne!(rows[0].key, rows[1].key);
    }

    #[test]
    fn removed_endpoint_recovers_its_identity_when_it_reappears() {
        let dir = tempfile::tempdir().unwrap();
        let (vault, store) = import_panel(dir.path(), &["Primary", "Backup"]);
        let before = list_endpoints(&vault, &store, "panel").unwrap();
        set_backup_endpoints(&vault, &store, "panel", &[before[1].key.clone()]).unwrap();
        refresh_body(
            &vault,
            &store,
            "panel",
            &panel_body(&["Primary"]),
            ResponseMeta::default(),
            true,
            |_| true,
        )
        .unwrap();
        refresh_body(
            &vault,
            &store,
            "panel",
            &panel_body(&["Backup", "Primary"]),
            ResponseMeta::default(),
            true,
            |_| true,
        )
        .unwrap();
        let after = list_endpoints(&vault, &store, "panel").unwrap();
        assert_eq!(after[0].key, before[1].key);
        assert!(after[0].is_backup);
    }

    #[test]
    fn identity_survives_address_and_credentials_rotation_under_same_name() {
        let dir = tempfile::tempdir().unwrap();
        let vault = ConfigVault::new(dir.path().join("configs"));
        let store = ProfileStore::new(dir.path().join("profiles.json"));
        let request = SubscriptionImport {
            id: "nodes",
            url: "https://example.test/sub",
            hwid: "",
            name: "Nodes",
            refresh_interval_minutes: None,
        };
        import_body(&vault, &store, &request,
            "vless://old@one.test:443?security=tls#Primary\nvless://old@two.test:443?security=tls#Backup",
            ResponseMeta::default(), XrayMode::Socks, |_| true).unwrap();
        let before = list_endpoints(&vault, &store, "nodes").unwrap();
        set_backup_endpoints(&vault, &store, "nodes", &[before[1].key.clone()]).unwrap();
        let key = before[1].key.clone();
        store
            .update_profile("nodes", |profile| {
                profile.routing.user.push(RoutingRule::from(PinnedRoute {
                    selectors: vec!["domain:service.test".into()],
                    endpoint_key: key.clone(),
                    missing: false,
                }));
                profile.xray_dns.outbound_key = Some(key.clone());
                profile.xray_service_checks.push(ServiceCheck {
                    id: "health".into(),
                    name: "Health".into(),
                    url: "https://service.test/health".into(),
                    endpoint_key: key.clone(),
                    background: false,
                });
                profile.xray_proxy_exits.push(NamedProxyExit {
                    name: "work".into(),
                    target: ProxyTarget::Node {
                        endpoint_key: key.clone(),
                    },
                    no_proxy: Vec::new(),
                });
                Ok(())
            })
            .unwrap();
        refresh_body(&vault, &store, "nodes",
            "vless://new@other.test:8443?security=tls#Backup\nvless://new@changed.test:8443?security=tls#Primary",
            ResponseMeta::default(), true, |_| true).unwrap();
        let after = list_endpoints(&vault, &store, "nodes").unwrap();
        assert_eq!(after[0].key, before[1].key);
        assert_eq!(after[1].key, before[0].key);
        assert!(after[1].active);
        assert!(after[0].is_backup);
        let profile = store.load().unwrap().profiles.remove(0);
        assert!(profile.routing.user.iter().any(|rule| {
            rule.target.endpoint_key() == Some(key.as_str())
                && matches!(rule.target, RoutingTarget::Node { missing: false, .. })
        }));
        assert_eq!(profile.xray_dns.outbound_key.as_deref(), Some(key.as_str()));
        assert_eq!(profile.xray_service_checks[0].endpoint_key, key);
        assert_eq!(profile.xray_proxy_exits[0].target.endpoint_keys(), &[key]);
    }

    #[test]
    fn ambiguous_legacy_collision_stays_unresolved_even_with_active_index() {
        let dir = tempfile::tempdir().unwrap();
        let vault = ConfigVault::new(dir.path().join("configs"));
        let store = ProfileStore::new(dir.path().join("profiles.json"));
        let body = serde_json::json!([
            {"remarks":"Auto","outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"same.test","port":443,"users":[{"id":"a"}]}]}}],"routing":{"rules":[]}},
            {"remarks":"UK","outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"same.test","port":443,"users":[{"id":"b"}]}]}}],"routing":{"rules":[{"type":"field","domain":["geosite:uk"],"outboundTag":"proxy"}]}}
        ]).to_string();
        import_body(
            &vault,
            &store,
            &SubscriptionImport {
                id: "nodes",
                url: "https://example.test/sub",
                hwid: "",
                name: "Nodes",
                refresh_interval_minutes: None,
            },
            &body,
            ResponseMeta::default(),
            XrayMode::Socks,
            |_| true,
        )
        .unwrap();
        let endpoints = vault.read_subscription_endpoints("nodes").unwrap();
        let old = endpoint_key(&endpoints[0].url);
        assert_eq!(old, endpoint_key(&endpoints[1].url));
        store
            .update_profile("nodes", |profile| {
                let meta = profile.subscription.as_mut().unwrap();
                meta.active_key = Some(old.clone());
                meta.active_index = 1;
                profile.routing.user = vec![RoutingRule::from(PinnedRoute {
                    selectors: vec!["domain:service.test".into()],
                    endpoint_key: old.clone(),
                    missing: false,
                })];
                Ok(())
            })
            .unwrap();
        let profile = store.load().unwrap().profiles.remove(0);
        std::fs::write(&profile.config_path, b"{}").unwrap();
        std::fs::write(
            vault.root().join("nodes/subscription.json"),
            serde_json::json!({"endpoints":[
                {"url": endpoints[0].url, "name": "Auto"}, {"url": endpoints[1].url, "name": "UK"}
            ]})
            .to_string(),
        )
        .unwrap();
        let migrated = migrate_endpoint_ids(&vault, &store, "nodes").unwrap();
        assert_eq!(
            migrated.subscription.unwrap().active_key.as_deref(),
            Some(old.as_str())
        );
        assert_eq!(
            migrated.routing.user[0].target.endpoint_key(),
            Some(old.as_str())
        );
        assert!(matches!(
            migrated.routing.user[0].target,
            RoutingTarget::Node { missing: true, .. }
        ));
    }

    #[test]
    fn migration_restores_sidecar_when_profile_commit_fails() {
        let dir = tempfile::tempdir().unwrap();
        let (vault, store) = import_panel(dir.path(), &["Primary"]);
        let endpoint = vault
            .read_subscription_endpoints("panel")
            .unwrap()
            .remove(0);
        let old_key = endpoint_key(&endpoint.url);
        store
            .update_profile("panel", |profile| {
                profile.subscription.as_mut().unwrap().active_key = Some(old_key.clone());
                Ok(())
            })
            .unwrap();
        let sidecar_path = vault.root().join("panel/subscription.json");
        std::fs::write(
            &sidecar_path,
            serde_json::json!({"endpoints":[
                {"url": endpoint.url, "name": endpoint.name}
            ]})
            .to_string(),
        )
        .unwrap();
        let before = vault.read_subscription_sidecar("panel").unwrap();
        let profile_before = store.load().unwrap();
        std::fs::create_dir(dir.path().join("profiles.json.tmp")).unwrap();
        assert!(migrate_endpoint_ids(&vault, &store, "panel").is_err());
        assert_eq!(vault.read_subscription_sidecar("panel").unwrap(), before);
        assert_eq!(store.load().unwrap(), profile_before);
    }

    #[test]
    fn migration_translates_all_legacy_reference_types_without_changing_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let vault = ConfigVault::new(dir.path().join("configs"));
        let store = ProfileStore::new(dir.path().join("profiles.json"));
        let links = [
            "vless://one@one.test:443?security=tls#Primary",
            "vless://two@two.test:443?security=tls#Backup",
        ];
        import_body(
            &vault,
            &store,
            &SubscriptionImport {
                id: "nodes",
                url: "https://example.test/sub",
                hwid: "",
                name: "Nodes",
                refresh_interval_minutes: None,
            },
            &links.join("\n"),
            ResponseMeta::default(),
            XrayMode::Socks,
            |_| true,
        )
        .unwrap();
        let a = endpoint_key(links[0]);
        let b = endpoint_key(links[1]);
        store
            .update_profile("nodes", |profile| {
                let meta = profile.subscription.as_mut().unwrap();
                meta.active_key = Some(a.clone());
                meta.backup_keys = vec![EndpointRef {
                    key: b.clone(),
                    name: "Backup".into(),
                }];
                meta.pool_keys = vec![EndpointRef {
                    key: b.clone(),
                    name: "Backup".into(),
                }];
                profile.routing.user = vec![RoutingRule::from(PinnedRoute {
                    selectors: vec!["domain:service.test".into()],
                    endpoint_key: b.clone(),
                    missing: false,
                })];
                profile.xray_dns.outbound_key = Some(b.clone());
                profile.xray_service_checks = vec![ServiceCheck {
                    id: "health".into(),
                    name: "Health".into(),
                    url: "https://service.test/health".into(),
                    endpoint_key: b.clone(),
                    background: false,
                }];
                profile.xray_proxy_exits = vec![
                    NamedProxyExit {
                        name: "work".into(),
                        target: ProxyTarget::Node {
                            endpoint_key: b.clone(),
                        },
                        no_proxy: vec![],
                    },
                    NamedProxyExit {
                        name: "pool".into(),
                        target: ProxyTarget::Pool {
                            endpoint_keys: vec![b.clone()],
                        },
                        no_proxy: vec![],
                    },
                ];
                Ok(())
            })
            .unwrap();
        let old_profile = store.load().unwrap().profiles.remove(0);
        let snapshot = std::fs::read(&old_profile.config_path).unwrap();
        std::fs::write(
            vault.root().join("nodes/subscription.json"),
            serde_json::json!({"endpoints":[
                {"url": links[0], "name": "Primary"}, {"url": links[1], "name": "Backup"}
            ]})
            .to_string(),
        )
        .unwrap();
        let legacy = vault.read_subscription_sidecar("nodes").unwrap();
        let mut pending = reconcile_catalog(None, &legacy.endpoints).unwrap();
        pending.migration_pending = true;
        vault.store_subscription_sidecar("nodes", &pending).unwrap();
        let profile = migrate_endpoint_ids(&vault, &store, "nodes").unwrap();
        let endpoints = vault.read_subscription_endpoints("nodes").unwrap();
        assert_eq!(endpoints, pending.endpoints);
        assert!(
            !vault
                .read_subscription_sidecar("nodes")
                .unwrap()
                .migration_pending
        );
        let meta = profile.subscription.as_ref().unwrap();
        assert_eq!(meta.active_key.as_deref(), Some(endpoints[0].id.as_str()));
        assert_eq!(meta.backup_keys[0].key, endpoints[1].id);
        assert_eq!(meta.pool_keys[0].key, endpoints[1].id);
        assert_eq!(
            profile.routing.user[0].target.endpoint_key(),
            Some(endpoints[1].id.as_str())
        );
        assert!(matches!(
            profile.routing.user[0].target,
            RoutingTarget::Node { missing: false, .. }
        ));
        assert_eq!(
            profile.xray_dns.outbound_key.as_deref(),
            Some(endpoints[1].id.as_str())
        );
        assert_eq!(profile.xray_service_checks[0].endpoint_key, endpoints[1].id);
        assert!(profile
            .xray_proxy_exits
            .iter()
            .all(|exit| exit.target.endpoint_keys() == [endpoints[1].id.clone()]));
        assert_eq!(std::fs::read(&profile.config_path).unwrap(), snapshot);
    }

    #[test]
    fn endpoint_keys_survive_credentials_and_name_changes_but_not_server_changes() {
        let old = endpoint_key("vless://old@one.test:443?security=tls&type=tcp#Old");
        assert_eq!(
            old,
            endpoint_key("vless://new@one.test:443?type=tcp&security=tls#Renamed")
        );
        assert_ne!(
            old,
            endpoint_key("vless://new@two.test:443?type=tcp&security=tls#Renamed")
        );
        assert_ne!(
            old,
            endpoint_key("vless://new@one.test:443?type=ws&security=tls#Renamed")
        );
        assert!(valid_endpoint_key(&old));
    }

    #[test]
    fn json_hysteria_identity_survives_password_rotation() {
        let entry = |password: &str| {
            crate::xray::xray_json_entry(&serde_json::json!({
            "remarks": "Node",
            "outbounds": [{"protocol": "hysteria", "settings": {"address": "one.test", "port": 443},
                "streamSettings": {"network": "hysteria", "security": "tls",
                    "hysteriaSettings": {"auth": password}}}]
        })).unwrap()
        };
        assert_eq!(
            endpoint_key(&entry("old-password")),
            endpoint_key(&entry("new-password"))
        );
    }

    #[test]
    fn refresh_keeps_backup_order_and_marks_missing_pins_without_retargeting() {
        let dir = tempfile::tempdir().unwrap();
        let vault = ConfigVault::new(dir.path().join("configs"));
        let store = ProfileStore::new(dir.path().join("profiles.json"));
        let links = [
            "vless://old@one.test:443?security=tls#Primary",
            "vless://old@two.test:443?security=tls#Backup",
            "vless://old@three.test:443?security=tls#Pinned",
        ];
        import_body(
            &vault,
            &store,
            &SubscriptionImport {
                id: "nodes",
                url: "https://example.test/sub",
                hwid: "",
                name: "Nodes",
                refresh_interval_minutes: None,
            },
            &links.join("\n"),
            ResponseMeta::default(),
            XrayMode::Socks,
            |_| true,
        )
        .unwrap();
        let original = vault.read_subscription_endpoints("nodes").unwrap();
        let backup = original[1].id.clone();
        let pinned = original[2].id.clone();
        set_backup_endpoints(&vault, &store, "nodes", &[pinned.clone(), backup.clone()]).unwrap();
        set_pinned_routes(
            &vault,
            &store,
            "nodes",
            vec![PinnedRoute {
                selectors: vec!["domain:private.example".into()],
                endpoint_key: pinned.clone(),
                missing: false,
            }],
        )
        .unwrap();
        store
            .update_profile("nodes", |profile| {
                profile.routing.user.insert(
                    0,
                    RoutingRule {
                        selectors: vec!["geoip:manual".into(), "geosite:manual".into()],
                        target: RoutingTarget::Direct,
                        port: None,
                        network: None,
                    },
                );
                Ok(())
            })
            .unwrap();
        refresh_body(&vault, &store, "nodes", "vless://new@two.test:443?security=tls#Renamed\nvless://new@one.test:443?security=tls#Primary", ResponseMeta::default(), false, |_| true).unwrap();
        let profile = store.load().unwrap().profiles.remove(0);
        let meta = profile.subscription.as_ref().unwrap();
        assert_eq!(
            meta.backup_keys
                .iter()
                .map(|node| node.key.as_str())
                .collect::<Vec<_>>(),
            [pinned.as_str(), backup.as_str()]
        );
        assert_eq!(meta.backup_keys[1].name, "Renamed");
        assert_eq!(
            profile.routing.user[0].selectors,
            ["geoip:manual", "geosite:manual"]
        );
        assert_eq!(
            profile.routing.user[1].target.endpoint_key(),
            Some(pinned.as_str())
        );
        assert!(matches!(
            profile.routing.user[1].target,
            RoutingTarget::Node { missing: true, .. }
        ));
        let (candidates, pins) = failover_plan(&vault, &profile).unwrap();
        assert_eq!(
            candidates
                .iter()
                .map(|node| node.id.clone())
                .collect::<Vec<_>>(),
            [original[0].id.clone(), backup]
        );
        assert!(pins[0].missing);
    }

    #[test]
    fn backup_plan_cannot_exceed_daemon_candidate_limit() {
        let dir = tempfile::tempdir().unwrap();
        let (vault, store) = import_panel(dir.path(), &["Primary"]);
        let keys = (0..MAX_FAILOVER_NODES)
            .map(|index| format!("{index:016x}"))
            .collect::<Vec<_>>();
        assert!(set_backup_endpoints(&vault, &store, "panel", &keys).is_err());
    }

    #[test]
    fn named_proxy_keys_leave_the_auto_pool_but_keep_manual_backups() {
        let dir = tempfile::tempdir().unwrap();
        let (vault, store) = import_panel(dir.path(), &["Primary", "Named", "Reserve"]);
        let endpoints = vault.read_subscription_endpoints("panel").unwrap();
        let named_key = endpoints[1].id.clone();
        let reserve_key = endpoints[2].id.clone();
        // The auto pool holds both nodes plus a manual backup on one of
        // them; the named exit pins the same node the backup uses.
        set_backup_endpoints(&vault, &store, "panel", std::slice::from_ref(&named_key)).unwrap();
        store
            .update_profile("panel", |profile| {
                let subscription = profile.subscription.as_mut().unwrap();
                subscription.node_pool = Some(NodePoolSettings {
                    filters: vec![NodePoolFilter {
                        name_contains: Vec::new(),
                        exit_country: Some("NL".into()),
                    }],
                    verify_exit_country: false,
                });
                subscription.pool_keys = vec![
                    EndpointRef {
                        key: named_key.clone(),
                        name: "Named".into(),
                    },
                    EndpointRef {
                        key: reserve_key.clone(),
                        name: "Reserve".into(),
                    },
                ];
                profile.xray_proxy_exits = vec![NamedProxyExit {
                    name: "work".into(),
                    target: ProxyTarget::Pool {
                        endpoint_keys: vec![named_key.clone()],
                    },
                    no_proxy: Vec::new(),
                }];
                Ok(())
            })
            .unwrap();
        let profile = store.load().unwrap().profiles.remove(0);
        let (candidates, _) = failover_plan(&vault, &profile).unwrap();
        let keys: Vec<String> = candidates.iter().map(|node| node.id.clone()).collect();
        // Primary + the manual backup stay; the named key is never also an
        // auto-pool member while an unrelated pooled node still joins.
        assert_eq!(
            keys.iter().map(String::as_str).collect::<Vec<_>>(),
            [
                endpoints[0].id.as_str(),
                named_key.as_str(),
                reserve_key.as_str()
            ]
        );
        let rows = list_endpoints(&vault, &store, "panel").unwrap();
        let named_row = rows.iter().find(|row| row.key == named_key).unwrap();
        let reserve_row = rows.iter().find(|row| row.key == reserve_key).unwrap();
        assert!(!named_row.in_pool);
        assert!(reserve_row.in_pool);
    }

    #[test]
    fn refresh_keeps_selected_server_and_profile_name() {
        let dir = tempfile::tempdir().unwrap();
        let (vault, store) = import_panel(dir.path(), &["NL", "DE", "FI"]);
        switch_endpoint(&vault, &store, "panel", 1, |_| true).unwrap();
        let outcome = refresh_body(
            &vault,
            &store,
            "panel",
            &panel_body(&["FI", "US", "DE", "NL"]),
            ResponseMeta::default(),
            false,
            |_| true,
        )
        .unwrap();
        assert_eq!(outcome.endpoint_count, 4);
        assert_eq!(outcome.active_index, 2);
        assert!(!outcome.fallback_used);
        let profile = store.load().unwrap().profiles.remove(0);
        assert_eq!(profile.name, "My VPN");
        assert_eq!(profile.subscription.unwrap().active_index, 2);
    }

    #[test]
    fn refresh_allows_shared_saved_listener_ports_only_for_tun() {
        for mode in [XrayMode::Tun, XrayMode::Socks] {
            let dir = tempfile::tempdir().unwrap();
            let (vault, store) = import_panel(dir.path(), &["NL", "DE"]);
            let mut profile = store.load().unwrap().profiles.remove(0);
            profile.xray_mode = mode;
            store.upsert(profile.clone()).unwrap();
            store
                .upsert(Profile {
                    id: "other".into(),
                    name: "Other VPN".into(),
                    xray_mode: XrayMode::Tun,
                    subscription: None,
                    ..profile.clone()
                })
                .unwrap();

            let result = refresh_body(
                &vault,
                &store,
                "panel",
                &panel_body(&["DE", "NL", "FI"]),
                ResponseMeta::default(),
                true,
                |_| false,
            );
            let saved = subscription_profile(&store, "panel").unwrap();
            assert_eq!(saved.xray_socks_port, profile.xray_socks_port);
            assert_eq!(saved.xray_http_port, profile.xray_http_port);
            assert_eq!(saved.xray_mode, mode);
            if mode == XrayMode::Tun {
                assert_eq!(result.unwrap().endpoint_count, 3);
                let endpoints = list_endpoints(&vault, &store, "panel").unwrap();
                assert_eq!(endpoints[1].name, "NL");
                assert!(endpoints[1].active);
                assert_eq!(endpoints[2].name, "FI");
            } else {
                assert_eq!(
                    result.unwrap_err().to_string(),
                    "SOCKS5 port is unavailable"
                );
                assert_eq!(saved.config_path, profile.config_path);
            }
        }
    }

    #[test]
    fn refresh_rejects_placeholder_and_keeps_existing_servers() {
        let dir = tempfile::tempdir().unwrap();
        let (vault, store) = import_panel(dir.path(), &["NL", "DE"]);
        let stub = "vless://id@0.0.0.0:1?security=none#App%20not%20supported";
        let error = refresh_body(
            &vault,
            &store,
            "panel",
            stub,
            ResponseMeta::default(),
            false,
            |_| true,
        )
        .unwrap_err();
        assert_eq!(error.to_string(), UNSUPPORTED_CLIENT_MESSAGE);
        assert_eq!(vault.read_subscription_endpoints("panel").unwrap().len(), 2);
    }

    fn panel_json_body() -> String {
        serde_json::json!([
            {"remarks": "🇳🇱 Netherlands", "outbounds": [{"tag": "proxy", "protocol": "vless"}]},
            {"remarks": "🇩🇪 Germany", "outbounds": [{"tag": "proxy", "protocol": "vless"}]},
            {"remarks": "broken"},
        ])
        .to_string()
    }

    #[test]
    fn json_subscription_body_yields_one_entry_per_config() {
        let (urls, skipped) = parse_subscription_body(&panel_json_body());
        assert_eq!(urls.len(), 2);
        assert_eq!(skipped, vec!["json"]);
        assert_eq!(
            crate::xray::share_link_name(&urls[1]).as_deref(),
            Some("🇩🇪 Germany")
        );
    }

    #[test]
    fn json_subscription_imports_per_country_endpoints() {
        let dir = tempfile::tempdir().unwrap();
        let vault = ConfigVault::new(dir.path().join("configs"));
        let store = ProfileStore::new(dir.path().join("profiles.json"));
        let request = SubscriptionImport {
            id: "panel",
            url: "https://sub.example.test/token",
            hwid: "hwid",
            name: "",
            refresh_interval_minutes: None,
        };
        let result = import_body(
            &vault,
            &store,
            &request,
            &panel_json_body(),
            ResponseMeta::default(),
            XrayMode::Socks,
            |_| true,
        )
        .unwrap();
        let profile = &result.profiles[0];
        assert_eq!(profile.subscription.as_ref().unwrap().endpoint_count, 2);
        let names: Vec<String> = vault
            .read_subscription_endpoints("panel")
            .unwrap()
            .into_iter()
            .map(|endpoint| endpoint.name)
            .collect();
        assert_eq!(names, vec!["🇳🇱 Netherlands", "🇩🇪 Germany"]);
    }

    #[test]
    fn subscription_body_limit_fits_large_panel_json() {
        assert_eq!(MAX_SUBSCRIPTION_BODY_BYTES, 4 * 1024 * 1024);
    }

    #[test]
    fn body_summary_counts_schemes_without_leaking_secrets() {
        let links = "trojan://SECRET-PASSWORD@nl.test:443#NL\nss://U0VDUkVU@de.test:8388#DE\nvless://SECRET-UUID@fi.test:443#FI\n";
        let encoded = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(links)
        };
        let summary = summarize_subscription_body(&encoded, Some("text/plain"));
        assert!(summary.contains("format=base64"), "{summary}");
        assert!(summary.contains("lines=3"), "{summary}");
        assert!(summary.contains("trojan×1"), "{summary}");
        assert!(summary.contains("ss×1"), "{summary}");
        assert!(summary.contains("vless×1"), "{summary}");
        assert!(summary.contains("content-type=text/plain"), "{summary}");
        for secret in ["SECRET", "nl.test", "U0VDUkVU", "NL"] {
            assert!(!summary.contains(secret), "leaked {secret}: {summary}");
        }
        let json = summarize_subscription_body(r#"[{"outbounds":[{"protocol":"vless"}]}]"#, None);
        assert!(json.contains("format=json"), "{json}");
        let yaml = summarize_subscription_body("proxies:\n  - name: a\n", None);
        assert!(yaml.contains("format=yaml"), "{yaml}");
    }

    #[test]
    fn derived_hwid_is_stable_uuid_shaped_and_hides_the_seed() {
        let first = derive_hwid("4C4C4544-0000-1000-8000-B7C04F4B3332");
        assert_eq!(first, derive_hwid("4C4C4544-0000-1000-8000-B7C04F4B3332"));
        assert_ne!(first, derive_hwid("another-machine"));
        assert_eq!(first.len(), 36);
        let groups: Vec<usize> = first.split('-').map(str::len).collect();
        assert_eq!(groups, vec![8, 4, 4, 4, 12]);
        assert!(first.chars().all(|c| c == '-' || c.is_ascii_hexdigit()));
        assert!(!first.to_uppercase().contains("4C4C4544"));
        // Valid as an X-HWID header value.
        assert!(reqwest::header::HeaderValue::from_str(&first).is_ok());
    }

    #[test]
    fn placeholder_only_subscription_is_detected() {
        let stub = vec!["vless://00000000-0000-4000-8000-000000000000@0.0.0.0:1?security=none#App%20not%20supported".to_string()];
        assert!(is_unsupported_client_placeholder(&stub));
        let russian = vec!["vless://id@h:1?security=none#%D0%9F%D1%80%D0%B8%D0%BB%D0%BE%D0%B6%D0%B5%D0%BD%D0%B8%D0%B5%20%D0%BD%D0%B5%20%D0%BF%D0%BE%D0%B4%D0%B4%D0%B5%D1%80%D0%B6%D0%B8%D0%B2%D0%B0%D0%B5%D1%82%D1%81%D1%8F".to_string()];
        assert!(is_unsupported_client_placeholder(&russian));
        let real = vec![
            "vless://id@nl.test:443?security=tls#Netherlands".to_string(),
            "vless://id@de.test:443?security=tls#Germany".to_string(),
        ];
        assert!(!is_unsupported_client_placeholder(&real));
        assert!(!is_unsupported_client_placeholder(&[]));
    }

    #[test]
    fn import_rejects_placeholder_subscription_with_a_clear_message() {
        let dir = tempfile::tempdir().unwrap();
        let vault = ConfigVault::new(dir.path().join("configs"));
        let store = ProfileStore::new(dir.path().join("profiles.json"));
        let request = SubscriptionImport {
            id: "stub",
            url: "https://sub.example.test/token",
            hwid: "",
            name: "",
            refresh_interval_minutes: None,
        };
        let body = "vless://00000000-0000-4000-8000-000000000000@0.0.0.0:1?security=none#App%20not%20supported";
        let error = import_body(
            &vault,
            &store,
            &request,
            body,
            ResponseMeta::default(),
            XrayMode::Socks,
            |_| true,
        )
        .unwrap_err();
        assert_eq!(error.to_string(), UNSUPPORTED_CLIENT_MESSAGE);
        assert!(store.load().unwrap().profiles.is_empty());
    }

    use super::legacy_endpoint_key as endpoint_key;
    use super::*;
    use base64::Engine;
    const BODY: &str = "vless://synthetic-id@one.test:443?security=tls#First\nhy2://synthetic-password@two.test:443#Second";

    #[test]
    fn imports_plain_and_unpadded_base64_and_preserves_private_metadata() {
        for body in [
            BODY.to_string(),
            base64::engine::general_purpose::STANDARD_NO_PAD.encode(BODY),
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(BODY),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let vault = ConfigVault::new(dir.path().join("configs"));
            let store = ProfileStore::new(dir.path().join("profiles.json"));
            let request = SubscriptionImport {
                id: "sub",
                url: "https://example.test/private-token",
                hwid: "private-hwid",
                name: "Custom name",
                refresh_interval_minutes: Some(60),
            };
            let result = import_body(
                &vault,
                &store,
                &request,
                &body,
                ResponseMeta::default(),
                XrayMode::Socks,
                |_| true,
            )
            .unwrap();
            let profile = &result.profiles[0];
            assert_eq!(profile.name, "Custom name");
            assert_eq!(profile.xray_mode, XrayMode::Socks);
            assert_eq!(profile.subscription.as_ref().unwrap().endpoint_count, 2);
            assert_eq!(profile.subscription.as_ref().unwrap().url, request.url);
            assert_eq!(
                profile
                    .subscription
                    .as_ref()
                    .unwrap()
                    .refresh_interval_minutes,
                Some(60)
            );
            assert!(
                !profile.auto_connect && !profile.use_system_proxy && profile.routes.is_empty()
            );
            let first_ports = (profile.xray_socks_port, profile.xray_http_port);
            let public = serde_json::to_string(&public_profiles(result.profiles)).unwrap();
            assert!(!public.contains("private-token") && !public.contains("private-hwid"));
            let switched = switch_endpoint(&vault, &store, "sub", 1, |_| true).unwrap();
            assert_eq!(
                switched.profiles[0]
                    .subscription
                    .as_ref()
                    .unwrap()
                    .active_index,
                1
            );
            assert_eq!(
                (
                    switched.profiles[0].xray_socks_port,
                    switched.profiles[0].xray_http_port
                ),
                first_ports
            );
        }
    }

    #[test]
    fn invalid_bodies_and_save_failures_leave_no_subscription_data() {
        let dir = tempfile::tempdir().unwrap();
        let vault = ConfigVault::new(dir.path().join("configs"));
        let store = ProfileStore::new(dir.path().join("profiles.json"));
        let request = SubscriptionImport {
            id: "sub",
            url: "https://example.test/sub",
            hwid: "",
            name: "",
            refresh_interval_minutes: None,
        };
        for body in [
            "",
            "trojan://private-secret@node.test:443",
            "vless://private-secret@:443",
            "<html>not a subscription</html>",
        ] {
            assert!(import_body(
                &vault,
                &store,
                &request,
                body,
                ResponseMeta::default(),
                XrayMode::Socks,
                |_| true
            )
            .is_err());
            assert!(!dir.path().join("configs").exists());
        }
        std::fs::create_dir(dir.path().join("profiles.json.tmp")).unwrap();
        assert!(import_body(
            &vault,
            &store,
            &request,
            BODY,
            ResponseMeta::default(),
            XrayMode::Socks,
            |_| true
        )
        .is_err());
        assert!(!vault.root().join("sub").exists());
    }

    #[test]
    fn url_validation_rejects_files_credentials_and_invalid_urls_without_echoing_them() {
        for url in [
            "file:///private-secret",
            "vless://private-secret@node.test:443",
            "https://private-user:private-secret@node.test/sub",
            "not a URL",
        ] {
            let error = validate_url(url).unwrap_err();
            assert!(!error.to_string().contains("private-secret"));
        }
        assert!(validate_url(" https://example.test/sub ").is_ok());
    }

    async fn fake_response(response: String) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/private-token", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = [0; 4096];
            let received = stream.read(&mut bytes).await.unwrap();
            assert!(received > 0);
            stream.write_all(response.as_bytes()).await.unwrap();
        });
        (url, task)
    }

    #[tokio::test]
    async fn bounded_http_errors_are_redacted_and_oversized_responses_rejected() {
        for response in [
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                MAX_SUBSCRIPTION_BODY_BYTES + 1,
                "x".repeat(MAX_SUBSCRIPTION_BODY_BYTES + 1)
            ),
        ] {
            let (url, server) = fake_response(response).await;
            let error = fetch(&http_client().unwrap(), &url, "private-hwid")
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(!error.contains("private-token") && !error.contains("private-hwid"));
            assert!(error.contains("HTTP 403") || error.contains("4 MiB"));
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn subscription_device_headers_stay_on_the_original_origin() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::{TcpListener, TcpStream};

        async fn read_request(stream: &mut TcpStream) -> String {
            let mut reader = BufReader::new(stream);
            let mut request = String::new();
            while !request.ends_with("\r\n\r\n") {
                assert_ne!(reader.read_line(&mut request).await.unwrap(), 0);
            }
            request
        }

        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/sub", origin.local_addr().unwrap());
        let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination_url = format!("http://{}/sub", destination.local_addr().unwrap());
        let source = tokio::spawn(async move {
            for location in ["/same-origin", &destination_url] {
                let (mut stream, _) = origin.accept().await.unwrap();
                let request = read_request(&mut stream).await;
                assert!(request
                    .to_ascii_lowercase()
                    .contains("\r\nx-hwid: private-hwid\r\n"));
                for (name, value) in device::headers().await {
                    assert!(request.lines().any(|line| {
                        line.split_once(": ").is_some_and(|(header, actual)| {
                            header.eq_ignore_ascii_case(name.as_str())
                                && actual.as_bytes() == value.as_bytes()
                        })
                    }));
                }
                let response = format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let target = tokio::spawn(async move {
            let (mut stream, _) = destination.accept().await.unwrap();
            let request = read_request(&mut stream).await.to_ascii_lowercase();
            for header in ["x-hwid", "x-device-os", "x-ver-os", "x-device-model"] {
                assert!(!request.contains(header));
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
        });
        assert_eq!(
            fetch(&http_client().unwrap(), &url, "private-hwid")
                .await
                .unwrap()
                .body,
            "ok"
        );
        source.await.unwrap();
        target.await.unwrap();
    }
    #[test]
    fn subscription_import_persists_the_explicit_mode_and_refresh_keeps_it() {
        for mode in [XrayMode::Socks, XrayMode::Tun] {
            let dir = tempfile::tempdir().unwrap();
            let vault = ConfigVault::new(dir.path().join("configs"));
            let store = ProfileStore::new(dir.path().join("profiles.json"));
            let request = SubscriptionImport {
                id: "sub",
                url: "https://example.test/sub",
                hwid: "",
                name: "Sub",
                refresh_interval_minutes: None,
            };
            let imported = import_body(
                &vault,
                &store,
                &request,
                BODY,
                ResponseMeta::default(),
                mode,
                |_| true,
            )
            .unwrap();
            assert_eq!(imported.profiles[0].xray_mode, mode);
            assert_eq!(store.load().unwrap().profiles[0].xray_mode, mode);
            refresh_body(
                &vault,
                &store,
                "sub",
                BODY,
                ResponseMeta::default(),
                false,
                |_| true,
            )
            .unwrap();
            assert_eq!(store.load().unwrap().profiles[0].xray_mode, mode);
        }
    }
}
