use anyhow::anyhow;
use base64::{engine::general_purpose, Engine as _};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
#[path = "outbound.rs"]
mod outbound;
pub(crate) use outbound::stream_settings;
pub use outbound::{parse_xray_json, XrayOutbound};
// Compatibility for callers of the old Xray JSON parser.
pub use outbound::parse_xray_json as parse_singbox_json;
use std::path::PathBuf;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyProfile {
    pub id: String,
    pub name: String,
    pub url: String,
    pub protocol: ProtocolType,
    pub server: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    /// Публичный ключ REALITY (`pbk`, base64url X25519), если используется `security=reality`.
    #[serde(default)]
    pub reality_public_key: Option<String>,
    /// Short ID REALITY (`sid`, hex), если используется `security=reality`.
    #[serde(default)]
    pub reality_short_id: Option<String>,
    /// SNI камуфляжа для REALITY/TLS (`sni`).
    #[serde(default)]
    pub sni: Option<String>,
    /// Режим потока, например `xtls-rprx-vision` (`flow`).
    #[serde(default)]
    pub flow: Option<String>,
    /// TLS fingerprint для имитации клиента (`fp`), например `firefox`.
    #[serde(default)]
    pub fingerprint: Option<String>,
    /// Использовать обычный TLS (security=tls без REALITY).
    #[serde(default)]
    pub tls: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<TransportSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound: Option<XrayOutbound>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq, Hash)]
#[serde(default)]
pub struct TransportSettings {
    pub network: String,
    pub path: String,
    pub host: String,
    pub mode: String,
    pub service_name: String,
    pub authority: String,
    pub alpn: Vec<String>,
}

impl TransportSettings {
    fn from_url(url: &str) -> Self {
        let mut q = parse_query_params(url);
        let mut take = |k: &str| q.remove(k).unwrap_or_default();
        Self {
            network: take("type"),
            path: take("path"),
            host: take("host"),
            mode: take("mode"),
            service_name: take("serviceName"),
            authority: take("authority"),
            alpn: take("alpn")
                .split(',')
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
                .collect(),
        }
    }

    fn from_json(stream: &serde_json::Value) -> Self {
        let network = stream["network"].as_str().unwrap_or("tcp");
        let settings = &stream[format!("{network}Settings")];
        let field = |key: &str| settings[key].as_str().unwrap_or("").to_string();
        Self {
            network: network.to_string(),
            path: field("path"),
            host: settings["host"]
                .as_str()
                .or_else(|| settings["headers"]["Host"].as_str())
                .unwrap_or("")
                .into(),
            mode: if settings["multiMode"] == true {
                "multi".into()
            } else {
                field("mode")
            },
            service_name: field("serviceName"),
            authority: field("authority"),
            alpn: serde_json::from_value(stream["tlsSettings"]["alpn"].clone()).unwrap_or_default(),
        }
    }

    pub fn network(&self) -> &str {
        match self.network.as_str() {
            "" | "raw" => "tcp",
            "splithttp" => "xhttp",
            "websocket" => "ws",
            "mkcp" => "kcp",
            other => other,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ProtocolType {
    Vless,
    Vmess,
    Http,
    Socks,
    Wireguard,
    Hysteria,
    Masque,
    Shadowsocks,
    Trojan,
}

// ─── REALITY parameter helpers ───────────────────────────────────────────────

/// Decodes a base64url X25519 public key (`pbk` field) into 32 bytes.
fn parse_reality_pubkey(b64: &str) -> anyhow::Result<[u8; 32]> {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|e| anyhow!("REALITY pbk base64 decode: {}", e))?;
    if bytes.len() != 32 {
        return Err(anyhow!("REALITY pbk must be 32 bytes, got {}", bytes.len()));
    }
    if bytes.iter().all(|b| *b == 0) {
        return Err(anyhow!("Недопустимый нулевой ключ REALITY"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Decodes a hex short_id (`sid` field, up to 8 bytes) into bytes.
fn parse_reality_short_id(sid: Option<&str>) -> anyhow::Result<Vec<u8>> {
    let sid = match sid {
        None | Some("") => return Ok(vec![]),
        Some(s) => s,
    };
    if !sid.bytes().all(|b| b.is_ascii_hexdigit()) || sid.len() % 2 != 0 || sid.len() > 16 {
        return Err(anyhow!("REALITY sid must be 0–8 hex bytes"));
    }
    (0..sid.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&sid[i..i + 2], 16).map_err(|e| anyhow!("sid hex: {}", e)))
        .collect()
}

impl ProxyProfile {
    pub fn uses_xray(&self) -> bool {
        self.outbound.is_some() || matches!(self.protocol, ProtocolType::Vless)
            && (self.reality_public_key.is_some()
                || self.flow.as_deref().is_some_and(|s| !s.is_empty())
                || self.fingerprint.is_some()
                || self
                    .transport
                    .as_ref()
                    .is_some_and(|t| t.network() != "tcp" || !t.alpn.is_empty()))
    }

    pub fn validate_connection(&self) -> Result<(), String> {
        if let Some(outbound) = &self.outbound {
            outbound.validate(self)?;
        }
        if !matches!(self.protocol, ProtocolType::Vless) {
            return Ok(());
        }
        let params = parse_query_params(&self.url);
        let mode = params.get("security").map(String::as_str);
        let reality = self.reality_public_key.is_some()
            || mode == Some("reality")
            || self.reality_short_id.is_some();
        if !matches!(mode, None | Some("none" | "tls" | "reality"))
            || (reality && (self.tls || !matches!(mode, None | Some("reality"))))
            || (mode == Some("tls") && !self.tls)
        {
            return Err("Некорректный режим безопасности VLESS".into());
        }
        let t = self
            .transport
            .clone()
            .unwrap_or_else(|| TransportSettings::from_url(&self.url));
        if !matches!(t.network(), "tcp" | "xhttp" | "ws" | "grpc" | "httpupgrade" | "kcp" | "hysteria" | "xdrive") {
            return Err("Неподдерживаемый транспорт VLESS".into());
        }
        if reality && !matches!(t.network(), "tcp" | "xhttp" | "grpc") {
            return Err("REALITY поддерживает TCP/RAW, XHTTP и gRPC".into());
        }
        if let Some(flow) = self.flow.as_deref().filter(|s| !s.is_empty()) {
            if flow != "xtls-rprx-vision" || t.network() != "tcp" || !(self.tls || reality) {
                return Err("Для xtls-rprx-vision нужен TCP с TLS или REALITY".into());
            }
        }
        if (t.network() == "xhttp"
            && !matches!(
                t.mode.as_str(),
                "" | "auto" | "packet-up" | "stream-up" | "stream-one"
            ))
            || (t.network() == "grpc" && !matches!(t.mode.as_str(), "" | "gun" | "multi"))
        {
            return Err("Неверный mode транспорта VLESS".into());
        }
        if !reality {
            return Ok(());
        }
        let key = self
            .reality_public_key
            .as_deref()
            .ok_or("REALITY требует pbk")?;
        parse_reality_pubkey(key).map_err(|e| e.to_string())?;
        parse_reality_short_id(self.reality_short_id.as_deref()).map_err(|e| e.to_string())?;
        if self.sni.as_deref().unwrap_or("").trim().is_empty() {
            return Err("REALITY требует sni".into());
        }
        Ok(())
    }
}

impl From<ProtocolType> for String {
    fn from(protocol: ProtocolType) -> Self {
        match protocol {
            ProtocolType::Vless => "vless".to_string(),
            ProtocolType::Vmess => "vmess".to_string(),
            ProtocolType::Http => "http".to_string(),
            ProtocolType::Socks => "socks".to_string(),
            ProtocolType::Wireguard => "wireguard".to_string(),
            ProtocolType::Hysteria => "hysteria".to_string(),
            ProtocolType::Masque => "masque".to_string(),
            ProtocolType::Shadowsocks => "ss".to_string(),
            ProtocolType::Trojan => "trojan".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionConfig {
    pub url: String,
    pub refresh_interval_seconds: u64,
    pub max_connections: usize,
}

impl Default for SubscriptionConfig {
    fn default() -> Self {
        Self {
            url: "https://example.com/subscription".to_string(),
            refresh_interval_seconds: 300,
            max_connections: 10,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnConfig {
    pub profiles: Vec<ProxyProfile>,
    pub subscription_config: SubscriptionConfig,
    pub dns_settings: DnsSettings,
    pub tun_settings: TunSettings,
}

impl Default for VpnConfig {
    fn default() -> Self {
        Self {
            profiles: Vec::new(),
            subscription_config: SubscriptionConfig::default(),
            dns_settings: DnsSettings::default(),
            tun_settings: TunSettings::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsSettings {
    pub fake_ip_pool_start: String,
    pub fake_ip_pool_end: String,
    pub doh_server: String,
    pub dns_port: u16,
}

impl Default for DnsSettings {
    fn default() -> Self {
        Self {
            fake_ip_pool_start: "198.18.0.0".to_string(),
            fake_ip_pool_end: "198.18.255.255".to_string(),
            doh_server: "https://1.1.1.1/dns-query".to_string(),
            dns_port: 53,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunSettings {
    pub interface_name: String,
    pub mtu: u32,
    pub route_metric: u32,
}

impl Default for TunSettings {
    fn default() -> Self {
        Self {
            interface_name: "vpn-tun".to_string(),
            mtu: 9000,
            route_metric: 10,
        }
    }
}

/// Разбирает ссылку клиентского подключения Xray.
pub fn parse_subscription_url(url: &str) -> Result<ProxyProfile, String> {
    if let Some(rest) = url.strip_prefix("vless://") {
        parse_vless_url(url, rest)
    } else if let Some(rest) = url.strip_prefix("ss://") {
        parse_shadowsocks_url(url, rest)
    } else if let Some(rest) = url.strip_prefix("trojan://") {
        parse_trojan_url(url, rest)
    } else {
        outbound::parse_link(url)
    }
}

/// Разбирает `vless://uuid@host:port?params#name`.
fn parse_vless_url(original_url: &str, rest: &str) -> Result<ProxyProfile, String> {
    let body = strip_query_and_fragment(rest);

    let (uuid, host_port) = body
        .split_once('@')
        .ok_or_else(|| "Некорректный VLESS URL: отсутствует UUID".to_string())?;

    if uuid.is_empty() {
        return Err("Некорректный VLESS URL: пустой UUID".to_string());
    }

    let (server, port) = split_host_port(host_port.trim_end_matches('/'))?;
    let name = extract_fragment_name(rest, &server);
    let params = parse_query_params(rest);

    let mut profile = ProxyProfile {
        id: Uuid::new_v4().to_string(),
        name,
        url: original_url.to_string(),
        protocol: ProtocolType::Vless,
        server,
        port,
        username: Some(uuid.to_string()),
        password: None,
        reality_public_key: params.get("pbk").cloned(),
        reality_short_id: params.get("sid").cloned(),
        sni: params.get("sni").cloned(),
        flow: params.get("flow").cloned(),
        fingerprint: params.get("fp").cloned(),
        outbound: None,
        transport: Some(TransportSettings::from_url(original_url)),
        tls: params.get("security").map(|s| s == "tls").unwrap_or(false),
    };
    outbound::apply_link_options(&mut profile)?;
    profile.validate_connection()?;
    Ok(profile)
}

/// Разбирает `trojan://password@host:port?params#name`.
fn parse_trojan_url(original_url: &str, rest: &str) -> Result<ProxyProfile, String> {
    let body = strip_query_and_fragment(rest);

    let (password, host_port) = body
        .split_once('@')
        .ok_or_else(|| "Некорректный Trojan URL: отсутствует пароль".to_string())?;

    if password.is_empty() {
        return Err("Некорректный Trojan URL: пустой пароль".to_string());
    }

    let (server, port) = split_host_port(host_port.trim_end_matches('/'))?;
    let name = extract_fragment_name(rest, &server);

    let mut profile = ProxyProfile {
        id: Uuid::new_v4().to_string(),
        name,
        url: original_url.to_string(),
        protocol: ProtocolType::Trojan,
        server,
        port,
        username: None,
        password: Some(percent_decode_str(password).decode_utf8().map_err(|_| "Неверный пароль Trojan")?.into_owned()),
        reality_public_key: None,
        reality_short_id: None,
        sni: None,
        flow: None,
        fingerprint: None,
        outbound: None,
        transport: None,
        tls: false,
    };
    outbound::apply_link_options(&mut profile)?;
    Ok(profile)
}

/// Разбирает `ss://base64(method:password)@host:port#name`.
fn parse_shadowsocks_url(original_url: &str, rest: &str) -> Result<ProxyProfile, String> {
    let body = strip_query_and_fragment(rest);

    let legacy;
    let (userinfo, host_port) = if let Some(pair) = body.rsplit_once('@') {
        pair
    } else {
        legacy = decode_base64_userinfo(body)?;
        legacy.rsplit_once('@').ok_or("Неверная ссылка Shadowsocks")?
    };
    let decoded = percent_decode_str(userinfo).decode_utf8().map_err(|_| "Неверная ссылка Shadowsocks")?;
    let credentials = if decoded.contains(':') { decoded.into_owned() } else { decode_base64_userinfo(&decoded)? };
    let (method, password) = credentials.split_once(':').ok_or("Неверные учётные данные Shadowsocks")?;

    let (server, port) = split_host_port(host_port.trim_end_matches('/'))?;
    let name = extract_fragment_name(rest, &server);

    let mut profile = ProxyProfile {
        id: Uuid::new_v4().to_string(),
        name,
        url: original_url.to_string(),
        protocol: ProtocolType::Shadowsocks,
        server,
        port,
        username: Some(method.to_string()),
        password: Some(password.to_string()),
        reality_public_key: None,
        reality_short_id: None,
        sni: None,
        flow: None,
        fingerprint: None,
        outbound: None,
        transport: None,
        tls: false,
    };
    outbound::apply_link_options(&mut profile)?;
    Ok(profile)
}

/// Отрезает query-строку (`?...`) и fragment (`#...`) от части URL после userinfo/хоста.
fn strip_query_and_fragment(value: &str) -> &str {
    let without_fragment = value.split('#').next().unwrap_or(value);
    without_fragment.split('?').next().unwrap_or(without_fragment)
}

/// Разбирает query-строку (`?key=value&...`) на карту параметров с percent-декодированием значений.
/// Fragment (`#...`) отрезается перед разбором.
fn parse_query_params(value: &str) -> std::collections::HashMap<String, String> {
    let without_fragment = value.split('#').next().unwrap_or(value);

    let query = match without_fragment.find('?') {
        Some(idx) => &without_fragment[idx + 1..],
        None => return std::collections::HashMap::new(),
    };

    query
        .split('&')
        .filter_map(|pair| {
            let (key, val) = pair.split_once('=')?;
            let decoded_value = percent_decode_str(val)
                .decode_utf8()
                .map(|v| v.to_string())
                .unwrap_or_else(|_| val.to_string());
            Some((key.to_string(), decoded_value))
        })
        .collect()
}

/// Разбирает `host:port` на хост и порт.
fn split_host_port(host_port: &str) -> Result<(String, u16), String> {
    let (host, port_str) = host_port
        .rsplit_once(':')
        .ok_or_else(|| format!("Некорректный адрес сервера: {}", host_port))?;

    let port = port_str
        .parse::<u16>()
        .map_err(|_| format!("Некорректный порт: {}", port_str))?;

    if host.is_empty() || port == 0 {
        return Err(format!("Некорректный адрес сервера: {}", host_port));
    }

    Ok((host.to_string(), port))
}

/// Декодирует имя профиля из fragment-части URL (`#name`), пробуя несколько форматов.
fn extract_fragment_name(value: &str, default: &str) -> String {
    match value.find('#') {
        Some(idx) => percent_decode_str(&value[idx + 1..])
            .decode_utf8()
            .map(|name| name.to_string())
            .unwrap_or_else(|_| default.to_string()),
        None => default.to_string(),
    }
}

/// Возвращает путь к файлу персистентных профилей (`%APPDATA%\TunKVPN\profiles.json`).
fn profiles_path() -> PathBuf {
    let base = std::env::var("APPDATA").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(base).join("TunKVPN").join("profiles.json")
}

/// Сохраняет список профилей в JSON-файл.
pub fn save_profiles(profiles: &[ProxyProfile]) -> anyhow::Result<()> {
    let path = profiles_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let json = serde_json::to_string_pretty(profiles)?;
    std::fs::write(&path, json)?;
    Ok(())
}

/// Загружает профили из JSON-файла. Возвращает пустой Vec если файл отсутствует.
pub fn load_profiles() -> anyhow::Result<Vec<ProxyProfile>> {
    let path = profiles_path();
    if !path.exists() {
        return Ok(Vec::new());
    }
    let content = std::fs::read_to_string(&path)?;
    let mut profiles: Vec<ProxyProfile> = serde_json::from_str(&content)?;
    for profile in &mut profiles {
        if profile.outbound.is_none() && !profile.url.is_empty() {
            if let Ok(mut parsed) = parse_subscription_url(&profile.url) {
                parsed.id = profile.id.clone();
                parsed.name = profile.name.clone();
                *profile = parsed;
            }
        }
    }
    Ok(profiles)
}

/// Декодирует userinfo `ss://` подписки (`method:password`), пробуя несколько base64-вариантов.
fn decode_base64_userinfo(data: &str) -> Result<String, String> {
    let engines: [&base64::engine::GeneralPurpose; 4] = [
        &general_purpose::URL_SAFE_NO_PAD,
        &general_purpose::STANDARD_NO_PAD,
        &general_purpose::URL_SAFE,
        &general_purpose::STANDARD,
    ];

    for engine in engines {
        if let Ok(bytes) = engine.decode(data) {
            if let Ok(text) = String::from_utf8(bytes) {
                return Ok(text);
            }
        }
    }

    Err("Не удалось декодировать данные base64".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vpn_config_default() {
        let config = VpnConfig::default();
        assert_eq!(config.subscription_config.refresh_interval_seconds, 300);
        assert_eq!(config.dns_settings.doh_server, "https://1.1.1.1/dns-query");
    }

    #[test]
    fn test_dns_settings_default() {
        let dns = DnsSettings::default();
        assert_eq!(dns.fake_ip_pool_start, "198.18.0.0");
        assert_eq!(dns.doh_server, "https://1.1.1.1/dns-query");
    }

    #[test]
    fn test_tun_settings_default() {
        let tun = TunSettings::default();
        assert_eq!(tun.mtu, 9000);
        assert_eq!(tun.route_metric, 10);
    }

    #[tokio::test]
    async fn test_profile_serialization() {
        let profile = ProxyProfile {
            id: "uuid-123".to_string(),
            name: "Test Server".to_string(),
            url: "vless://user@server.com".to_string(),
            protocol: ProtocolType::Vless,
            server: "server.com".to_string(),
            port: 443,
            username: Some("user".to_string()),
            password: None,
            reality_public_key: None,
            reality_short_id: None,
            sni: None,
            flow: None,
            fingerprint: None,
            outbound: None,
            transport: None,
            tls: false,
        };

        let json = serde_json::to_string(&profile).unwrap();
        assert!(json.contains("vless"));
    }

    #[test]
    fn test_parse_vless_url() {
        let url = "vless://550e8400-e29b-41d4-a716-446655440000@example.com:443?security=tls#My%20Server";

        let profile = parse_subscription_url(url).unwrap();

        assert!(matches!(profile.protocol, ProtocolType::Vless));
        assert_eq!(profile.server, "example.com");
        assert_eq!(profile.port, 443);
        assert_eq!(profile.username.as_deref(), Some("550e8400-e29b-41d4-a716-446655440000"));
        assert_eq!(profile.password, None);
        assert_eq!(profile.name, "My Server");
        assert_eq!(profile.url, url);
        assert_eq!(profile.reality_public_key, None);
        assert_eq!(profile.reality_short_id, None);
        assert_eq!(profile.sni, None);
        assert_eq!(profile.flow, None);
        assert_eq!(profile.fingerprint, None);
    }

    #[test]
    fn test_parse_vless_url_with_reality_params() {
        let url = "vless://550e8400-e29b-41d4-a716-446655440000@example.com:443?security=reality&encryption=none&pbk=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE&fp=firefox&type=tcp&flow=xtls-rprx-vision&sni=storage.example.net&sid=ab12cd34#%F0%9F%87%BANode";

        let profile = parse_subscription_url(url).unwrap();

        assert!(matches!(profile.protocol, ProtocolType::Vless));
        assert_eq!(profile.server, "example.com");
        assert_eq!(profile.port, 443);
        assert_eq!(
            profile.reality_public_key.as_deref(),
            Some("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE")
        );
        assert_eq!(profile.reality_short_id.as_deref(), Some("ab12cd34"));
        assert_eq!(profile.sni.as_deref(), Some("storage.example.net"));
        assert_eq!(profile.flow.as_deref(), Some("xtls-rprx-vision"));
        assert_eq!(profile.fingerprint.as_deref(), Some("firefox"));
    }

    #[test]
    fn test_parse_trojan_url() {
        let url = "trojan://supersecret@trojan.example.com:8443?sni=example.com#Trojan%20Node";

        let profile = parse_subscription_url(url).unwrap();

        assert!(matches!(profile.protocol, ProtocolType::Trojan));
        assert_eq!(profile.server, "trojan.example.com");
        assert_eq!(profile.port, 8443);
        assert_eq!(profile.username, None);
        assert_eq!(profile.password.as_deref(), Some("supersecret"));
        assert_eq!(profile.name, "Trojan Node");
    }

    #[test]
    fn test_parse_shadowsocks_url() {
        let userinfo = general_purpose::STANDARD.encode("aes-256-gcm:my-password");
        let url = format!("ss://{}@ss.example.com:8388#SS%20Node", userinfo);

        let profile = parse_subscription_url(&url).unwrap();

        assert!(matches!(profile.protocol, ProtocolType::Shadowsocks));
        assert_eq!(profile.server, "ss.example.com");
        assert_eq!(profile.port, 8388);
        assert_eq!(profile.username.as_deref(), Some("aes-256-gcm"));
        assert_eq!(profile.password.as_deref(), Some("my-password"));
        assert_eq!(profile.name, "SS Node");
    }

    #[test]
    fn test_parse_subscription_url_without_fragment_uses_host_as_name() {
        let url = "vless://uuid-value@example.com:443";

        let profile = parse_subscription_url(url).unwrap();

        assert_eq!(profile.name, "example.com");
    }

    #[test]
    fn test_parse_subscription_url_invalid_scheme() {
        let result = parse_subscription_url("http://example.com");

        assert!(result.is_err());
    }

    #[test]
    fn test_parse_subscription_url_missing_userinfo() {
        let result = parse_subscription_url("vless://example.com:443");

        assert!(result.is_err());
    }

    #[test]
    fn test_parse_subscription_url_invalid_port() {
        let result = parse_subscription_url("trojan://password@example.com:notaport");

        assert!(result.is_err());
    }

    // ─── parse_singbox_json tests ─────────────────────────────────────────────

    fn singbox_reality_json() -> &'static str {
        r#"[{
            "outbounds": [{
                "protocol": "vless",
                "tag": "my-reality-node",
                "settings": {
                    "vnext": [{
                        "address": "reality.example.com",
                        "port": 443,
                        "users": [{"id": "550e8400-e29b-41d4-a716-446655440000", "flow": "xtls-rprx-vision"}]
                    }]
                },
                "streamSettings": {
                    "security": "reality",
                    "realitySettings": {
                        "publicKey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                        "shortId": "ab12cd34",
                        "serverName": "camouflage.example.com",
                        "fingerprint": "firefox"
                    }
                }
            }]
        }]"#
    }

    #[test]
    fn test_parse_singbox_json_vless_reality() {
        let profiles = parse_singbox_json(singbox_reality_json()).unwrap();
        assert_eq!(profiles.len(), 1);
        let p = &profiles[0];
        assert_eq!(p.name, "my-reality-node");
        assert_eq!(p.server, "reality.example.com");
        assert_eq!(p.port, 443);
        assert_eq!(p.username.as_deref(), Some("550e8400-e29b-41d4-a716-446655440000"));
        assert_eq!(p.flow.as_deref(), Some("xtls-rprx-vision"));
        assert_eq!(
            p.reality_public_key.as_deref(),
            Some("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE")
        );
        assert_eq!(p.reality_short_id.as_deref(), Some("ab12cd34"));
        assert_eq!(p.sni.as_deref(), Some("camouflage.example.com"));
        assert_eq!(p.fingerprint.as_deref(), Some("firefox"));
        assert!(!p.tls);
        assert!(matches!(p.protocol, ProtocolType::Vless));
    }

    #[test]
    fn test_parse_singbox_json_skips_non_vless() {
        let json = r#"[{
            "outbounds": [
                {"protocol": "freedom", "tag": "direct"},
                {"protocol": "blackhole", "tag": "block"},
                {"protocol": "socks", "tag": "socks-out"},
                {"protocol": "http", "tag": "http-out"},
                {"protocol": "dns", "tag": "dns-out"},
                {
                    "protocol": "vless",
                    "tag": "real-vless",
                    "settings": {
                        "vnext": [{"address": "vless.example.com", "port": 443, "users": [{"id": "test-uuid"}]}]
                    },
                    "streamSettings": {"security": "none"}
                }
            ]
        }]"#;
        let profiles = parse_singbox_json(json).unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].name, "real-vless");
    }

    #[test]
    fn test_parse_singbox_json_tls_sets_tls_flag() {
        let json = r#"[{
            "outbounds": [{
                "protocol": "vless",
                "tag": "tls-node",
                "settings": {
                    "vnext": [{"address": "tls.example.com", "port": 8443, "users": [{"id": "tls-uuid"}]}]
                },
                "streamSettings": {
                    "security": "tls",
                    "tlsSettings": {"serverName": "tls.example.com"}
                }
            }]
        }]"#;
        let profiles = parse_singbox_json(json).unwrap();
        assert_eq!(profiles.len(), 1);
        assert!(profiles[0].tls);
        assert_eq!(profiles[0].sni.as_deref(), Some("tls.example.com"));
        assert!(profiles[0].reality_public_key.is_none());
    }

    #[test]
    fn test_parse_singbox_json_invalid_json_returns_err() {
        let result = parse_singbox_json("not valid json {{{");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_singbox_json_no_vless_returns_empty() {
        let json = r#"[{"outbounds": [{"protocol": "freedom", "tag": "direct"}]}]"#;
        let profiles = parse_singbox_json(json).unwrap();
        assert!(profiles.is_empty());
    }

    #[test]
    fn test_parse_singbox_json_deduplicates_identical_accounts() {
        let json = r#"[{
            "outbounds": [
                {
                    "protocol": "vless", "tag": "node1",
                    "settings": {"vnext": [{"address": "dup.example.com", "port": 443, "users": [{"id": "u1"}]}]},
                    "streamSettings": {"security": "none"}
                },
                {
                    "protocol": "vless", "tag": "node2",
                    "settings": {"vnext": [{"address": "dup.example.com", "port": 443, "users": [{"id": "u1"}]}]},
                    "streamSettings": {"security": "none"}
                }
            ]
        }]"#;
        let profiles = parse_singbox_json(json).unwrap();
        // A different tag alone should not duplicate the connection.
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].name, "node1");
    }

    #[test]
    fn test_parse_singbox_json_single_object_not_array() {
        let json = r#"{
            "outbounds": [{
                "protocol": "vless",
                "tag": "single-obj",
                "settings": {"vnext": [{"address": "single.example.com", "port": 1234, "users": [{"id": "uid"}]}]},
                "streamSettings": {"security": "none"}
            }]
        }"#;
        let profiles = parse_singbox_json(json).unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].server, "single.example.com");
    }

    #[test]
    fn test_profiles_path_has_json_extension() {
        let path = super::profiles_path();
        assert_eq!(path.extension().and_then(|e| e.to_str()), Some("json"));
    }

    #[test]
    fn invalid_reality_must_not_fall_back_to_tcp() {
        for query in [
            "security=reality",
            "security=reality&pbk=bad&sni=a",
            "security=reality&pbk=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE&sni=a&sid=a界",
        ] {
            assert!(
                parse_subscription_url(&format!("vless://id@example.com:443?{query}")).is_err()
            );
        }
        assert!(
            parse_singbox_json(&singbox_reality_json().replace("publicKey", "missing")).is_err()
        );
    }

    // ── REALITY parameter helpers ──────────────────────────────────────────

    #[test]
    fn test_parse_reality_pubkey_valid() {
        // 32 nonzero bytes base64url-encoded (no padding)
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([1u8; 32]);
        let key = parse_reality_pubkey(&b64).unwrap();
        assert_eq!(key, [1u8; 32]);
    }

    #[test]
    fn test_parse_reality_pubkey_wrong_length() {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 16]); // too short
        assert!(parse_reality_pubkey(&b64).is_err());
    }

    #[test]
    fn test_parse_reality_pubkey_invalid_b64() {
        assert!(parse_reality_pubkey("not!!base64").is_err());
    }

    #[test]
    fn test_parse_reality_short_id_empty() {
        assert_eq!(parse_reality_short_id(None).unwrap(), Vec::<u8>::new());
        assert_eq!(parse_reality_short_id(Some("")).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn test_parse_reality_short_id_valid() {
        assert_eq!(
            parse_reality_short_id(Some("abcd")).unwrap(),
            vec![0xab, 0xcd]
        );
        assert_eq!(
            parse_reality_short_id(Some("deadbeef01020304")).unwrap(),
            vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04]
        );
    }

    #[test]
    fn test_parse_reality_short_id_too_long() {
        assert!(parse_reality_short_id(Some("aabbccddeeff00112233")).is_err()); // 10 bytes
    }

    #[test]
    fn test_parse_reality_short_id_odd_hex() {
        assert!(parse_reality_short_id(Some("abc")).is_err()); // odd length
    }
}
