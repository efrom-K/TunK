//! Xray client profiles. Never execute an imported top-level configuration.
use super::*;
use serde_json::{json, Value};
use std::net::Ipv4Addr;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct XrayOutbound {
    pub settings: Value,
    pub stream: Value,
}

// Settings are data from subscriptions; TunK may be running elevated.
fn check_options(value: &Value) -> Result<(), String> {
    match value {
        Value::Array(values) => {
            for v in values {
                check_options(v)?;
            }
        }
        Value::Object(map) => {
            for (key, v) in map {
                match key.to_ascii_lowercase().as_str() {
                    "service" if v == "local" => {
                        return Err("Локальная файловая система XDrive недоступна".into())
                    }
                    "masterkeylog" | "certificatefile" | "keyfile" | "reverse" | "dialerproxy"
                    | "proxysettings" | "customsockopt" | "masquerade"
                        if !v.is_null() && v != "" =>
                    {
                        return Err(
                            "Настройки локальных файлов, сокетов и цепочек прокси недоступны"
                                .into(),
                        )
                    }
                    "allowinsecure" | "insecure" if v == true => {
                        return Err("Отключение проверки TLS недоступно".into())
                    }
                    _ => check_options(v)?,
                }
            }
        }
        _ => {}
    }
    Ok(())
}

impl XrayOutbound {
    pub fn validate(&self, p: &ProxyProfile) -> Result<(), String> {
        check_options(&self.settings)?;
        check_options(&self.stream)?;
        if !self.settings.is_object()
            || !self.stream.is_object()
            || p.server.is_empty()
            || p.port == 0
        {
            return Err("Некорректный адрес или настройки Xray".into());
        }
        for key in ["tlsSettings", "realitySettings", "xdriveSettings"] {
            if self
                .stream
                .get(key)
                .is_some_and(|v| !v.is_null() && !v.is_object())
            {
                return Err(format!("Ожидается объект {key}"));
            }
        }
        for key in ["network", "security"] {
            if self.stream.get(key).is_some_and(|v| !v.is_string()) {
                return Err(format!("Ожидается строка {key}"));
            }
        }
        let network = TransportSettings::from_json(&self.stream);
        let net = network.network();
        if !matches!(
            net,
            "tcp"
                | "xhttp"
                | "ws"
                | "httpupgrade"
                | "grpc"
                | "kcp"
                | "hysteria"
                | "masque"
                | "xdrive"
        ) {
            return Err("Транспорт не поддерживается этой версией Xray".into());
        }
        match self
            .stream
            .get("security")
            .and_then(Value::as_str)
            .unwrap_or("none")
        {
            "none" | "" | "tls" => {}
            "reality" if matches!(net, "tcp" | "xhttp" | "grpc") => {
                let r = &self.stream["realitySettings"];
                let key = r["publicKey"]
                    .as_str()
                    .or_else(|| r["password"].as_str())
                    .ok_or("REALITY требует publicKey")?;
                parse_reality_pubkey(key).map_err(|e| e.to_string())?;
                parse_reality_short_id(r["shortId"].as_str()).map_err(|e| e.to_string())?;
                if r["serverName"].as_str().unwrap_or("").is_empty() {
                    return Err("REALITY требует serverName".into());
                }
            }
            _ => return Err("Несовместимые транспорт и защита Xray".into()),
        }
        if net == "masque" && !matches!(p.protocol, ProtocolType::Masque) {
            return Err("Для транспорта MASQUE нужен протокол MASQUE".into());
        }
        if net == "xdrive"
            && (!matches!(p.protocol, ProtocolType::Vless)
                || matches!(
                    self.settings["encryption"].as_str(),
                    None | Some("" | "none")
                ))
        {
            return Err("XDrive требует VLESS с encryption".into());
        }
        if matches!(p.protocol, ProtocolType::Wireguard)
            && (self.settings["peers"].as_array().map(Vec::len) != Some(1)
                || !self.settings["peers"][0].is_object())
        {
            return Err("TunK поддерживает один peer WireGuard на профиль".into());
        }
        Ok(())
    }

    pub fn render(&self, p: &ProxyProfile, ip: Option<Ipv4Addr>) -> Value {
        let address = ip
            .map(|v| v.to_string())
            .unwrap_or_else(|| p.server.clone());
        let mut settings = self.settings.clone();
        let mut stream = self.stream.clone();
        if matches!(p.protocol, ProtocolType::Wireguard) {
            settings["peers"][0]["endpoint"] = json!(format!("{}:{}", address, p.port));
            settings["noKernelTun"] = json!(true);
        } else {
            settings["address"] = json!(address);
            settings["port"] = json!(p.port);
        }
        if p.tls
            && stream["tlsSettings"]["serverName"]
                .as_str()
                .unwrap_or("")
                .is_empty()
        {
            stream["tlsSettings"]["serverName"] = json!(p.server);
        }
        let protocol = match p.protocol {
            ProtocolType::Shadowsocks => "shadowsocks".to_owned(),
            _ => String::from(p.protocol.clone()),
        };
        json!({"protocol":protocol,"settings":settings,"streamSettings":stream})
    }
}

fn string(v: &Value) -> Option<String> {
    v.as_str().filter(|v| !v.is_empty()).map(str::to_owned)
}

fn from_parts(
    protocol: ProtocolType,
    mut settings: Value,
    mut stream: Value,
    tag: Option<String>,
) -> Result<ProxyProfile, String> {
    if !settings.is_object() || !stream.is_object() {
        return Err("Ожидаются объекты settings и streamSettings".into());
    }
    let (server, port) = if matches!(protocol, ProtocolType::Wireguard) {
        split_host_port(
            settings["peers"][0]["endpoint"]
                .as_str()
                .ok_or("WireGuard требует endpoint")?,
        )?
    } else {
        (
            string(&settings["address"]).ok_or("Нет адреса сервера")?,
            settings["port"]
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .ok_or("Некорректный порт Xray")?,
        )
    };
    if let Some(method) = stream.as_object_mut().unwrap().remove("method") {
        stream["network"] = method;
    }
    if matches!(protocol, ProtocolType::Vless) && settings["encryption"].is_null() {
        settings["encryption"] = json!("none");
    }
    if stream["security"] == "reality"
        && stream["realitySettings"].is_object()
        && string(&stream["realitySettings"]["fingerprint"]).is_none()
    {
        stream["realitySettings"]["fingerprint"] = json!("chrome");
    }
    let tls = stream["security"] == "tls";
    let reality = stream["security"] == "reality";
    let security = &stream[if reality {
        "realitySettings"
    } else {
        "tlsSettings"
    }];
    let profile = ProxyProfile {
        id: Uuid::new_v4().to_string(),
        name: tag.unwrap_or_else(|| server.clone()),
        url: String::new(),
        protocol,
        server,
        port,
        username: string(&settings["id"]).or_else(|| string(&settings["user"])),
        password: None,
        reality_public_key: if reality {
            string(&security["publicKey"]).or_else(|| string(&security["password"]))
        } else {
            None
        },
        reality_short_id: if reality {
            string(&security["shortId"])
        } else {
            None
        },
        sni: string(&security["serverName"]),
        fingerprint: string(&security["fingerprint"]),
        flow: string(&settings["flow"]),
        tls,
        transport: Some(TransportSettings::from_json(&stream)),
        outbound: Some(XrayOutbound { settings, stream }),
    };
    profile.validate_connection()?;
    Ok(profile)
}

pub fn parse_xray_json(text: &str) -> Result<Vec<ProxyProfile>, String> {
    let root: Value = serde_json::from_str(text).map_err(|e| format!("Невалидный JSON: {e}"))?;
    let list = |v: &Value| v.as_array().cloned().unwrap_or_else(|| vec![v.clone()]);
    let mut profiles = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for config in list(&root) {
        let candidates = if let Some(items) = config["outbounds"].as_array() {
            items.as_slice()
        } else {
            std::slice::from_ref(&config)
        };
        for node in candidates {
            let protocol = match node["protocol"].as_str().unwrap_or("") {
                "vless" => ProtocolType::Vless,
                "vmess" => ProtocolType::Vmess,
                "trojan" => ProtocolType::Trojan,
                "shadowsocks" => ProtocolType::Shadowsocks,
                "socks" => ProtocolType::Socks,
                "http" => ProtocolType::Http,
                "wireguard" => ProtocolType::Wireguard,
                "hysteria" => ProtocolType::Hysteria,
                "masque" => ProtocolType::Masque,
                _ => continue,
            };
            let Some(settings) = node.get("settings") else {
                continue;
            };
            if !node["proxySettings"].is_null() {
                return Err("Цепочки прокси не поддерживаются".into());
            }
            let stream = node
                .get("streamSettings")
                .cloned()
                .unwrap_or_else(|| json!({}));
            // Xray 26.12 uses flat settings. Expand every legacy server/user pair.
            for server in list(
                settings
                    .get("vnext")
                    .or_else(|| settings.get("servers"))
                    .unwrap_or(settings),
            ) {
                let mut base = server
                    .as_object()
                    .cloned()
                    .ok_or("Неверные настройки сервера")?;
                let users = base.remove("users").unwrap_or_else(|| json!([{}]));
                for user in list(&users) {
                    let mut flat = base.clone();
                    flat.extend(
                        user.as_object()
                            .cloned()
                            .ok_or("Неверный формат пользователя")?,
                    );
                    let profile = from_parts(
                        protocol.clone(),
                        Value::Object(flat),
                        stream.clone(),
                        string(&node["tag"]),
                    )?;
                    let key =
                        serde_json::to_string(&(String::from(protocol.clone()), &profile.outbound))
                            .map_err(|e| e.to_string())?;
                    if seen.insert(key) {
                        profiles.push(profile);
                    }
                }
            }
        }
    }
    Ok(profiles)
}

pub(crate) fn stream_settings(p: &ProxyProfile) -> serde_json::Value {
    let t = p.transport.clone().unwrap_or_default();
    let mut stream = json!({"network":t.network(), "security":"none"});
    let fp = p
        .fingerprint
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("chrome");
    if let Some(key) = &p.reality_public_key {
        stream["security"] = json!("reality");
        stream["realitySettings"] = json!({
            "serverName":p.sni, "publicKey":key,
            "shortId":p.reality_short_id.as_deref().unwrap_or(""), "fingerprint":fp
        });
    } else if p.tls {
        stream["security"] = json!("tls");
        stream["tlsSettings"] = json!({
            "serverName":p.sni.as_deref().filter(|s| !s.is_empty()).unwrap_or(&p.server),
            "fingerprint":fp
        });
        if !t.alpn.is_empty() {
            stream["tlsSettings"]["alpn"] = json!(t.alpn);
        }
    }
    match t.network() {
        "xhttp" => stream["xhttpSettings"] = json!({"path":t.path, "host":t.host, "mode":t.mode}),
        "ws" => stream["wsSettings"] = json!({"path":t.path, "host":t.host}),
        "httpupgrade" => stream["httpupgradeSettings"] = json!({"path":t.path, "host":t.host}),
        "grpc" => {
            stream["grpcSettings"] = json!({
                "serviceName":t.service_name, "authority":t.authority, "multiMode":t.mode == "multi"
            })
        }
        _ => {}
    }
    stream
}

fn decode(input: &str) -> Result<String, String> {
    percent_decode_str(input)
        .decode_utf8()
        .map(|s| s.into_owned())
        .map_err(|_| "Неверное кодирование ссылки".into())
}

pub(super) fn apply_link_options(p: &mut ProxyProfile) -> Result<(), String> {
    let q = parse_query_params(&p.url);
    let get = |key: &str| q.get(key).map(String::as_str).unwrap_or("");
    if !matches!(get("security"), "" | "none" | "tls" | "reality") {
        return Err("Неизвестная защита транспорта".into());
    }
    if !get("plugin").is_empty() {
        return Err("Внешние плагины Shadowsocks не поддерживаются".into());
    }
    if !matches!(p.protocol, ProtocolType::Vless) {
        p.tls = get("security") == "tls"
            || (get("security").is_empty() && matches!(p.protocol, ProtocolType::Trojan));
        p.sni = q.get("sni").cloned();
        p.fingerprint = q.get("fp").cloned();
        p.transport = Some(TransportSettings::from_url(&p.url));
        if get("security") == "reality" {
            p.reality_public_key = Some(q.get("pbk").ok_or("REALITY требует pbk")?.clone());
            p.reality_short_id = q.get("sid").cloned();
        }
    }
    let network = p.transport.as_ref().ok_or("Нет транспорта")?.network();
    let mut stream = stream_settings(p);
    let settings = match p.protocol {
        ProtocolType::Vless => {
            let encryption = match get("encryption") {
                "" => "none",
                v => v,
            };
            if encryption == "none"
                && !matches!(network, "kcp" | "hysteria" | "xdrive")
                && get("extra").is_empty()
                && matches!(get("headerType"), "" | "none")
            {
                return Ok(());
            }
            json!({"id":p.username,"encryption":encryption,"flow":p.flow.as_deref().unwrap_or("")})
        }
        ProtocolType::Trojan => json!({"password":p.password}),
        ProtocolType::Shadowsocks => json!({"method":p.username,"password":p.password}),
        _ => return Err("Неизвестный тип ссылки".into()),
    };
    match network {
        "xhttp" if !get("extra").is_empty() => {
            stream["xhttpSettings"]["extra"] =
                serde_json::from_str(get("extra")).map_err(|_| "Невалидный XHTTP extra")?
        }
        "tcp" if get("headerType") == "http" => {
            stream["tcpSettings"] = json!({"header":{"type":"http","request":{"path":[get("path")],"headers":{"Host":[get("host")]}}}})
        }
        "kcp" => {
            stream["kcpSettings"] = json!({});
            if !get("seed").is_empty() {
                stream["kcpSettings"]["seed"] = json!(get("seed"));
            }
        }
        "hysteria" => stream["hysteriaSettings"] = json!({"version":2,"auth":get("auth")}),
        "xdrive" => return Err("Для XDrive импортируйте JSON outbound с xdriveSettings".into()),
        _ => {}
    }
    p.outbound = Some(XrayOutbound { settings, stream });
    p.validate_connection()
}

pub(super) fn parse_link(url: &str) -> Result<ProxyProfile, String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or("Ожидается ссылка или Xray JSON")?;
    let body = strip_query_and_fragment(rest);
    if scheme == "vmess" {
        let data = decode_base64_userinfo(body).map_err(|_| "Неверная ссылка VMess")?;
        let v: Value = serde_json::from_str(&data).map_err(|_| "Неверный JSON VMess")?;
        let port = v["port"]
            .as_u64()
            .or_else(|| v["port"].as_str()?.parse().ok())
            .ok_or("Нет порта VMess")?;
        let net = v["net"].as_str().unwrap_or("tcp");
        let text = |key: &str| v[key].as_str().unwrap_or("").to_owned();
        let mut p = from_parts(
            ProtocolType::Vmess,
            json!({"address":v["add"],"port":port,"id":v["id"],"security":string(&v["scy"]).unwrap_or_else(||"auto".into())}),
            json!({}),
            string(&v["ps"]),
        )?;
        if !matches!(v["tls"].as_str(), None | Some("" | "none" | "tls")) {
            return Err("Для этой защиты VMess импортируйте JSON outbound".into());
        }
        p.tls = v["tls"] == "tls";
        p.sni = string(&v["sni"]).or_else(|| string(&v["host"]));
        p.fingerprint = string(&v["fp"]);
        p.transport = Some(TransportSettings {
            network: net.into(),
            path: text("path"),
            host: text("host"),
            service_name: text("path"),
            authority: text("host"),
            mode: if v["type"] == "multi" {
                "multi".into()
            } else {
                String::new()
            },
            alpn: text("alpn")
                .split(',')
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
                .collect(),
        });
        let stream = stream_settings(&p);
        p.outbound.as_mut().unwrap().stream = stream;
        p.validate_connection()?;
        return Ok(p);
    }
    let (auth, endpoint) = body.rsplit_once('@').unwrap_or(("", body));
    let (host, port) = split_host_port(endpoint.trim_end_matches('/'))
        .map_err(|_| "Ожидается адрес сервера с портом")?;
    let q = parse_query_params(url);
    let sni = q.get("sni").unwrap_or(&host);
    let mut settings = json!({"address":host,"port":port});
    let mut stream = json!({"network":"tcp","security":"none"});
    let protocol = match scheme {
        "http" | "https" | "socks" | "socks5" => {
            if !auth.is_empty() {
                let (user, pass) = auth.split_once(':').ok_or("Ожидается user:password")?;
                settings["user"] = json!(decode(user)?);
                settings["pass"] = json!(decode(pass)?);
            }
            if scheme == "https" {
                stream = json!({"network":"tcp","security":"tls","tlsSettings":{"serverName":sni}});
            }
            if scheme.starts_with("socks") {
                ProtocolType::Socks
            } else {
                ProtocolType::Http
            }
        }
        "hy2" | "hysteria2" => {
            if auth.is_empty() || q.contains_key("obfs") {
                return Err("Для расширенных параметров Hysteria 2 импортируйте JSON".into());
            }
            settings["version"] = json!(2);
            stream = json!({"network":"hysteria","security":"tls","tlsSettings":{"serverName":sni,"alpn":["h3"]},"hysteriaSettings":{"version":2,"auth":decode(auth)?}});
            ProtocolType::Hysteria
        }
        "masque" => {
            let (user, pass) = auth.split_once(':').ok_or("MASQUE требует user:pass")?;
            stream = json!({"network":"masque","security":"tls","tlsSettings":{"serverName":sni,"alpn":["h3"]},"masqueSettings":{"user":decode(user)?,"pass":decode(pass)?,"host":sni,"path":q.get("path").map(String::as_str).unwrap_or("")}});
            ProtocolType::Masque
        }
        "wireguard" | "wg" => {
            let public = q
                .get("publickey")
                .or_else(|| q.get("publicKey"))
                .ok_or("WireGuard требует publickey")?;
            let address = q
                .get("address")
                .ok_or("WireGuard требует address")?
                .split(',')
                .collect::<Vec<_>>();
            settings = json!({"secretKey":decode(auth)?,"address":address,"peers":[{"publicKey":public,"endpoint":endpoint}],"noKernelTun":true});
            if let Some(psk) = q.get("presharedkey") {
                settings["peers"][0]["preSharedKey"] = json!(psk);
            }
            if let Some(mtu) = q.get("mtu") {
                settings["mtu"] = json!(mtu.parse::<u16>().map_err(|_| "Неверный MTU")?);
            }
            ProtocolType::Wireguard
        }
        _ => return Err("Неподдерживаемая схема подключения".into()),
    };
    from_parts(
        protocol,
        settings,
        stream,
        Some(extract_fragment_name(rest, &host)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_links_roundtrip_into_xray() {
        let vmess = general_purpose::STANDARD.encode(
            json!({"add":"example.org","port":"443","id":Uuid::new_v4().to_string(),
                "net":"ws","tls":"tls","path":"/stream"})
            .to_string(),
        );
        let cases = [
            (format!("vmess://{vmess}"), "vmess", "ws"),
            (
                "trojan://p%40ss@example.org:443?sni=example.org".into(),
                "trojan",
                "tcp",
            ),
            (
                "ss://aes-128-gcm:password@example.org:443/".into(),
                "shadowsocks",
                "tcp",
            ),
            ("socks5://u:p@example.org:1080".into(), "socks", "tcp"),
            ("https://u:p@example.org:443".into(), "http", "tcp"),
            ("hy2://abc@example.org:443".into(), "hysteria", "hysteria"),
            (
                "masque://user:pass@example.org:443".into(),
                "masque",
                "masque",
            ),
            (
                "wg://key@example.org:51820?address=10.1.1.2%2F32&publickey=peer".into(),
                "wireguard",
                "tcp",
            ),
            (
                "vless://user@example.org:443?type=mkcp".into(),
                "vless",
                "kcp",
            ),
        ];
        for (link, proto, network) in cases {
            let p = parse_subscription_url(&link).unwrap();
            let saved: ProxyProfile =
                serde_json::from_slice(&serde_json::to_vec(&p).unwrap()).unwrap();
            assert!(saved.uses_xray());
            let o = saved
                .outbound
                .as_ref()
                .unwrap()
                .render(&saved, Some(Ipv4Addr::LOCALHOST));
            assert_eq!(o["protocol"], proto);
            assert_eq!(
                TransportSettings::from_json(&o["streamSettings"]).network(),
                network
            );
            if proto == "wireguard" {
                assert_eq!(o["settings"]["peers"][0]["endpoint"], "127.0.0.1:51820");
                assert_eq!(o["settings"]["noKernelTun"], true);
            } else {
                assert_eq!(o["settings"]["address"], "127.0.0.1");
            }
            if proto == "trojan" {
                assert_eq!(o["settings"]["password"], "p@ss");
            }
        }
    }

    #[test]
    fn separate_legacy_accounts_and_ignore_global_config() {
        let cfg = json!({"inbounds":[{"port":8080}],"routing":{"rules":[]},"outbounds":[
            {"protocol":"direct"},
            {"protocol":"socks","settings":{"servers":[{"address":"example.org","port":1080,
                "users":[{"user":"a","pass":"1"},{"user":"b","pass":"2"}]}]}}
        ]});
        let profiles = parse_xray_json(&cfg.to_string()).unwrap();
        assert_eq!(profiles.len(), 2);
        let b = &profiles[1];
        let o = b.outbound.as_ref().unwrap().render(b, None);
        assert_eq!(o["settings"]["user"], "b");
        assert!(o.get("inbounds").is_none() && o.get("routing").is_none());
    }

    #[test]
    fn preserve_native_transport_options_and_reject_file_access() {
        let mut node = json!({"protocol":"vless","settings":{"id":"id","address":"example.org","port":443,"encryption":"encrypted"},
            "streamSettings":{"network":"xdrive","xdriveSettings":{"service":"google-drive","remoteFolder":"demo"}}});
        let p = parse_xray_json(&node.to_string()).unwrap().remove(0);
        let o = p.outbound.as_ref().unwrap().render(&p, None);
        assert_eq!(o["streamSettings"], node["streamSettings"]);
        node["streamSettings"]["xdriveSettings"]["service"] = json!("local");
        assert!(parse_xray_json(&node.to_string()).is_err());
        for v in [
            json!({"masterKeyLog":"log"}),
            json!({"certificates":[{"keyFile":"key"}]}),
            json!(false),
        ] {
            node["streamSettings"] = json!({"network":"tcp","security":"tls","tlsSettings":v});
            assert!(parse_xray_json(&node.to_string()).is_err());
        }
    }

    #[test]
    fn xhttp_extra_and_removed_transports() {
        let p=parse_subscription_url("vless://user@example.org:443?security=tls&type=xhttp&extra=%7B%22xPaddingBytes%22%3A%22100-200%22%7D").unwrap();
        assert_eq!(
            p.outbound.unwrap().stream["xhttpSettings"]["extra"]["xPaddingBytes"],
            "100-200"
        );
        for net in ["quic", "http", "h2", "h3"] {
            assert!(
                parse_subscription_url(&format!("vless://user@example.org:443?type={net}"))
                    .is_err()
            );
        }
    }
}
