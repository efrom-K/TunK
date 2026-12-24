//! One authenticated loopback SOCKS listener per Xray session.
use super::connector::{build_socks_address, TargetAddr};
use crate::config::ProxyProfile;
use anyhow::{anyhow, ensure, Context, Result};
use serde_json::json;
use std::{net::Ipv4Addr, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::{sleep, timeout},
};
use uuid::Uuid;

pub struct Xray {
    _child: Child,
    pub profile_id: String,
    port: u16,
    password: String,
}

use crate::config::stream_settings;

impl Xray {
    pub async fn start(profile: &ProxyProfile, ip: Option<Ipv4Addr>) -> Result<Self> {
        timeout(Duration::from_secs(8), Self::launch(profile, ip))
            .await
            .context("Таймаут запуска Xray")?
    }

    async fn launch(p: &ProxyProfile, ip: Option<Ipv4Addr>) -> Result<Self> {
        p.validate_connection().map_err(anyhow::Error::msg)?;
        let outbound = if let Some(raw) = &p.outbound {
            raw.render(p, ip)
        } else {
            let uuid = Uuid::parse_str(p.username.as_deref().unwrap_or_default())?;
            let server = ip
                .map(|v| v.to_string())
                .unwrap_or_else(|| p.server.clone());
            json!({"protocol":"vless","settings":{
                "address":server,"port":p.port,"id":uuid.to_string(),
                "encryption":"none","flow":p.flow.as_deref().unwrap_or("")},
                "streamSettings":stream_settings(p)})
        };
        let password = Uuid::new_v4().simple().to_string();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let config = json!({
            "log":{"loglevel":"none"},
            "inbounds":[{"listen":"127.0.0.1","port":port,"protocol":"socks",
                "settings":{"auth":"password","accounts":[{"user":"tunk","pass":password}]}}],
            "outbounds":[outbound]
        });
        let path = std::env::current_exe()?
            .with_file_name(format!("xray{}", std::env::consts::EXE_SUFFIX));
        #[cfg(windows)]
        {
            use sha2::{Digest, Sha256};
            let bytes = tokio::fs::read(&path)
                .await
                .context("Не найден xray.exe рядом с TunK")?;
            ensure!(
                format!("{:x}", Sha256::digest(bytes))
                    == "ae822a90c80378365c4656b6606b3f226d36aa7cd4c1255c37fb8f031fcab3eb",
                "Неверная контрольная сумма xray.exe"
            );
        }
        let mut cmd = Command::new(path);
        #[cfg(windows)]
        cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
        drop(listener);
        let mut child = cmd
            .args(["run", "-format", "json", "-c", "stdin:"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .context("Не удалось запустить Xray рядом с TunK")?;
        let mut input = child.stdin.take().context("Xray stdin")?;
        input.write_all(&serde_json::to_vec(&config)?).await?;
        drop(input);
        loop {
            ensure!(
                child.try_wait()?.is_none(),
                "Xray завершился при запуске. Проверьте параметры Xray"
            );
            if TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .is_ok()
            {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
        Ok(Self {
            _child: child,
            profile_id: p.id.clone(),
            port,
            password,
        })
    }

    pub async fn connect(&self, target: &TargetAddr, port: u16) -> Result<TcpStream> {
        timeout(Duration::from_secs(10), self.socks(target, port))
            .await
            .context("Таймаут SOCKS Xray")?
    }

    async fn socks(&self, target: &TargetAddr, port: u16) -> Result<TcpStream> {
        let address = build_socks_address(target, port)?;
        let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port)).await?;
        socket.write_all(&[5, 1, 2]).await?;
        let mut response = [0; 2];
        socket.read_exact(&mut response).await?;
        ensure!(response == [5, 2], "Xray не принял метод авторизации");
        let mut auth = b"\x01\x04tunk".to_vec();
        auth.push(self.password.len() as u8);
        auth.extend_from_slice(self.password.as_bytes());
        socket.write_all(&auth).await?;
        socket.read_exact(&mut response).await?;
        ensure!(response == [1, 0], "Ошибка авторизации Xray");
        let mut request = vec![5, 1, 0];
        request.extend(address);
        socket.write_all(&request).await?;
        let mut reply = [0; 4];
        socket.read_exact(&mut reply).await?;
        ensure!(reply[..3] == [5, 0, 0], "Xray SOCKS CONNECT: {}", reply[1]);
        let len = match reply[3] {
            1 => 4,
            4 => 16,
            3 => socket.read_u8().await? as usize,
            _ => return Err(anyhow!("Неверный тип адреса SOCKS")),
        };
        socket.read_exact(&mut [0; 257][..len + 2]).await?;
        Ok(socket)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{parse_singbox_json, parse_subscription_url};

    fn profile(query: &str) -> Result<ProxyProfile, String> {
        parse_subscription_url(&format!(
            "vless://550e8400-e29b-41d4-a716-446655440000@example.org:443?{query}"
        ))
    }

    #[test]
    fn reality_xhttp_preserves_decoded_uri_after_save() {
        let p = profile("type=xhttp&path=%2Fa%2Fb&mode=auto&fp=firefox&security=reality&sni=example.com&pbk=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE&sid=1234").unwrap();
        let saved: ProxyProfile = serde_json::from_slice(&serde_json::to_vec(&p).unwrap()).unwrap();
        let stream = stream_settings(&saved);
        assert!(saved.uses_xray());
        assert_eq!(stream["xhttpSettings"]["path"], "/a/b");
        assert_eq!(stream["xhttpSettings"]["mode"], "auto");
        assert_eq!(stream["realitySettings"]["fingerprint"], "firefox");
        assert_eq!(stream["realitySettings"]["shortId"], "1234");
    }

    #[test]
    fn tls_transports_and_vision() {
        for network in ["ws", "httpupgrade", "xhttp"] {
            let p = profile(&format!(
                "security=tls&type={network}&host=edge.example.com&path=%2Fstream&alpn=http%2F1.1"
            ))
            .unwrap();
            let stream = stream_settings(&p);
            let settings = &stream[format!("{network}Settings")];
            assert_eq!(settings["host"], "edge.example.com");
            assert_eq!(settings["path"], "/stream");
            assert_eq!(stream["tlsSettings"]["alpn"], json!(["http/1.1"]));
        }
        let p = profile("security=tls&type=grpc&serviceName=foo&authority=example.org&mode=multi")
            .unwrap();
        assert_eq!(
            stream_settings(&p)["grpcSettings"],
            json!({"serviceName":"foo","multiMode":true,"authority":"example.org"})
        );
        assert!(profile("security=tls&type=raw&flow=xtls-rprx-vision")
            .unwrap()
            .uses_xray());
        assert!(!profile("security=tls&type=tcp").unwrap().uses_xray());
        assert!(profile("type=ws&security=tls&flow=xtls-rprx-vision").is_err());
        assert!(profile("type=unknown").is_err());
    }

    #[test]
    fn flat_json_keeps_distinct_transports() {
        let base = json!({"protocol":"vless", "settings":{"address":"example.org","port":443,
            "id":"550e8400-e29b-41d4-a716-446655440000","encryption":"none"},
            "streamSettings":{"security":"tls","network":"ws","wsSettings":{"path":"/ws","headers":{"Host":"cdn.example.org"}}}});
        let mut other = base.clone();
        other["streamSettings"] =
            json!({"network":"grpc","security":"tls","grpcSettings":{"serviceName":"test"}});
        let profiles = parse_singbox_json(&json!({"outbounds":[base,other]}).to_string()).unwrap();
        assert_eq!(profiles.len(), 2);
        assert_eq!(
            stream_settings(&profiles[0])["wsSettings"]["host"],
            "cdn.example.org"
        );
        assert_eq!(
            stream_settings(&profiles[1])["grpcSettings"]["serviceName"],
            "test"
        );
    }
}
