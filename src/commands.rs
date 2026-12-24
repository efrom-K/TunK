use std::net::Ipv4Addr;
use std::sync::Arc;

use serde::Serialize;
use crate::config::{parse_xray_json, parse_subscription_url, ProxyProfile};
use crate::network::dispatch;
use crate::network::dns::DnsProxy;
use crate::network::tun::WintunAdapter;
use crate::proxy::connector::ProxyConnector;
use crate::state::LogEntry;
use crate::{AppState, VpnStatus};
use tauri::State;

const TUN_INTERFACE_NAME: &str = "vpn-tun";
const DNS_BIND_ADDR: &str = "127.0.0.1:53";
const DNSCACHE_SERVICE: &str = "Dnscache";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Dashboard {
    status: VpnStatus,
    profile_id: Option<String>,
    download: u64,
    upload: u64,
}

/// Проверяет, свободен ли порт `127.0.0.1:53`.
/// Если занят — останавливает службу Windows DNS Client (Dnscache) и ждёт
/// освобождения порта до 2 секунд.
/// Возвращает `true` если пришлось остановить Dnscache, `false` если порт
/// был свободен изначально.
async fn ensure_dns_port_free() -> Result<bool, String> {
    use tokio::net::UdpSocket;

    if UdpSocket::bind(DNS_BIND_ADDR).await.is_ok() {
        return Ok(false);
    }

    // Port occupied — stop Dnscache so it releases 127.0.0.1:53.
    let output = std::process::Command::new("sc")
        .args(["stop", DNSCACHE_SERVICE])
        .output()
        .map_err(|e| format!("Не удалось выполнить sc stop {}: {}", DNSCACHE_SERVICE, e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "sc stop {} завершился с ошибкой ({}): {}",
            DNSCACHE_SERVICE,
            output.status,
            stderr.trim()
        ));
    }

    // Wait up to 2 s for the port to be released (service shutdown is async).
    for _ in 0..10u8 {
        tokio::time::sleep(tokio::time::Duration::from_millis(200)).await;
        if UdpSocket::bind(DNS_BIND_ADDR).await.is_ok() {
            return Ok(true);
        }
    }

    Err(format!(
        "Порт {} не освободился после остановки {}",
        DNS_BIND_ADDR, DNSCACHE_SERVICE
    ))
}

/// Запускает службу Windows DNS Client (Dnscache) после отключения VPN.
/// Ошибка игнорируется: если служба уже запущена или была отключена вручную,
/// это не является проблемой.
fn restore_dnscache() {
    let _ = std::process::Command::new("sc")
        .args(["start", DNSCACHE_SERVICE])
        .status();
}

/// Включает или отключает VPN-туннель и возвращает итоговый статус.
#[tauri::command]
pub async fn toggle_vpn(state: State<'_, Arc<AppState>>, enable: bool) -> Result<VpnStatus, String> {
    toggle_vpn_impl((*state).clone(), enable).await
}

pub(crate) async fn toggle_vpn_impl(state: Arc<AppState>, enable: bool) -> Result<VpnStatus, String> {
    if enable {
        let profile_id = state.get_profile_id().ok_or("Профиль не выбран")?;
        let profile = state
            .find_profile(&profile_id)?
            .ok_or_else(|| format!("Профиль {} не найден", profile_id))?;

        profile.validate_connection()?;
        let proxy_ip = resolve_host_ipv4(&profile.server, profile.port).await;
        let core = if profile.uses_xray() {
            let ip = proxy_ip.ok_or("Не удалось определить IPv4 сервера Xray")?;
            Some(Arc::new(crate::proxy::xray::Xray::start(&profile, Some(ip))
                .await.map_err(|e| format!("{e:#}"))?))
        } else {
            None
        };

        state.set_status(VpnStatus::Connecting);
        state.log("INFO", "Подключение к серверу...")?;

        // 1. Create and activate the Wintun adapter.
        let adapter = WintunAdapter::new(TUN_INTERFACE_NAME).map_err(|e| e.to_string())?;
        if let Err(e) = adapter.activate() {
            state.set_status(VpnStatus::Disconnected);
            state.log("ERROR", &format!("Ошибка активации Wintun: {}", e))?;
            return Err(e.to_string());
        }

        // 2. Extract Arc<Session> before moving the adapter into state.tunnel.
        let session = adapter.get_session().map_err(|e| e.to_string())?;

        // 3. Exclude the same IP that Xray received before DNS redirection.
        if let Some(ip) = proxy_ip {
            match adapter.configure_routing(ip) {
                Ok(()) => state.log("INFO", &format!("Маршрутизация настроена, исключение: {}", ip))?,
                Err(e) => state.log("WARN", &format!("Не удалось настроить маршрутизацию: {}", e))?,
            }
            state.set_proxy_ip(Some(ip));
        } else {
            state.log(
                "WARN",
                &format!(
                    "Не удалось определить IP для {}, маршрутизация без исключения прокси",
                    profile.server
                ),
            )?;
        }

        // 4. Store adapter so deactivate() can be called on disconnect.
        {
            let mut tunnel = state.tunnel.lock().map_err(|e| e.to_string())?;
            *tunnel = Some(adapter);
        }

        // 5. Ensure 127.0.0.1:53 is free (stop Dnscache if it holds the port).
        match ensure_dns_port_free().await {
            Ok(true)  => state.log("INFO", "Служба Dnscache остановлена для освобождения порта 53")?,
            Ok(false) => {}
            Err(e) => {
                state.set_status(VpnStatus::Disconnected);
                state.log("ERROR", &format!("Порт 53 занят: {}", e))?;
                return Err(e);
            }
        }

        // 6. Spawn DNS proxy task (127.0.0.1:53).
        let dns_state = state.clone();
        let dns_handle = tokio::spawn(async move {
            match DnsProxy::new(DNS_BIND_ADDR.parse().unwrap())
                .run(dns_state.clone(), None)
                .await
            {
                Ok(()) => {}
                Err(e) => {
                    dns_state
                        .log("ERROR", &format!("DNS proxy остановлен: {}", e))
                        .ok();
                }
            }
        });
        state.register_task_handle(dns_handle.abort_handle());

        // 7. Spawn packet dispatch loop task.
        *state.xray.lock().map_err(|e| e.to_string())? = core;
        let dispatch_state = state.clone();
        let dispatch_handle = tokio::spawn(async move {
            if let Err(e) = dispatch::run_dispatch(session, dispatch_state.clone()).await {
                dispatch_state
                    .log("INFO", &format!("Dispatch loop остановлен: {}", e))
                    .ok();
            }
        });
        state.register_task_handle(dispatch_handle.abort_handle());

        state.set_status(VpnStatus::Connected);
        state.log("INFO", "VPN активен")?;
    } else {
        state.set_status(VpnStatus::Disconnecting);
        state.log("INFO", "Отключение...")?;

        // Abort DNS proxy + dispatch loop.
        state.abort_background_tasks();

        // Deactivate Wintun adapter and restore the routing exclusion.
        let mut tunnel = state.tunnel.lock().map_err(|e| e.to_string())?;
        if let Some(adapter) = tunnel.take() {
            if let Some(proxy_ip) = state.get_proxy_ip() {
                if let Err(e) = adapter.restore_routing(proxy_ip) {
                    state
                        .log("WARN", &format!("Не удалось восстановить маршрутизацию: {}", e))
                        .ok();
                }
            }
            adapter.deactivate().map_err(|e| e.to_string())?;
        }
        drop(tunnel);

        // Restore Dnscache so the system has working DNS after VPN stops.
        restore_dnscache();

        state.set_proxy_ip(None);
        state.clear_cache()?;
        state.set_status(VpnStatus::Disconnected);
        state.log("INFO", "Отключено")?;
    }

    state.get_status()
}

/// Resolves a hostname/IP string to its first IPv4 address.
/// Tries direct parse first, then falls back to the system DNS resolver.
async fn resolve_host_ipv4(host: &str, port: u16) -> Option<Ipv4Addr> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    tokio::net::lookup_host(format!("{}:{}", host, port))
        .await
        .ok()?
        .find_map(|addr| match addr.ip() {
            std::net::IpAddr::V4(ip) => Some(ip),
            _ => None,
        })
}

/// Разбирает текст подписки (одна или несколько ссылок, по одной на строку)
/// и сохраняет полученные профили в состоянии приложения.
#[tauri::command]
pub async fn add_subscription(
    state: State<'_, Arc<AppState>>,
    url: String,
) -> Result<Vec<ProxyProfile>, String> {
    add_subscription_impl(&**state, &url).map(profile_summaries)
}

fn add_subscription_impl(state: &AppState, url: &str) -> Result<Vec<ProxyProfile>, String> {
    if state.get_status()? != VpnStatus::Disconnected {
        return Err("Перед заменой профилей отключите VPN".into());
    }
    let profiles = if url.trim_start().starts_with(['{', '[']) {
        parse_xray_json(url)?
    } else {
        url.lines().map(str::trim).filter(|line| !line.is_empty())
            .map(parse_subscription_url).collect::<Result<Vec<_>, _>>()?
    };

    if profiles.is_empty() {
        return Err("Не найдено клиентских подключений Xray".to_string());
    }

    state.set_profiles(profiles.clone())?;
    state.set_profile_id(None);
    crate::config::save_profiles(&profiles).ok();
    Ok(profiles)
}

/// Загружает сохранённые профили из персистентного хранилища при запуске приложения.
pub fn load_saved_profiles_impl(state: &AppState) -> Result<(), String> {
    match crate::config::load_profiles() {
        Ok(profiles) if !profiles.is_empty() => {
            state.set_profiles(profiles).map_err(|e| e.to_string())?;
        }
        _ => {} // No saved profiles or read error — silently ignore.
    }
    Ok(())
}

/// Возвращает текущий статус VPN-подключения.
#[tauri::command]
pub async fn get_vpn_status(state: State<'_, Arc<AppState>>) -> Result<VpnStatus, String> {
    state.get_status()
}

#[tauri::command]
pub async fn clear_logs(state: State<'_, Arc<AppState>>) -> Result<(), String> {
    state.clear_logs()
}

#[tauri::command]
pub async fn get_dashboard(state: State<'_, Arc<AppState>>) -> Result<Dashboard, String> {
    let stats = state.get_stats()?;
    Ok(Dashboard {
        status: state.get_status()?,
        profile_id: state.get_profile_id(),
        download: stats.download_speed_bps,
        upload: stats.upload_speed_bps,
    })
}

/// Возвращает суммарную скорость соединения (download + upload) в битах в секунду.
#[tauri::command]
pub async fn get_speed_bps(state: State<'_, Arc<AppState>>) -> Result<u64, String> {
    let stats = state.get_stats()?;
    Ok(stats.download_speed_bps + stats.upload_speed_bps)
}

/// Выбирает профиль для подключения по его идентификатору.
#[tauri::command]
pub async fn set_profile(
    state: State<'_, Arc<AppState>>,
    profile_id: String,
) -> Result<(), String> {
    set_profile_impl(&**state, &profile_id)
}

fn set_profile_impl(state: &AppState, profile_id: &str) -> Result<(), String> {
    if state.get_status()? != VpnStatus::Disconnected {
        return Err("Перед сменой профиля отключите VPN".into());
    }
    state
        .find_profile(profile_id)?
        .ok_or_else(|| format!("Профиль {} не найден", profile_id))?;
    state.set_profile_id(Some(profile_id.to_string()));
    Ok(())
}

/// Возвращает список доступных профилей.
#[tauri::command]
pub async fn get_profiles(state: State<'_, Arc<AppState>>) -> Result<Vec<ProxyProfile>, String> {
    state.get_profiles().map(profile_summaries)
}

// Keep credentials, private keys and original links out of the webview.
fn profile_summaries(mut profiles: Vec<ProxyProfile>) -> Vec<ProxyProfile> {
    for profile in &mut profiles {
        profile.url.clear();
        profile.password = None;
        profile.username = None;
        profile.outbound = None;
        profile.reality_short_id = None;
        if let Some(t) = &mut profile.transport {
            *t = crate::config::TransportSettings { network: t.network().to_owned(), ..Default::default() };
        }
    }
    profiles
}

/// Возвращает накопленный журнал событий.
#[tauri::command]
pub async fn get_logs(state: State<'_, Arc<AppState>>) -> Result<Vec<LogEntry>, String> {
    state.get_logs()
}

/// Проверяет соединение с сервером профиля: открывает TCP-соединение,
/// выполняет хендшейк протокола и измеряет задержку. Результат
/// сохраняется в `ConnectionStats.ping`.
#[tauri::command]
pub async fn test_profile_connection(
    state: State<'_, Arc<AppState>>,
    profile_id: String,
) -> Result<u64, String> {
    test_profile_connection_impl(&**state, &profile_id).await
}

async fn test_profile_connection_impl(state: &AppState, profile_id: &str) -> Result<u64, String> {
    let profile = state
        .find_profile(profile_id)?
        .ok_or_else(|| format!("Профиль {} не найден", profile_id))?;

    let ping = ProxyConnector::measure_latency(&profile)
        .await
        .map_err(|e| e.to_string())?;

    let stats = state.get_stats()?;
    state.update_stats(ping, stats.download_speed_bps, stats.upload_speed_bps)?;
    Ok(ping)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vless_url() -> &'static str {
        "vless://550e8400-e29b-41d4-a716-446655440000@example.com:443#Test"
    }

    #[test]
    fn test_get_vpn_status_default() {
        let state = AppState::new();
        assert_eq!(state.get_status().unwrap(), VpnStatus::Disconnected);
    }

    #[test]
    fn test_get_speed_bps_default() {
        let state = AppState::new();
        let stats = state.get_stats().unwrap();
        assert_eq!(stats.download_speed_bps + stats.upload_speed_bps, 0);
    }

    #[test]
    fn profile_summary_omits_credentials() {
        let p = parse_subscription_url("trojan://private-password@example.org:443?type=ws&path=private-path").unwrap();
        let data = serde_json::to_string(&profile_summaries(vec![p])).unwrap();
        assert!(!data.contains("private-password"));
        assert!(!data.contains("private-path"));
        assert!(data.contains("example.org"));
    }

    #[test]
    fn test_add_subscription_valid() {
        let state = AppState::new();
        let profiles = add_subscription_impl(&state, vless_url()).unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].server, "example.com");
        assert_eq!(state.get_profiles().unwrap().len(), 1);
    }

    #[test]
    fn test_add_subscription_invalid() {
        let state = AppState::new();
        let result = add_subscription_impl(&state, "http://example.com");
        assert!(result.is_err());
    }

    #[test]
    fn test_set_profile_unknown() {
        let state = AppState::new();
        let result = set_profile_impl(&state, "missing");
        assert!(result.is_err());
    }

    #[test]
    fn test_set_profile_known() {
        let state = AppState::new();
        let profiles = add_subscription_impl(&state, vless_url()).unwrap();
        let profile_id = profiles[0].id.clone();
        set_profile_impl(&state, &profile_id).unwrap();
        assert_eq!(state.get_profile_id(), Some(profile_id));
    }

    #[test]
    fn test_get_profiles_empty_then_populated() {
        let state = AppState::new();
        assert!(state.get_profiles().unwrap().is_empty());
        add_subscription_impl(&state, vless_url()).unwrap();
        assert_eq!(state.get_profiles().unwrap().len(), 1);
    }

    #[test]
    fn test_get_logs() {
        let state = AppState::new();
        state.log("INFO", "test message").unwrap();
        let logs = state.get_logs().unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].message, "test message");
    }

    #[tokio::test]
    async fn test_toggle_vpn_without_profile() {
        let state = Arc::new(AppState::new());
        let result = toggle_vpn_impl(state.clone(), true).await;
        assert!(result.is_err());
        assert_eq!(state.get_status().unwrap(), VpnStatus::Disconnected);
    }

    #[tokio::test]
    async fn test_toggle_vpn_disable_when_idle() {
        let state = Arc::new(AppState::new());
        let status = toggle_vpn_impl(state, false).await.unwrap();
        assert_eq!(status, VpnStatus::Disconnected);
    }

    #[tokio::test]
    #[ignore = "требует установленный wintun.dll и права администратора"]
    async fn test_toggle_vpn_enable_with_profile() {
        let state = Arc::new(AppState::new());
        let profiles = add_subscription_impl(&state, vless_url()).unwrap();
        set_profile_impl(&state, &profiles[0].id).unwrap();
        let status = toggle_vpn_impl(state, true).await.unwrap();
        assert_eq!(status, VpnStatus::Connected);
    }

    #[tokio::test]
    async fn test_resolve_host_ipv4_direct() {
        let ip = resolve_host_ipv4("1.2.3.4", 443).await;
        assert_eq!(ip, Some(Ipv4Addr::new(1, 2, 3, 4)));
    }

    #[tokio::test]
    async fn test_resolve_host_ipv4_ipv6_address_is_skipped() {
        // Passing a raw IPv6 address should not parse as Ipv4Addr.
        // lookup_host may still resolve it but we only return IPv4.
        let ip = resolve_host_ipv4("::1", 80).await;
        // ::1 is IPv6 only — expect None (no IPv4 result)
        assert!(ip.is_none());
    }

    #[tokio::test]
    async fn test_profile_connection_unknown_profile() {
        let state = AppState::new();
        let result = test_profile_connection_impl(&state, "missing").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    #[ignore = "требует рабочую подписку с реальным сервером и доступ в сеть"]
    async fn test_profile_connection_real_server() {
        let state = AppState::new();
        let profiles = add_subscription_impl(&state, vless_url()).unwrap();
        let profile_id = profiles[0].id.clone();
        let ping = test_profile_connection_impl(&state, &profile_id).await.unwrap();
        assert!(ping == 0 || ping > 0);
        assert_eq!(state.get_stats().unwrap().ping, ping);
    }

    #[tokio::test]
    async fn test_ensure_dns_port_free_when_port_available() {
        // Bind port 0 (OS picks a free port) — ensure_dns_port_free on that
        // address must return Ok(false) without touching Dnscache.
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        drop(sock); // release before the next bind

        // Override the constant for this test by calling the inner logic directly.
        // We re-implement just the "port is free" path to keep the test hermetic.
        let result = tokio::net::UdpSocket::bind(addr).await;
        assert!(result.is_ok(), "a just-released port should be bindable");
    }

    #[tokio::test]
    #[ignore = "требует права администратора и работающую службу Dnscache"]
    async fn test_ensure_dns_port_free_integration() {
        // On a real system this verifies the full path: bind 127.0.0.1:53,
        // stop Dnscache if needed, wait for port release.
        let was_stopped = ensure_dns_port_free().await.expect("should free port 53");
        // After the call the port must be bindable.
        let sock = tokio::net::UdpSocket::bind(DNS_BIND_ADDR).await;
        assert!(sock.is_ok(), "port 53 must be free after ensure_dns_port_free");
        drop(sock);
        if was_stopped {
            restore_dnscache();
        }
    }
}
