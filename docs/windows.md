# TunK for Windows x64

The native preview runs the [React dashboard](../public/src/App.tsx) in Tauri. It needs administrator privileges for Wintun, routes and DNS. Live routing and recovery still need verification on a Windows machine. For a per-app proxy, use the [desktop CLI](../README.md#desktop-quick-start).

## Using the dashboard

1. Open **Серверы → Импорт** while disconnected. Import replaces saved profiles. Keep a separate copy of the original links.
2. Use search, favorites or sorting to find a server. Select a row, then choose **Подключить**. Selecting a server while disconnected only changes the selection.
3. While connected, selecting another server immediately starts a switch. **Traffic may leave the tunnel during the gap.** The app disconnects first, selects the new profile and reconnects. Further selections are disabled during the operation. If reconnection fails, check the status and **Журнал** before retrying.
4. **Проверить задержку** measures connection setup to `www.gstatic.com:443` through the selected profiles. Xray profiles also verify the destination TLS certificate. This sends test traffic without changing system routes.
5. Choose **Отключить** to end the session. Closing the window hides the app in the system tray.

**Обзор** shows the session timer, traffic chart and selected location. The eight bundled illustrations cover Japan, the Netherlands, Germany, Finland, the US, Singapore, the UK and France. The client matches profile metadata locally and uses a seascape for other locations. The artwork does not verify physical server location. Transitions respect reduced-motion settings.

## Client profiles

Paste one connection link per line, one Xray outbound object, an array, or an Xray
configuration with `outbounds`. Each server/account becomes a separate profile.
Use Xray JSON for advanced options, including XHTTP extra settings, native multiplex,
TLS certificate pins, transport masks and XDrive. The parser accepts both flat
settings and older `vnext` / `servers` arrays. Import replaces the profile list.

| Client protocol | Link formats in addition to JSON |
| --- | --- |
| VLESS | `vless://`, including REALITY and Vision |
| VMess | `vmess://` with base64-encoded JSON |
| Trojan | `trojan://`, TLS by default |
| Shadowsocks | `ss://` with SIP002 or legacy base64 credentials |
| HTTP CONNECT | `http://`, `https://` with explicit server port |
| SOCKS5 | `socks://`, `socks5://` |
| WireGuard | `wireguard://`, `wg://` with address and publickey |
| Hysteria 2 | `hysteria2://`, `hy2://` |
| MASQUE | `masque://user:pass@host:port` |

The [pinned Xray transport registry](https://github.com/XTLS/Xray-core/blob/v26.12.22/infra/conf/transport_internet.go)
supports TCP/RAW, XHTTP, mKCP, gRPC, WebSocket, HTTPUpgrade, Hysteria, MASQUE and
XDrive. Combinations depend on the protocol. REALITY accepts TCP/RAW, XHTTP and
gRPC. Use `sni`, the server public key `pbk`, optional hex `sid` and `fp`.
Vision uses `flow=xtls-rprx-vision` with TCP and TLS or REALITY.
MASQUE requires its matching outbound. XDrive requires encrypted VLESS and
`xdriveSettings`. Standalone legacy HTTP/2 and QUIC transport names are removed
from this core version.

### Scope and credentials

- TunK owns DNS, Wintun and routing. Import selects server connections only.
  It ignores global settings, inbounds and utility outbounds such as direct,
  block, DNS and loopback. Proxy chains and local file integrations are disabled.
- The VPN currently relays IPv4 TCP flows. Xray can use UDP to reach a server.
  WireGuard uses one peer per profile and the userspace network stack.
- Use trusted profiles. The local profiles file contains credentials in plaintext.
  The UI receives profile summaries. The Xray configuration is sent via stdin.
- Hiding addresses in settings only affects the server list. Keep profile files and private links out of screenshots, logs and issues.

## Build and check

Install the [Windows Tauri prerequisites](https://v2.tauri.app/start/prerequisites/), Rust stable for x64 MSVC, Cargo Tauri CLI v2, Node.js 22, curl and tar. Run from the repository root in PowerShell.

```powershell
npm ci
npm run build
node scripts/prepare-xray.mjs
cargo check --manifest-path src/Cargo.toml --tests --locked
cargo test --manifest-path src/Cargo.toml --lib --locked
```

For native development run `cargo tauri dev`. For packaging run `cargo tauri build`. The [Windows hooks](../src/tauri.windows.conf.json) run [prepare-xray.mjs](../scripts/prepare-xray.mjs) automatically. It checks SHA-256 for both the release archive and executable. For a direct MinGW build pass `x86_64-pc-windows-gnu` to the script.

Place the x64 [Wintun](https://www.wintun.net/) DLL beside `vpn-client.exe` before using the tunnel. The bundle configuration does not include `wintun.dll`. Ensure `xray.exe` is beside the app for Xray profiles. Basic VLESS over TCP or TLS can use the native connector. Advanced profiles use a session-scoped Xray process with authenticated loopback SOCKS.

The [browser demo](../README.md#windows-vpn-preview) and CLI relay tests do not exercise Wintun. On Windows, verify DNS and route restoration after disconnect, a failed switch and tray exit in an isolated environment.
