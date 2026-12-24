<h1 align="center">
  <img src="src/icons/128x128.png" width="72" alt="TunK icon"><br>
  TunK
</h1>
<p align="center"><strong>Local proxy for desktop and Android · Windows VPN preview</strong></p>
<p align="center">Use a local VLESS/TLS proxy for individual apps or explore the Windows client with Xray profiles.</p>

<p align="center">
  <a href="#platforms"><img src="https://img.shields.io/badge/Targets-Windows%20%7C%20macOS%20%7C%20Android%20%7C%20iOS-263C50?style=flat-square" alt="Target platforms"></a>
  <a href="#desktop-quick-start"><img src="https://img.shields.io/badge/Protocol-VLESS%20over%20TLS-13756A?style=flat-square" alt="VLESS over TLS"></a>
  <a href="#performance"><img src="https://img.shields.io/badge/Performance-Benchmarks-296586?style=flat-square" alt="Performance benchmarks"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-16634B?style=flat-square" alt="MIT"></a>
</p>

<p align="center"><a href="#platforms">Platforms</a> · <a href="#desktop-quick-start">Desktop CLI</a> · <a href="#windows-vpn-preview">Windows VPN</a> · <a href="#android-preview">Android</a> · <a href="#performance">Performance</a> · <a href="#development">Development</a></p>

## Why TunK

- **Small footprint.** The desktop CLI runs a small controller and an upstream Xray process. It does not need a driver or administrator rights in local-proxy mode. See the measurements below for the actual footprint.
- **Simple interaction.** Paste one profile, start the proxy, and point a SOCKS-capable app to the loopback address. Stop the proxy from the same session.
- **Clear boundaries.** The CLI does not redirect an app unless you configure that app to use its proxy. It is not a system-wide VPN, does not change Windows DNS or default routes in this mode, and requires a valid TLS certificate.

## Platforms

| Platform | Entry point | What was verified |
| --- | --- | --- |
| **macOS** | Desktop command; masked link input | Apple M2: real TCP/TLS relay, outage and recovery, rejection of invalid UUID and wrong certificate name. |
| **Windows CLI** | Same desktop command; PowerShell-compatible | [Windows CI](https://github.com/efrom-K/TunK/actions/runs/50817840290): same real relay and recovery fixture passed. No physical Windows PC tested. |
| **Windows VPN** | [Tauri client](docs/windows.md) | React build and Windows x64 Rust cross-check. Live Wintun routing still needs testing on Windows. |
| **Android** | Native arm64 preview APK | Android 16 emulator: real relay on an isolated test endpoint, credential and certificate rejection, and stop cleanup. |
| **iOS** | Apple Swift profile module; tunnel app in development | Six profile-import tests passed on M2. No iPhone app or IPA yet. |

## Windows VPN preview

Try the Russian-language dashboard on any development machine with Node.js. The browser demo simulates eight locations, connection status, latency and traffic. It uses no VPN credentials and leaves system networking unchanged.

```bash
npm ci
npm run dev -- --host 127.0.0.1
```

Open the local URL printed by Vite. Choose a server to change the illustrated location. While connected, one click disconnects the old profile and reconnects with the new one. There is no confirmation dialog.

**The native Windows app changes routes and DNS.** It supports VLESS/REALITY, Vision, XHTTP and additional Xray profiles. See [Windows setup, supported profiles and limits](docs/windows.md) before connecting. The CLI and mobile previews have separate compatibility limits.

## Desktop quick start

1. Install Node.js and obtain the tested [Xray-core 26.11.9 release](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9) for your OS and CPU. Verify the archive using the publisher's release checksum. The CLI requires a separately installed executable.
2. Run the command from the TunK checkout. Point it at the extracted executable:

```bash
npm run connect -- --core /absolute/path/to/xray --prompt
```

```powershell
npm run connect -- --core 'C:\Tools\Xray\xray.exe' --prompt
```

3. Paste your authorized VLESS link into the private prompt. Do not pass it on the command line, commit it, or paste it into a GitHub issue. Remove `--prompt` for terminal input when a graphical prompt is unavailable.
4. Configure the app you want to test to use **SOCKS5 at `127.0.0.1:10808`**. For name resolution through the proxy, use the app's remote DNS option where supported. Stop the desktop session with **Enter** or **Ctrl+C**.

For an authorized VPS in Germany, the country is not a client setting. What matters is that the server matches your profile: its host and port are reachable, the UUID is authorized, and its certificate matches the expected TLS server name. A listening local SOCKS port alone does not prove that the VPS accepts the profile; verify traffic from your app.

### Link compatibility

The desktop CLI accepts standard **VLESS over TCP with TLS** and certificate validation. It does not silently fall back to plaintext or accept unsupported transports. Ports and optional TLS server names must match the server configuration. The client cannot restore an already broken TCP session; after the server returns, apps make new connections through the same local proxy.

### Troubleshooting

| What you see | Check |
| --- | --- |
| Link rejected | Check the profile type, UUID, port, and TLS options with the server administrator. Do not remove certificate checks. |
| Local port already used | Choose another free loopback port with `--port` and update the app's proxy setting to match. |
| Local proxy starts but traffic fails | Check the selected application proxy, the server's certificate/name, and whether your UUID is still authorized. |
| Traffic returns only in a new connection | Retry from the application after the server is available. Interrupted streams are not resumable. |

## Android preview

The native APK targets **Android 10+ (arm64)**. It starts a foreground service and an authenticated loopback SOCKS5 listener; there is no WebView framework and it does not request the system VPN permission. Android 16/API 36 was tested in an arm64 emulator, not on a physical handset.

1. Open TunK and paste a standard VLESS/TCP/TLS link into the masked field. Android preview accepts a narrower profile: omit optional ALPN and explicit verification flags. Certificate verification is always required.
2. Tap **Start proxy**, then **Copy local proxy URL** into a SOCKS5-capable app that supports username/password. Each session has a new local port and password. **Local proxy ready** confirms the listener, not a connection to the VPS.
3. Stop from the app or the foreground notification. TunK does not persist the server key. The local URL expires when the session stops.

To build a development APK, set `ANDROID_HOME` (SDK platform 35 and build-tools 36.0.0) and `JAVA_HOME` (JDK 17+), then run:

```bash
bash android/build.sh
```

The script verifies the [official Xray 26.11.9 release](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9) before bundling it and outputs `android/build/TunK-arm64-debug.apk`. This is a debug-signed preview, not a Play Store release. The [emulator-only test](android/tests/run.sh) refuses physical devices and uses synthetic profiles. The tests use an isolated CA only in the positive fixture; the ordinary app rejects untrusted certificates.

## Performance

**Mac M2, macOS 27.3, Xray 26.11.9, local test only.** Twelve interleaved 256 KiB downloads used a fresh curl process and TCP connection each. The TLS relay added **4.73 ms** to the observed median in this fixture; the proxy case includes an extra test HTTP adapter.

| Check | Result |
| --- | ---: |
| Direct HTTP, median | 15.28 ms |
| HTTP via SOCKS5 + VLESS/TLS, median | 20.01 ms |
| TunK Node controller, process RSS snapshot | 39.2 MiB |
| Xray client, process RSS snapshot | 28.4 MiB |

These are local medians and a single post-transfer resident-memory snapshot, not Internet speed, peak memory, or a battery benchmark. No public or production DE VPS was probed. Performance on a German VPS will depend on its network and server.

### Android idle memory

Android 16 arm64 emulator, ordinary app with the listener running, no upstream connections or traffic; median of three process observations. The app/service used **31.4 MiB PSS** and Xray **17.4 MiB PSS**, for about **48.8 MiB combined PSS**. PSS apportions shared pages and is not directly comparable to the macOS RSS rows. No real-device memory or battery claim is made.

## Development

```bash
npm ci
npm run build
```

The commands above build the React interface; the desktop relay test uses a real Xray binary and a local test endpoint. Use `npm test` for the controller checks. With Node, curl, OpenSSL and the verified Xray 26.11.9 binary used in CI available, set `XRAY_BIN` to its absolute path and run `npm run test:relay`. The relay test uses synthetic loopback traffic, never a live VPS or real profile.

- Desktop connection path: [scripts/connect.mjs](scripts/connect.mjs).
- React dashboard: [public/src](public/src/).
- Windows Rust/Tauri backend: [src](src/). Native development has additional [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) and is separate from the desktop relay mode.
- Apple profile foundation: [apple](apple/), run `swift test --package-path apple --disable-xctest` on macOS. A device IPA needs full Xcode with the iPhoneOS SDK, a signed app and packet-tunnel extension, and the [Network Extension entitlement](https://developer.apple.com/documentation/networkextension/nepackettunnelprovider). The Swift package alone is not an iOS VPN or an installable IPA.

## License

TunK source is [MIT](LICENSE). The Windows preview bundles [Xray-core v26.12.22](https://github.com/XTLS/Xray-core/tree/v26.12.22) under [MPL-2.0](https://github.com/XTLS/Xray-core/blob/v26.12.22/LICENSE). The separately obtained desktop runtime and bundled Android [Xray-core v26.11.9 source](https://github.com/XTLS/Xray-core/tree/v26.11.9) are governed by [MPL-2.0](https://github.com/XTLS/Xray-core/blob/v26.11.9/LICENSE) and their own notices. The APK includes the third-party notices. Dependency and platform-tool licenses are unchanged. Report reproducible issues via [GitHub Issues](https://github.com/efrom-K/TunK/issues) without including credentials.
