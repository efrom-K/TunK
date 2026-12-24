<h1 align="center">
  <img src="src/icons/128x128.png" width="72" alt="TunK icon"><br>
  TunK
</h1>
<p align="center"><strong>One link. One local proxy. No system-wide changes.</strong></p>
<p align="center">A small VLESS/TLS client for an authorized server, with a deliberately simple connection flow.</p>

<p align="center">
  <a href="#platforms"><img src="https://img.shields.io/badge/Targets-Windows%20%7C%20macOS%20%7C%20Android%20%7C%20iOS-263C50?style=flat-square" alt="Target platforms"></a>
  <a href="#desktop-quick-start"><img src="https://img.shields.io/badge/Protocol-VLESS%20over%20TLS-13756A?style=flat-square" alt="VLESS over TLS"></a>
  <a href="#performance"><img src="https://img.shields.io/badge/Performance-Benchmarks-296586?style=flat-square" alt="Performance benchmarks"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-16634B?style=flat-square" alt="MIT"></a>
</p>

<p align="center"><a href="#platforms">Platforms</a> · <a href="#desktop-quick-start">Desktop</a> · <a href="#android-preview">Android</a> · <a href="#performance">Performance</a> · <a href="#development">Development</a></p>

## Why TunK

- **Small footprint.** The desktop client runs a small controller and an upstream Xray process. It does not need a driver or administrator rights in local-proxy mode. See the measurements below for the actual footprint.
- **Simple interaction.** Paste one profile, start the proxy, and point a SOCKS-capable app to the loopback address. Stop the proxy from the same session.
- **Clear boundaries.** TunK does not redirect an app unless you configure that app to use its proxy. It is not a system-wide VPN, does not change Windows DNS or default routes in this mode, and requires a valid TLS certificate.

## Platforms

| Platform | Entry point | What was verified |
| --- | --- | --- |
| **macOS** | Desktop command; masked link input | Apple M2: real TCP/TLS relay, outage and recovery, rejection of invalid UUID and wrong certificate name. |
| **Windows** | Same desktop command; PowerShell-compatible | [Windows CI](https://github.com/efrom-K/TunK/actions/runs/50817840290): same real relay and recovery fixture passed. Physical Windows 11/x64 desktop checkpoint also passed (see below). |
| **Android** | Native arm64 preview APK | Android 16 emulator: real relay on an isolated test endpoint, credential and certificate rejection, and stop cleanup. |
| **iOS** | Apple Swift profile module and offline review view; tunnel app in development | Profile import and private review-state tests on macOS. No iPhone app or IPA yet. |

The repository also contains an older [Tauri/React desktop interface](public/src/App.tsx) and [Windows TUN experiments](src/network/). They are not the supported connection path described here. A successful React build is not proof of working system-wide tunneling.

## Desktop quick start

1. Install Node.js and obtain the official [Xray-core release](https://github.com/XTLS/Xray-core/releases) for your OS and CPU. Verify the archive using the publisher's release checksum. TunK does not auto-download or bundle the executable.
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

The supported desktop path accepts standard **VLESS over TCP with TLS** and certificate validation. It does not silently fall back to plaintext or accept unsupported transports. Ports and optional TLS server names must match the server configuration. The client cannot restore an already broken TCP session; after the server returns, apps make new connections through the same local proxy.

### Offline profile check and compatibility

To check the format before connecting on macOS or Windows, run `npm run connect -- --check-profile` (add `--prompt` for the masked dialog). This does not need Xray and makes no connection. It prints only a status; the imported link is not echoed. Android shows a reason beside the masked field, and the Apple review view checks locally without starting a tunnel.

| Profile form | Desktop | Android | Apple import |
| --- | --- | --- | --- |
| Standard TCP / raw alias + verified TLS | Accepted | Accepted | Accepted |
| Hostname, explicit port, IPv6 with certificate name | Accepted | Accepted | Accepted |
| Omitted port (443), optional path `/`, percent-escaped display label | Accepted | Accepted | Accepted |
| Ordinary TLS ALPN `h2`, `http/1.1`; explicit `allowInsecure=0` or `false` | Accepted | Accepted | Accepted |
| Unsupported security mode, transport or non-standard option | Rejected | Rejected | Rejected |
| Duplicate or malformed options, empty explicit password or port, unsafe TLS flags | Rejected | Rejected | Rejected |

A successful import only confirms compatible syntax and options, not a successful TLS handshake or server authorization. Other security modes are deliberately not implemented. They are reported as unsupported without echoing any credential or silently weakening certificate checks. The legacy Tauri/TUN code remains outside this supported path.

### Troubleshooting

| What you see | Check |
| --- | --- |
| Link rejected | Check the profile type, UUID, port, and TLS options with the server administrator. Do not remove certificate checks. |
| Local port already used | Choose another free loopback port with `--port` and update the app's proxy setting to match. |
| Local proxy starts but traffic fails | Check the selected application proxy, the server's certificate/name, and whether your UUID is still authorized. |
| Traffic returns only in a new connection | Retry from the application after the server is available. Interrupted streams are not resumable. |

### Portable desktop package

Run `npm run package:desktop` or `node scripts/package-desktop.mjs`. It creates a new folder under `build/desktop-cli-*` containing exactly `connect.mjs`, a short README and the MIT license. It does not install dependencies, copy private profiles, bundle Xray, or configure the host. Run `node connect.mjs --check-profile` from that folder for offline validation; use the independently obtained, verified Xray runtime only for the supported authorized standard TLS connection mode. This is a portable script package, not an EXE/MSI, DMG, signed GUI app, system VPN or installer. Windows GUI packaging and signing have not been verified.

## Android preview

The native APK targets **Android 10+ (arm64)**. It starts a foreground service and an authenticated loopback SOCKS5 listener; there is no WebView framework and it does not request the system VPN permission. Android 16/API 36 was tested in an arm64 emulator, not on a physical handset.

1. Open TunK and paste a standard VLESS/TCP/TLS link into the masked field. Android preview accepts the standard certificate-verified TLS options in the compatibility table below. Certificate verification is always required.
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

### 24 December 2026 verification checkpoint

Fresh offline regression on Apple M2, using the existing SHA-256 verified Xray 26.11.9 fixture runtime and exclusively synthetic loopback endpoints:

| Verification | Result |
| --- | --- |
| Desktop profile/controller checks | 23/23 passed |
| Desktop real TLS loopback | Exact 256 KiB payload; outage fails closed; new connections recover; wrong UUID, wrong TLS hostname rejected; malformed input not echoed; stop releases port |
| Desktop p50, direct / via relay | 7.53 / 10.97 ms, 12 paired samples; +3.44 ms fixture overhead |
| Desktop post-transfer RSS | 42.8 MiB launcher + 32.3 MiB core (one snapshot) |
| React production build | Passed (legacy UI, not a tunnel test) |
| Android preview | Fresh signed debug APK built; signature verified; fresh Android 16 arm64 emulator foreground-session checks passed; 10/10 independent loopback TCP echo sessions |
| Android idle PSS | 24.67 MiB app + service, 16.87 MiB core; 41.55 MiB combined (median of 3 samples, rounding) |
| Apple profile and review logic | 10/10 passed; SwiftUI library built on macOS |

Desktop transfer figures and Android PSS are different kinds of measurements; do not compare them as a speed or memory ranking. The Android service rejected an untrusted test CA and a wrong local password. The separately launched positive fixture used the app-generated configuration with a test-only trust anchor. No certificate bypass was used. No host routing, DNS, system proxy, VPN, network extension, or physical-device settings were changed. The disposable emulator was stopped after testing.

Desktop and Apple profile import now reject ambiguous links containing an explicitly empty port or password. Apple also rejects percent-encoded UUIDs, matching strict desktop/Android import. The default port remains 443 when omitted normally.

The legacy React build passed; `npm audit --omit=dev` reported zero production dependency advisories at this checkpoint, while the full install reported eight development-dependency advisories. This is a separate maintenance issue, not a claim that the project is vulnerability-free. No forced dependency upgrades were applied. iOS app/IPA, physical Android tests, legacy TUN mode and real DE VPS connectivity remain unverified at this checkpoint.

### Physical Windows 11 checkpoint

On 24 December 2026 a physical Intel Core i5-11400F (6 cores / 12 threads), 16 GiB RAM Windows 11 x64 desktop was tested with portable Node.js 22.24.0, npm 10.9.9 and Xray 26.11.9. The source and runtime archives were SHA-256 verified before and after transfer. No driver, global installation, system proxy, VPN, routing, DNS or firewall change was performed.

| Verification | Result |
| --- | --- |
| Desktop profile/controller checks | 23/23 passed |
| Loopback VLESS/TLS, two runs | All six scenarios passed; direct repeat exit 0 |
| Second run, direct / via relay p50 | 13.90 / 18.60 ms (12 paired 256 KiB local transfers, +4.70 ms fixture overhead) |
| First run, direct / via relay p50 | 14.01 / 19.50 ms (same fixture, sampled process tree) |
| First run peak observed working set | Child Node 43.5 MiB, Xray 28.9 MiB (max per process, not simultaneous combined memory) |
| First run last observed CPU time | Child Node ≤0.094 s, Xray ≤0.078 s per process (sampled cumulative time, not utilization or total CPU) |
| Legacy React build | npm ci and npm run build both exit 0; Vite 572 ms |

Windows tests use the desktop CLI entry point and synthetic loopback TLS credentials. They do not prove a system-wide tunnel, GUI dialog, real German VPS connection or Internet throughput. The Windows benchmark is not directly comparable to the macOS benchmark: hardware, operating system, process launch behavior, and sampling differed. The temporary portable tools were isolated from the installed system.

### Import parity checkpoint (24 December 2026)

- Desktop: 39/39 local controller/import tests, including private offline CLI checks; repeat real TLS loopback fixture passed (7.39 / 11.03 ms direct / relay p50 for twelve interleaved 256 KiB requests).
- Apple: 13/13 tests on macOS, including six common standard profile forms, six malformed/unsafe forms and three unsupported security modes; offline SwiftUI review only.
- Android: signed debug APK build and a fresh disposable Android 16 arm64 emulator passed the same six/six/three import cases plus the existing service and certificate checks and 10 local TLS echo sessions. The emulator was stopped afterwards.

The expanded Android ALPN and explicit safe verification flag compatibility was tested at profile/configuration level. The actual relay fixture used the ordinary TLS defaults; no arbitrary remote server, unsupported security mode, system tunnel, or physical Android device was tested. The previous Windows checkpoint tested the earlier 23-case version, not this new 39-case version on physical hardware.

### Final portable desktop checkpoint (24 December 2026)

| Check | macOS Apple M2 | Physical Windows 11 / i5-11400F |
| --- | --- | --- |
| Desktop controller tests | 41/41 | 41/41 |
| Portable package (3 files, source byte-identical) | Offline invocation passed | Offline invocation passed |
| Local real TLS relay fixture | All six scenarios passed | All six scenarios passed |
| Local p50 direct / relay (12 paired 256 KiB transfers) | 6.74 / 10.54 ms | 13.76 / 18.12 ms |
| Legacy React build | Passed | Passed |

The recent occupied-port and missing-core tests confirm ordinary startup failures do not expose the synthetic credential. Apple SwiftUI library build and 13/13 tests passed; the Android signed debug APK build passed and the immediately preceding Android 16 disposable-emulator regression passed unchanged mobile code (including all cross-platform parity checks and ten echo sessions). Windows portable fixtures were removed after confirming the test processes exited. These are local compatibility and correctness results, not Internet speed claims. No system-wide VPN, native GUI installer, iOS IPA, physical Android handset or live DE VPS is certified by this checkpoint. The legacy development-dependency advisory caveat remains.

## Development

```bash
npm ci
npm run build
```

The commands above build the React interface; the desktop relay test uses a real Xray binary and a local test endpoint. Use `npm test` for the controller checks. With Node, curl, OpenSSL and an official verified Xray binary available, set `XRAY_BIN` to its absolute path and run `npm run test:relay`. The relay test uses synthetic loopback traffic, never a live VPS or real profile.

- Desktop connection path: [scripts/connect.mjs](scripts/connect.mjs).
- Existing React interface: [public/src](public/src/).
- Existing Rust/Tauri backend: [src](src/). Native development has additional [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) and is separate from the desktop relay mode.
- Apple profile foundation: [apple](apple/), run `swift test --package-path apple --disable-xctest` on macOS. A device IPA needs full Xcode with the iPhoneOS SDK, a signed app and packet-tunnel extension, and the [Network Extension entitlement](https://developer.apple.com/documentation/networkextension/nepackettunnelprovider). The Swift package alone is not an iOS VPN or an installable IPA.

### Apple offline review

`TunKPreview` provides a native SwiftUI review view with masked input, explicit format validation, and a clear action. The input is cleared after checking; results do not echo the host, UUID, label, or link. A valid result means only that the format was accepted. This library does not request permissions, connect to a server, install a network extension, or change DNS, routes, or the system proxy. Use `swift build --package-path apple` and `swift test --package-path apple --disable-xctest` on macOS to validate the package. iOS UI execution and IPA generation remain unverified.

## License

TunK source is [MIT](LICENSE). The separately obtained desktop runtime and bundled Android [Xray-core v26.11.9 source](https://github.com/XTLS/Xray-core/tree/v26.11.9) are governed by [MPL-2.0](https://github.com/XTLS/Xray-core/blob/v26.11.9/LICENSE) and their own notices. The APK includes the third-party notices. Dependency and platform-tool licenses are unchanged. Report reproducible issues via [GitHub Issues](https://github.com/efrom-K/TunK/issues) without including credentials.
