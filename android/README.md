# TunK for Android · arm64 preview

A small native Android interface for a **per-app SOCKS5 proxy**. It does not change Android routes or intercept other apps. There is no account, analytics, profile database, WebView, or bundled geo database. One upstream Xray process starts with your session and stops with it.

## Connect

1. Install a locally built preview APK on an **arm64** device running Android 10 or later. This is debug-signed, not a Play Store release.
2. Open **TunK**. Paste your authorized server's standard VLESS UUID link. Tap **Start proxy**.
3. When **Local proxy ready** appears, tap **Copy local proxy URL**. Put the URL in an app that supports SOCKS5 authentication (and remote DNS when required). The URL contains a fresh session password and a random loopback port. If an app doesn't support proxies, this preview cannot route it.
4. Use the configured app. Ready means the local listener is accepting connections; the upstream TLS handshake happens on the first request. The status is not a WAN health check.
5. Tap **Stop proxy** in TunK or the ongoing notification, or dismiss the app from Recents. The copied URL expires. Enter the key again next session.

Device-wide VPN, TUN, UDP relay, subscription imports, always-on reconnection and release signing are **not implemented**. This client has no automatic clipboard reads; the optional copy button writes local session credentials, not your upstream key. The server link is not written to disk or logs.

### Supported links

`vless://<uuid>@<host>:443?type=tcp&security=tls&sni=<certificate-name>#label`

Android accepts ordinary TLS, `tcp`/`raw`, optional `encryption=none`, `headerType=none`, an optional SNI, and an empty flow. Unknown parameters, repeated query keys, and insecure or different transports are rejected rather than ignored. Android accepts the ordinary ALPN options `h2` and `http/1.1`, plus explicit `allowInsecure=false` or `0`; insecure values remain rejected. Unsupported security modes are reported without displaying the link or credentials. The app uses upstream certificate verification; it has no unverified TLS switch. A key for a different protocol/transport is not interchangeable. The synthetic example above is not a live service.

## Build locally

Requires macOS/Linux, JDK 17+ (tested with 21), Android SDK platform 35 + build-tools 36.0.0, bash, curl, zip and Python 3. No native compiler or Gradle download needed. SDK paths come from your environment.

```sh
export JAVA_HOME=/path/to/jdk
export ANDROID_HOME=/path/to/android-sdk
./android/build.sh
# android/build/TunK-arm64-debug.apk
```

The build retrieves the **official arm64 Android archive** from the pinned XTLS/Xray-core release v26.11.9 and verifies SHA-256 before extraction. It fails on mismatch. Supply an already downloaded identical archive with `XRAY_ANDROID_ZIP=/path/to/Xray-android-arm64-v8a.zip` for offline builds. Xray is extracted by the package installer into the app's read-only native library directory, not downloaded or executed from writable storage. Local signing keys and APKs are ignored by Git. Never publish the debug keystore.

## Verification

Run the following on a **disposable arm64 emulator only** with a full SDK (including adb), Python 3 and OpenSSL. The test runner refuses hardware serials and checks the emulator property. These commands reinstall TunK on that emulator, not on a connected phone.

```sh
export TUNK_TEST_EMULATOR=emulator-5564   # select your own disposable AVD
./android/tests/run.sh
python3 android/tests/idle_sample.py
```

Verified on an Android 16 (API 36), arm64, 2-vCPU / 2 GiB emulator on Apple silicon: APK signature, installation and startup, valid profile and unsupported/malformed imports, actual foreground service, password-authenticated loopback listener, rejection of an untrusted TLS certificate, and listener shutdown. The positive integration test launches the same packaged Xray and uses the app's generated profile with a **test-only CA**, sends distinct TCP sessions through authenticated SOCKS5 → VLESS/TLS → local echo, and compares returned payloads. Its server permits precisely the synthetic destination port; everything else is blocked. No external VPS or real client keys are needed. Nothing from this fixture enters the app APK. There is no assertion of physical-device battery life, mobile background behavior under OEM battery managers, or WAN throughput.

| Idle process | Median PSS | Median RSS |
| --- | ---: | ---: |
| TunK activity + foreground service | 32,127 KiB | 126,064 KiB |
| Official Xray arm64 worker | 17,831 KiB | 20,536 KiB |

These are three sequential Android `dumpsys meminfo` samples per process from a real UI-started idle session with no traffic on the emulator. Sum of median PSS: roughly **48.8 MiB**. RSS includes shared pages and should not be added across the two processes. This is not a phone benchmark or a throughput claim.

TunK source is MIT. The unmodified upstream executable has a separate license; see [third-party notices](THIRD-PARTY-NOTICES.txt) and the license texts embedded in the APK. For a public mobile release, review the signing/distribution process, third-party notices and foreground-service store requirements first.
