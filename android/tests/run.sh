#!/usr/bin/env bash
# Explicitly emulator-only; never selects an attached phone.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${ANDROID_HOME:?}" "${JAVA_HOME:?}" "${TUNK_TEST_EMULATOR:?Set TUNK_TEST_EMULATOR to a disposable local emulator serial.}"
[[ "$TUNK_TEST_EMULATOR" =~ ^emulator-[0-9]+$ ]] || { echo "Refusing a non-emulator target" >&2; exit 1; }
adb=("$ANDROID_HOME/platform-tools/adb" -s "$TUNK_TEST_EMULATOR")
[[ "$("${adb[@]}" shell getprop ro.kernel.qemu | tr -d '\r')" == 1 ]] || { echo "Not an emulator" >&2; exit 1; }
export PATH="$JAVA_HOME/bin:$PATH"; bt="$ANDROID_HOME/build-tools/${BUILD_TOOLS:-36.0.0}"; plat="$ANDROID_HOME/platforms/android-35/android.jar"; w="$(pwd)/build"; t="$(mktemp -d "$w/test.XXXXXX")"; trap 'rm -rf "$t"' EXIT
mkdir -p "$t/assets" "$t/classes" "$t/dex"
cat >"$t/cert.cnf" <<'CONF'
[req]
distinguished_name=dn
x509_extensions=ext
prompt=no
[dn]
CN=localhost
[ext]
basicConstraints=critical,CA:TRUE
keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign
subjectAltName=DNS:localhost
extendedKeyUsage=serverAuth
CONF
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -config "$t/cert.cnf" -keyout "$t/assets/key.pem" -out "$t/assets/cert.pem" 2>/dev/null
javac --release 11 -cp "$plat:$w/app.jar" -d "$t/classes" tests/src/app/tunk/mobile/Checks.java
(cd "$t/classes" && jar cf "$t/tests.jar" .)
"$bt/d8" --min-api 29 --lib "$plat" --classpath "$w/app.jar" --output "$t/dex" "$t/tests.jar"
"$bt/aapt2" link -I "$plat" --manifest tests/AndroidManifest.xml -A "$t/assets" -o "$t/tests.apk"
(cd "$t/dex" && zip -q "$t/tests.apk" classes.dex)
"$bt/zipalign" -f 4 "$t/tests.apk" "$t/aligned.apk"; "$bt/apksigner" sign --ks "$w/debug.keystore" --ks-pass pass:android --out "$t/signed.apk" "$t/aligned.apk"
"${adb[@]}" install -r -g "$w/TunK-arm64-debug.apk" >/dev/null
"${adb[@]}" install -r "$t/signed.apk" >/dev/null
"${adb[@]}" shell am instrument -w app.tunk.mobile.tests/app.tunk.mobile.Checks | tee "$t/result"
grep -q 'INSTRUMENTATION_CODE: -1' "$t/result" && ! grep -q 'INSTRUMENTATION_RESULT: failure' "$t/result"
