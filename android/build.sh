#!/usr/bin/env bash
# Dependency-light local Android preview build. No Gradle/JCenter/JitPack.
set -euo pipefail
cd "$(dirname "$0")"
: "${ANDROID_HOME:?Set ANDROID_HOME to an Android SDK with platform 35 and build-tools 36.0.0}"
: "${JAVA_HOME:?Set JAVA_HOME to JDK 17+}"
export PATH="$JAVA_HOME/bin:$PATH"
bt="$ANDROID_HOME/build-tools/${BUILD_TOOLS:-36.0.0}"; plat="$ANDROID_HOME/platforms/android-35/android.jar"
w="$(pwd)/build"; mkdir -p "$w"; rm -rf "$w/classes" "$w/payload"; mkdir -p "$w/classes" "$w/payload/lib/arm64-v8a" "$w/assets"
archive="${XRAY_ANDROID_ZIP:-$w/Xray-android-arm64-v8a.zip}"
if ! test -f "$archive"; then curl --fail --location --proto '=https' --proto-redir '=https' --output "$archive" 'https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-android-arm64-v8a.zip'; fi
python3 - "$archive" "$w" <<'PY'
import hashlib,sys,zipfile,pathlib
z,w=pathlib.Path(sys.argv[1]),pathlib.Path(sys.argv[2])
if hashlib.sha256(z.read_bytes()).hexdigest()!="edcefc25b9b3195b11e18624c8269a969d6aabc39c6298a9a5ab29de15d46f3b":sys.exit("Refusing unverified Xray archive")
with zipfile.ZipFile(z) as f:
 (w/"payload/lib/arm64-v8a/libxray.so").write_bytes(f.read("xray"));(w/"assets/LICENSE-Xray-core").write_bytes(f.read("LICENSE"))
PY
cp ../LICENSE "$w/assets/LICENSE-TunK"
cp THIRD-PARTY-NOTICES.txt "$w/assets/THIRD-PARTY-NOTICES.txt"
javac --release 11 -cp "$plat" -d "$w/classes" src/app/tunk/mobile/*.java
(cd "$w/classes" && jar cf "$w/app.jar" .)
"$bt/d8" --min-api 29 --lib "$plat" --output "$w/payload" "$w/app.jar"
"$bt/aapt2" link -I "$plat" --manifest AndroidManifest.xml -A "$w/assets" -o "$w/base.apk"
(cd "$w/payload" && zip -q "$w/base.apk" classes.dex lib/arm64-v8a/libxray.so)
"$bt/zipalign" -f -P 16 4 "$w/base.apk" "$w/aligned.apk"
if ! test -f "$w/debug.keystore"; then keytool -genkeypair -noprompt -keystore "$w/debug.keystore" -storepass android -keypass android -alias androiddebugkey -dname 'CN=TunK Local Preview' -keyalg RSA -keysize 2048 -validity 3650 >/dev/null; fi
"$bt/apksigner" sign --ks "$w/debug.keystore" --ks-pass pass:android --out "$w/TunK-arm64-debug.apk" "$w/aligned.apk"
"$bt/apksigner" verify "$w/TunK-arm64-debug.apk"
echo "Verified debug APK: $w/TunK-arm64-debug.apk"
