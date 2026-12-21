"""One local idle-session sample on an explicitly selected, disposable emulator."""
import os, re, statistics, subprocess, time, xml.etree.ElementTree as ET
serial = os.environ.get("TUNK_TEST_EMULATOR", "")
assert re.fullmatch("emulator-[0-9]+", serial), "Set TUNK_TEST_EMULATOR; physical phones are never selected"
adb = [os.path.join(os.environ["ANDROID_HOME"], "platform-tools/adb"), "-s", serial]
def shell(*args): return subprocess.check_output(adb + ["shell", *args], text=True).strip()
assert shell("getprop", "ro.kernel.qemu") == "1"
package = "app.tunk.mobile"
def bounds(text=None, klass=None):
    shell("uiautomator", "dump", "/data/local/tmp/tunk-synthetic-test.xml")
    nodes = ET.fromstring(shell("cat", "/data/local/tmp/tunk-synthetic-test.xml")).iter("node")
    for node in nodes:
        if (text is None or node.get("text", "").lower() == text) and (klass is None or node.get("class") == klass):
            a,b,c,d = map(int, re.findall(r"\d+", node.get("bounds")))
            return str((a+c)//2),str((b+d)//2)
    raise RuntimeError(f"No {text or klass} in current app")
try:
    shell("am", "start", "-W", "-n", package+"/.MainActivity")
    shell("input", "tap", *bounds(klass="android.widget.EditText"))
    shell("input", "text", "'vless://00000000-0000-4000-8000-000000000001@127.0.0.1:23456?security=tls'")
    shell("input", "keyevent", "KEYCODE_BACK")
    shell("input", "tap", *bounds(text="start proxy"))
    time.sleep(2)
    bounds(text="local proxy ready")
    pid = shell("pidof", package)
    lines = shell("ps", "-A", "-o", "PID,PPID,NAME").splitlines()
    native = next(row.split()[0] for row in lines if len(row.split())==3 and row.split()[1]==pid and row.split()[-1].endswith("libxray.so"))
    for name,p in [("TunK activity + service",pid),("upstream Xray",native)]:
        samples=[]
        for i in range(3):
            s = shell("dumpsys", "meminfo", p)
            match = re.search(r"TOTAL PSS:\s*([\d,]+)\s+TOTAL RSS:\s*([\d,]+)",s)
            assert match, "No Android PSS/RSS counters"
            samples.append([int(x.replace(",","")) for x in match.groups()])
            time.sleep(.5)
        print(name, "median of 3 samples, PSS/RSS KiB:", *map(statistics.median,zip(*samples)), "samples:",samples,flush=True)
    shell("input", "tap", *bounds(text="stop proxy"))
finally:
    shell("am", "force-stop", package)
    shell("rm", "-f", "/data/local/tmp/tunk-synthetic-test.xml")
