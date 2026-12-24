import net from "node:net";
import { spawn, execFile } from "node:child_process";
import { promisify } from "node:util";
import { isAbsolute } from "node:path";
import { pathToFileURL } from "node:url";
import { createInterface } from "node:readline";
import { Writable } from "node:stream";

const die = (message) => {
  throw new Error(message);
};
const hostOk = (value) =>
  value.length > 0 &&
  value.length <= 253 &&
  (net.isIP(value) ||
    value
      .split(".")
      .every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label)));
const parsePort = (n) =>
  /^[0-9]{1,5}$/.test(n) && Number(n) > 0 && Number(n) <= 65535
    ? Number(n)
    : die("Invalid port.");
export function profile(input) {
  const raw = typeof input === "string" ? input.trim() : "";
  if (!raw || Buffer.byteLength(raw, "utf8") > 8192 || /[\s\u0000-\u001f\\]/u.test(raw) || /%(?![0-9a-f]{2})/i.test(raw))
    die("Invalid VLESS link.");
  // URL normalizes an empty explicit password or port away. Reject these
  // ambiguous forms before parsing so all platform importers fail closed.
  const authority = raw.match(/^vless:\/\/([^/?#]+)/i)?.[1];
  const parts = authority?.split("@");
  if (!parts || parts.length !== 2 || parts[0].includes(":") || parts[1].endsWith(":"))
    die("Expected vless://UUID@host:port.");
  let u;
  try {
    u = new URL(raw);
  } catch {
    die("Invalid VLESS link.");
  }
  if (
    u.protocol !== "vless:" ||
    u.password ||
    (u.pathname && u.pathname !== "/") ||
    !/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(u.username)
  )
    die("Expected vless://UUID@host:port.");
  const q = u.searchParams;
  const allowed = new Set([
    "type",
    "security",
    "sni",
    "encryption",
    "flow",
    "headerType",
    "allowInsecure",
    "alpn",
  ]);
  if (!u.search || u.search.slice(1).split("&").some((part) => !/^[^=]+=/u.test(part)))
    die("Invalid profile options.");
  for (const k of q.keys())
    if (q.getAll(k).length !== 1) die("The link contains a repeated option.");
  if (q.get("security") !== "tls")
    die("Unsupported security mode. Only standard certificate-verified TLS is supported.");
  for (const k of q.keys())
    if (!allowed.has(k)) die("Unsupported profile option.");
  if (
    !["tcp", "raw"].includes(q.get("type") ?? "tcp") ||
    (q.get("encryption") ?? "none") !== "none" ||
    (q.get("flow") ?? "") ||
    (q.get("headerType") ?? "none") !== "none" ||
    !["false", "0"].includes(q.get("allowInsecure") ?? "false")
  )
    die("Only verified TLS over standard TCP is supported.");
  const host = u.hostname.replace(/^\[|\]$/g, ""),
    sni = q.get("sni") ?? host;
  if (!hostOk(host) || !hostOk(sni) || sni.toLowerCase() === "frommitm")
    die("Invalid server address or certificate name.");
  const alpn = q.has("alpn") ? q.get("alpn").split(",") : undefined;
  if (alpn && !alpn.every((v) => ["h2", "http/1.1"].includes(v)))
    die("Unsupported ALPN.");
  return { host, port: parsePort(u.port || "443"), id: u.username, sni, alpn };
}
export function config(p, port, ca) {
  return {
    log: { loglevel: "none" },
    inbounds: [
      {
        listen: "127.0.0.1",
        port: parsePort(String(port)),
        protocol: "socks",
        settings: { auth: "noauth", udp: false },
      },
    ],
    outbounds: [
      {
        protocol: "vless",
        settings: {
          vnext: [
            {
              address: p.host,
              port: p.port,
              users: [{ id: p.id, encryption: "none" }],
            },
          ],
        },
        streamSettings: {
          network: "tcp",
          security: "tls",
          tlsSettings: {
            serverName: p.sni,
            ...(ca
              ? {
                  disableSystemRoot: true,
                  certificates: [
                    {
                      usage: "verify",
                      certificateFile: ca,
                      oneTimeLoading: true,
                    },
                  ],
                }
              : { useSystemCA: true }),
            ...(p.alpn ? { alpn: p.alpn } : {}),
          },
        },
      },
    ],
  };
}
async function readProfile(gui) {
  if (gui) {
    const run = promisify(execFile);
    try {
      if (process.platform === "darwin")
        return (
          await run(
            "/usr/bin/osascript",
            [
              "-e",
              'text returned of (display dialog "Paste your standard VLESS + TLS link:" default answer "" with hidden answer with title "TunK" buttons {"Cancel", "Connect"} default button "Connect")',
            ],
            { maxBuffer: 16384 },
          )
        ).stdout.trim();
      if (process.platform === "win32") {
        const { join } = await import("node:path");
        const exe = join(
          process.env.SystemRoot || "C:\\Windows",
          "System32",
          "WindowsPowerShell",
          "v1.0",
          "powershell.exe",
        );
        const code = `Add-Type -AssemblyName System.Windows.Forms; $f=New-Object Windows.Forms.Form; $f.Text='TunK | Secure connection'; $f.Width=430; $f.Height=170; $f.StartPosition='CenterScreen'; $l=New-Object Windows.Forms.Label; $l.Text='Paste your standard VLESS + TLS link:'; $l.SetBounds(14,12,390,24); $t=New-Object Windows.Forms.TextBox; $t.UseSystemPasswordChar=$true; $t.SetBounds(14,39,385,27); $b=New-Object Windows.Forms.Button; $b.Text='Connect'; $b.SetBounds(290,78,109,29); $b.DialogResult='OK'; $f.AcceptButton=$b; $f.Controls.AddRange(@($l,$t,$b)); if ($f.ShowDialog() -eq 'OK') { [Console]::Write($t.Text) }; $f.Dispose()`;
        return (
          await run(
            exe,
            ["-NoProfile", "-NonInteractive", "-STA", "-Command", code],
            { maxBuffer: 16384 },
          )
        ).stdout.trim();
      }
    } catch {
      die("Secure input dialog cancelled or unavailable.");
    }
    die(
      "Native input dialogs are supported on Windows and macOS; omit --prompt to use the terminal.",
    );
  }
  if (process.stdin.isTTY) {
    process.stderr.write("Paste the VLESS link (hidden), then press Enter: ");
    const sink = new Writable({
      write(_, __, cb) {
        cb();
      },
    });
    const rl = createInterface({
      input: process.stdin,
      output: sink,
      terminal: true,
    });
    try {
      return await new Promise((resolve, reject) => {
        rl.on("SIGINT", () => reject(new Error("Cancelled.")));
        rl.once("close", () => reject(new Error("No link supplied.")));
        rl.once("line", resolve);
      });
    } finally {
      rl.close();
      process.stderr.write("\n");
    }
  }
  let raw = "";
  process.stdin.setEncoding("utf8");
  for await (const chunk of process.stdin) {
    raw += chunk;
    if (raw.length > 8192) die("Link is too long.");
  }
  return raw.trim();
}
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
function available(port) {
  return new Promise((res, rej) => {
    const s = net.createServer();
    s.once("error", () => rej(new Error("Local SOCKS port is unavailable.")));
    s.listen(port, "127.0.0.1", () => s.close(res));
  });
}
function handshake(port) {
  return new Promise((resolve) => {
    const s = net.createConnection(port, "127.0.0.1");
    const done = (v) => {
      s.destroy();
      resolve(v);
    };
    let got = Buffer.alloc(0);
    s.setTimeout(300, () => done(false));
    s.once("error", () => done(false));
    s.once("end", () => done(false));
    s.once("connect", () => s.write(Buffer.from([5, 1, 0])));
    s.on("data", (d) => {
      got = Buffer.concat([got, d]);
      if (got.length >= 2) done(got[0] === 5 && got[1] === 0);
    });
  });
}
export async function connect(argv) {
  let core,
    ca,
    port = 10808,
    gui = false,
    checkOnly = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--core") core = argv[++i];
    else if (arg === "--port") port = parsePort(argv[++i]);
    else if (arg === "--prompt") gui = true;
    else if (arg === "--check-profile") checkOnly = true;
    else if (arg === "--ca-file") {
      ca = argv[++i];
      if (!ca || !isAbsolute(ca))
        die("Select a trusted CA with an absolute path.");
    } else if (arg === "--help") {
      console.log(
        "TunK | connect --core ABSOLUTE_XRAY_PATH [--port 10808] [--prompt] [--ca-file ABSOLUTE_PEM]\nEnter your link securely at the prompt or on stdin. --check-profile validates the format without a core or network connection. The proxy handles TCP for configured apps only. Ctrl+C stops it.",
      );
      return;
    } else die("Unknown option. Use --help.");
  }
  if (checkOnly) {
    profile(await readProfile(gui));
    console.log("Profile format accepted. No connection tested.");
    return;
  }
  if (!core || !isAbsolute(core))
    die("Use --core with the absolute path to the trusted Xray executable.");
  const cfg = config(profile(await readProfile(gui)), port, ca);
  await available(port);
  const c = spawn(core, ["run", "-config", "stdin:"], {
    stdio: ["pipe", "ignore", "ignore"],
    windowsHide: true,
  });
  let code,
    stopping = false;
  const exited = new Promise((resolve) => {
    c.once("error", () => {
      code = 1;
      resolve(1);
    });
    c.once("exit", (n) => {
      code = n ?? 1;
      resolve(code);
    });
  });
  const stop = () => {
    stopping = true;
    c.kill();
  };
  const ownedStop = (msg) => {
    if (msg === "stop") stop();
  };
  let keyboard;
  if (process.stdin.isTTY) {
    keyboard = createInterface({
      input: process.stdin,
      output: process.stderr,
    });
    keyboard.on("line", stop);
    keyboard.on("SIGINT", stop);
  }
  if (process.send) {
    process.on("message", ownedStop);
    process.on("disconnect", stop);
  }
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
  try {
    c.stdin.on("error", () => {});
    c.stdin.end(JSON.stringify(cfg));
    let ready = false;
    for (let i = 0; i < 80 && code === undefined && !stopping; i++) {
      if (await handshake(port)) {
        ready = true;
        break;
      }
      await wait(75);
    }
    if (!ready || code !== undefined) {
      if (!stopping)
        die(
          "Xray did not start or did not open the local SOCKS listener. Check the trusted executable and local port.",
        );
      return;
    }
    console.log(
      `SOCKS5 ready at 127.0.0.1:${port} (TCP; upstream is tested on request). Press Enter in an interactive terminal or Ctrl+C to stop.`,
    );
    const status = await exited;
    if (!stopping) die(`Xray exited (status ${status}); local proxy stopped.`);
  } finally {
    if (code === undefined) {
      stop();
      await exited;
    }
    keyboard?.close();
    process.off("SIGINT", stop);
    process.off("SIGTERM", stop);
    process.off("message", ownedStop);
    process.off("disconnect", stop);
    if (process.connected) process.disconnect();
  }
}
if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url)
  connect(process.argv.slice(2)).catch((e) => {
    console.error(e.message);
    process.exitCode = 1;
  });
