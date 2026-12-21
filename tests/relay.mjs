// Local integration only. Requires Node 18+, openssl, curl, a trusted Xray binary (XRAY_BIN).
import { spawn, execFile } from "node:child_process";
import { promisify } from "node:util";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { randomUUID, randomBytes } from "node:crypto";
import { once } from "node:events";
import http from "node:http";
import net from "node:net";
import assert from "node:assert/strict";
const exec = promisify(execFile),
  sleep = (n) => new Promise((r) => setTimeout(r, n));
const core = process.env.XRAY_BIN;
if (!core)
  throw Error("Set XRAY_BIN to the absolute path of your trusted Xray binary.");
const dir = await mkdtemp(join(tmpdir(), "tunk-relay-")),
  children = new Set();
let httpServer, fixtureProxy;
async function stop(c) {
  if (!c || !children.has(c)) return;
  const done = once(c, "close");
  if (c.connected) c.send("stop");
  else c.kill();
  await done;
  children.delete(c);
}
async function port() {
  const s = net.createServer();
  s.listen(0, "127.0.0.1");
  await once(s, "listening");
  const p = s.address().port;
  await new Promise((r) => s.close(r));
  return p;
}
function start(bin, args, env, data) {
  const c = spawn(bin, args, {
    env: { ...process.env, ...env },
    stdio:
      bin === process.execPath
        ? ["pipe", "pipe", "pipe", "ipc"]
        : ["pipe", "pipe", "pipe"],
  });
  children.add(c);
  let text = "";
  c.stdout.on("data", (d) => (text += d));
  c.stderr.on("data", (d) => (text += d));
  c.once("close", () => children.delete(c));
  c.stdin.on("error", () => {});
  c.stdin.end(data);
  c.statusText = () => text;
  return c;
}
async function listening(p, c) {
  for (let i = 0; i < 80; i++) {
    if (c.exitCode !== null)
      throw Error("Fixture failed to start (exit " + c.exitCode + ").");
    if (
      await new Promise((r) => {
        const s = net.createConnection(p, "127.0.0.1");
        s.once("connect", () => {
          s.destroy();
          r(true);
        });
        s.once("error", () => r(false));
      })
    )
      return;
    await sleep(75);
  }
  throw Error("Timed out waiting for fixture.");
}
try {
  const key = join(dir, "key.pem"),
    cert = join(dir, "cert.pem"),
    spec = join(dir, "openssl.cnf");
  await writeFile(
    spec,
    "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n[ext]\nbasicConstraints=critical,CA:TRUE\nsubjectAltName=DNS:localhost\n",
  );
  await exec("openssl", [
    "req",
    "-new",
    "-newkey",
    "rsa:2048",
    "-x509",
    "-days",
    "1",
    "-nodes",
    "-keyout",
    key,
    "-out",
    cert,
    "-config",
    spec,
  ]);
  const payload = randomBytes(256 * 1024),
    id = randomUUID(),
    remotePort = await port(),
    localPort = await port();
  httpServer = http.createServer((req, res) => {
    res.writeHead(200, {
      "content-length": payload.length,
      "content-type": "application/octet-stream",
    });
    res.end(payload);
  });
  httpServer.listen(0, "127.0.0.1");
  await once(httpServer, "listening");
  const webPort = httpServer.address().port;
  // The current Xray direct outbound deliberately rejects private destinations by default.
  // Route the fixture's single synthetic hostname to a test HTTP adapter; never relax that policy.
  fixtureProxy = http.createServer((_, res) => {
    res.writeHead(404);
    res.end();
  });
  fixtureProxy.on("connect", (req, client, head) => {
    if (req.url !== "fixture.test:" + webPort) {
      client.end("HTTP/1.1 403 Forbidden\r\n\r\n");
      return;
    }
    const target = net.connect(webPort, "127.0.0.1", () => {
      client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head.length) target.write(head);
      client.pipe(target);
      target.pipe(client);
    });
    target.on("error", () => client.destroy());
    client.on("error", () => target.destroy());
    client.on("close", () => target.destroy());
    target.on("close", () => client.destroy());
  });
  fixtureProxy.listen(0, "127.0.0.1");
  await once(fixtureProxy, "listening");
  const serverCfg = {
    log: { loglevel: "none" },
    inbounds: [
      {
        listen: "127.0.0.1",
        port: remotePort,
        protocol: "vless",
        settings: { clients: [{ id }], decryption: "none" },
        streamSettings: {
          network: "tcp",
          security: "tls",
          tlsSettings: {
            certificates: [{ certificateFile: cert, keyFile: key }],
          },
        },
      },
    ],
    outbounds: [
      {
        protocol: "http",
        settings: {
          servers: [
            { address: "127.0.0.1", port: fixtureProxy.address().port },
          ],
        },
      },
    ],
  };
  const server = () =>
    start(core, ["run", "-config", "stdin:"], {}, JSON.stringify(serverCfg));
  const client = async (uuid, name, p) => {
    const c = start(
      process.execPath,
      [
        resolve("scripts/connect.mjs"),
        "--core",
        core,
        "--port",
        String(p),
        "--ca-file",
        cert,
      ],
      {},
      "vless://" +
        uuid +
        "@127.0.0.1:" +
        remotePort +
        "?security=tls&type=tcp&sni=" +
        name +
        "\n",
    );
    for (let i = 0; i < 80; i++) {
      if (c.statusText().includes("SOCKS5 ready")) return c;
      if (c.exitCode !== null)
        throw Error("Client did not launch: " + c.statusText());
      await sleep(75);
    }
    throw Error("Timed out waiting for client.");
  };
  const get = async (proxy, timeout = 4) => {
    const args = [
      "--silent",
      "--show-error",
      "--fail",
      "--max-time",
      String(timeout),
      "--noproxy",
      proxy ? "" : "*",
    ];
    if (proxy) args.push("--proxy", "socks5h://127.0.0.1:" + proxy);
    args.push(
      "http://" +
        (proxy ? "fixture.test" : "127.0.0.1") +
        ":" +
        webPort +
        "/fixture",
    );
    return (
      await exec("curl", args, { encoding: "buffer", maxBuffer: 1024 * 1024 })
    ).stdout;
  };
  let s = server();
  await listening(remotePort, s);
  const c = await client(id, "localhost", localPort);
  assert.deepEqual(await get(localPort), payload);
  console.log("PASS real VLESS/TLS relay, exact 256 KiB payload.");
  const samples = { direct: [], socksTLS: [] };
  for (let i = 0; i < 12; i++) {
    for (const mode of i % 2
      ? ["socksTLS", "direct"]
      : ["direct", "socksTLS"]) {
      const now = performance.now();
      assert.deepEqual(await get(mode === "direct" ? 0 : localPort), payload);
      samples[mode].push(performance.now() - now);
    }
  }
  const median = (a) => {
    const b = [...a].sort((a, b) => a - b);
    return ((b[5] + b[6]) / 2).toFixed(2);
  };
  console.log(
    "12 interleaved 256 KiB loopback HTTP transfers; fresh curl process & connection per sample (ms p50): direct=" +
      median(samples.direct) +
      ", proxied=" +
      median(samples.socksTLS),
  );
  if (process.platform !== "win32") {
    try {
      const childPid = (await exec("pgrep", ["-P", String(c.pid)])).stdout
        .trim()
        .split(/\s/)[0];
      const rss = async (pid) =>
        Math.round(
          (Number(
            (await exec("ps", ["-o", "rss=", "-p", String(pid)])).stdout.trim(),
          ) /
            1024) *
            10,
        ) / 10;
      console.log(
        "Post-transfer process RSS, one snapshot (MiB): launcher=" +
          (await rss(c.pid)) +
          ", client Xray=" +
          (await rss(childPid)),
      );
    } catch {}
  }
  await stop(s);
  await assert.rejects(get(localPort, 2));
  s = server();
  await listening(remotePort, s);
  assert.deepEqual(await get(localPort), payload);
  console.log(
    "PASS server outage fails closed; same client serves a fresh transfer after restart.",
  );
  for (const [which, uuid, name] of [
    ["wrong UUID", randomUUID(), "localhost"],
    ["certificate hostname mismatch", id, "invalid.example"],
  ]) {
    const p = await port(),
      bad = await client(uuid, name, p);
    await assert.rejects(get(p, 3));
    await stop(bad);
    console.log("PASS rejects " + which + " without direct fallback.");
  }
  const badInput = start(
    process.execPath,
    [resolve("scripts/connect.mjs"), "--core", core],
    {},
    "vless://private-credential@localhost?security=none",
  );
  const [exit] = await once(badInput, "close");
  assert.notEqual(exit, 0);
  assert.ok(!badInput.statusText().includes("private-credential"));
  console.log("PASS malformed credential not echoed.");
  await stop(c);
  const probe = net.createServer();
  probe.listen(localPort, "127.0.0.1");
  await once(probe, "listening");
  await new Promise((r) => probe.close(r));
  console.log("PASS owned graceful shutdown releases its listener.");
} finally {
  for (const c of [...children]) await stop(c);
  if (fixtureProxy) await new Promise((r) => fixtureProxy.close(r));
  if (httpServer) await new Promise((r) => httpServer.close(r));
  await rm(dir, { recursive: true, force: true });
}
