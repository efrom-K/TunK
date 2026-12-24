import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import net from "node:net";
import { once } from "node:events";
import { join } from "node:path";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { profile, config } from "../scripts/connect.mjs";
const id = "22222222-1111-4444-8888-222222222222";
const base = "vless://" + id + "@example.com";
test("standard TLS link defaults and single outbound", () => {
  const p = profile(base + "?security=tls#example");
  assert.equal(p.port, 443);
  assert.equal(p.sni, "example.com");
  const c = config(p, 10808);
  assert.equal(c.inbounds[0].listen, "127.0.0.1");
  assert.equal(c.inbounds[0].settings.udp, false);
  assert.equal(c.outbounds.length, 1);
  assert.equal(c.outbounds[0].streamSettings.security, "tls");
  assert.equal(
    c.outbounds[0].streamSettings.tlsSettings.allowInsecure,
    undefined,
  );
});
test("IPv6, certificate name and supported ALPN", () => {
  const p = profile(
    "vless://" +
      id +
      "@[::1]:2345?security=tls&type=raw&sni=localhost&alpn=h2%2Chttp%2F1.1",
  );
  assert.equal(p.host, "::1");
  assert.equal(p.port, 2345);
  assert.deepEqual(p.alpn, ["h2", "http/1.1"]);
});
for (const q of [
  "",
  "security=none",
  "security=tls&security=tls",
  "security=tls&flow=unexpected",
  "security=tls&type=ws",
  "security=tls&allowInsecure=true",
  "security=tls&foo=42",
  "security=tls&sni=-bad",
  "security=tls&sni=FromMitM",
  "security=tls&encryption=unexpected",
  "security=tls&headerType=http",
  "security=tls&alpn=xyz",
])
  test("rejects unsupported input: " + q, () =>
    assert.throws(() => profile(base + "?" + q)),
  );
for (const raw of [
  base + ":?security=tls",
  "vless://" + id + ":@example.com?security=tls",
  base + ":0?security=tls",
  base + ":65536?security=tls",
  "https://invalid",
  "vless://x@example.com?security=tls",
  base + "/extra?security=tls",
  base + "?security=tls\nsecret",
])
  test("rejects invalid URL " + JSON.stringify(raw).slice(-20), () =>
    assert.throws(() => profile(raw)),
  );
test("rejects invalid local port", () =>
  assert.throws(() => config(profile(base + "?security=tls"), 0)));

const compatible = [
  base + "?security=tls",
  base + ":8443/?security=tls#Office%20profile",
  "VLESS://" + id.toUpperCase() + "@vpn.example?security=tls",
  "vless://" + id + "@[2001:db8::1]:443?security=tls&sni=vpn.example",
  base + "?security=tls&type=raw&flow=&headerType=none&allowInsecure=0&alpn=h2%2Chttp%2F1.1",
  base + "?type=tcp&security=tls&allowInsecure=false&encryption=none",
];
for (const [i, link] of compatible.entries())
  test("cross-platform standard profile " + i, () => {
    const cfg = config(profile(link), 10808);
    assert.equal(cfg.outbounds[0].streamSettings.security, "tls");
    assert.notEqual(cfg.outbounds[0].streamSettings.tlsSettings.allowInsecure, true);
  });
for (const q of ["security=tls&", "security=tls&&type=tcp", "security=tls&sni=%ZZ", "security=tls&allowInsecure=1", "security=tls&sni=", "security=tls&sni=frommitm"])
  test("cross-platform malformed or unsafe option " + q, () => assert.throws(() => profile(base + "?" + q)));
for (const mode of ["reality", "none", "unknown"])
  test("unsupported mode classified without exposing details: " + mode, () => {
    const link = base + "?security=" + mode + "&unrecognized=private-marker";
    assert.throws(() => profile(link), { message: "Unsupported security mode. Only standard certificate-verified TLS is supported." });
  });
test("offline CLI validates without a core and never prints credentials", () => {
  for (const [link, valid] of [[compatible[0], true], [base + "?security=reality&unrecognized=private-marker", false]]) {
    const result = spawnSync(process.execPath, ["scripts/connect.mjs", "--check-profile"], { input: link, encoding: "utf8", timeout: 5000 });
    assert.equal(result.status, valid ? 0 : 1);
    const output = result.stdout + result.stderr;
    assert.ok(output.includes(valid ? "No connection tested." : "Unsupported security mode."));
    for (const secret of [id, "example.com", "private-marker", "vless://"]) assert.ok(!output.includes(secret));
  }
});

test("occupied loopback port fails before starting core", async () => {
  const server = net.createServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const dir = await mkdtemp(join(tmpdir(), "tunk-test-missing-"));
  try {
    const result = spawnSync(process.execPath, ["scripts/connect.mjs", "--core", join(dir, "missing-core"), "--port", String(server.address().port)], { input: "vless://" + id + "@127.0.0.1?security=tls", encoding: "utf8", timeout: 5000 });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Local SOCKS port is unavailable/);
    assert.ok(!result.stderr.includes(id));
  } finally {
    server.close();
    await once(server, "close");
    await rm(dir, { recursive: true });
  }
});

test("missing trusted executable fails with a redacted diagnostic", async () => {
  const server = net.createServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const port = server.address().port;
  server.close();
  await once(server, "close");
  const dir = await mkdtemp(join(tmpdir(), "tunk-test-missing-"));
  try {
    const result = spawnSync(process.execPath, ["scripts/connect.mjs", "--core", join(dir, "missing-core"), "--port", String(port)], { input: "vless://" + id + "@127.0.0.1?security=tls", encoding: "utf8", timeout: 5000 });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Xray did not start/);
    assert.ok(!result.stderr.includes(id));
  } finally {
    await rm(dir, { recursive: true });
  }
});
