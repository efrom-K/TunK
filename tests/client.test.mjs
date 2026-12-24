import test from "node:test";
import assert from "node:assert/strict";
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
