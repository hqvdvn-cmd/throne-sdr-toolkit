import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { scoreNode } from "../src/benchmark.mjs";
import {
  filterCandidates,
  loadNodesFromNekoBox,
  parseProxyUriList,
  toShareLink,
  toSingBoxOutbound,
} from "../src/node-parser.mjs";

const SAMPLE_VLESS_REALITY =
  "vless://00000000-0000-0000-0000-000000000000@203.0.113.10:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com&fp=chrome&pbk=REPLACE_ME_KEY&sid=abcd&type=tcp&packetEncoding=xudp#EU-DE-Reality";

const SAMPLE_VLESS_TLS_WS =
  "vless://00000000-0000-0000-0000-000000000000@203.0.113.11:443?encryption=none&security=tls&sni=ws.example.com&type=ws&path=%2Fws#EU-WS-Skip";

const SAMPLE_HY2_FULL =
  "hy2://REPLACE_ME_PASS@198.51.100.20:30443/?sni=hy.example.com&insecure=1&obfs=salamander&obfs-password=REPLACE_ME_OBFS&mport=30000-31000&up=50&down=100#EU-FI-Hy2";

const SAMPLE_HY2_SIMPLE =
  "hysteria2://REPLACE_ME_PASS2@198.51.100.21:443/?sni=hy2.example.com#US-Relay-Hy2";

test("parseProxyUriList parses plain text VLESS Reality and Hysteria2/hy2 URIs", () => {
  const text = [
    "# comment line",
    "",
    SAMPLE_VLESS_REALITY,
    SAMPLE_VLESS_TLS_WS,
    SAMPLE_HY2_FULL,
    SAMPLE_HY2_SIMPLE,
    "trojan://REPLACE_ME@192.0.2.5:443#Unsupported-Trojan",
  ].join("\n");

  const { totalRead, skippedUnsupported, candidates } = parseProxyUriList(text);
  assert.equal(totalRead, 5);
  assert.equal(skippedUnsupported, 2); // WS VLESS + trojan
  assert.equal(candidates.length, 3);

  const vless = candidates[0];
  assert.equal(vless.type, "vless");
  assert.equal(vless.name, "EU-DE-Reality");
  assert.equal(vless.addr, "203.0.113.10");
  assert.equal(vless.port, 443);

  const vlessOb = toSingBoxOutbound(vless.raw, "vless-1");
  assert.equal(vlessOb.packet_encoding, "xudp");
  assert.equal(vlessOb.flow, "xtls-rprx-vision");
  assert.equal(vlessOb.tls.reality.enabled, true);
  assert.equal(vlessOb.tls.reality.public_key, "REPLACE_ME_KEY");
  assert.equal(vlessOb.tls.reality.short_id, "abcd");

  const vlessLink = toShareLink(vless.raw);
  assert.ok(vlessLink.startsWith("vless://"));
  assert.ok(vlessLink.includes("packetEncoding=xudp"));
  assert.ok(vlessLink.includes("security=reality"));

  const hy2 = candidates[1];
  assert.equal(hy2.type, "hysteria2");
  assert.equal(hy2.hasObfs, true);
  assert.equal(hy2.mport, "30000-31000");

  const hy2Ob = toSingBoxOutbound(hy2.raw, "hy2-2");
  assert.equal(hy2Ob.type, "hysteria2");
  assert.equal(hy2Ob.server_port, undefined);
  assert.deepEqual(hy2Ob.server_ports, ["30000:31000"]);
  assert.equal(hy2Ob.obfs.type, "salamander");
  assert.equal(hy2Ob.up_mbps, 50);
  assert.equal(hy2Ob.down_mbps, 100);
  assert.equal(hy2Ob.tls.insecure, true);

  const hy2SimpleOb = toSingBoxOutbound(candidates[2].raw, "hy2-3");
  assert.equal(hy2SimpleOb.server_port, 443);
  assert.equal(hy2SimpleOb.server_ports, undefined);
  assert.equal(hy2SimpleOb.up_mbps, undefined);
  assert.equal(hy2SimpleOb.down_mbps, undefined);

  const hy2Link = toShareLink(hy2.raw);
  assert.ok(hy2Link.startsWith("hysteria2://"));
  assert.ok(hy2Link.includes("obfs=salamander"));
  assert.ok(hy2Link.includes("mport=30000-31000"));
});

test("parseProxyUriList auto-detects base64-encoded subscriptions", () => {
  const plain = [SAMPLE_VLESS_REALITY, SAMPLE_HY2_SIMPLE].join("\n");
  const b64 = Buffer.from(plain, "utf8").toString("base64");
  const { candidates } = parseProxyUriList(b64);
  assert.equal(candidates.length, 2);
  assert.equal(candidates[0].type, "vless");
  assert.equal(candidates[1].type, "hysteria2");
});

test("filterCandidates supports includeRegex, excludeRegex, and pass-through defaults", () => {
  const { candidates } = parseProxyUriList([SAMPLE_VLESS_REALITY, SAMPLE_HY2_FULL, SAMPLE_HY2_SIMPLE].join("\n"));
  assert.equal(filterCandidates(candidates).length, 3);

  const euOnly = filterCandidates(candidates, { includeRegex: ["^EU-"] });
  assert.deepEqual(
    euOnly.map((c) => c.name),
    ["EU-DE-Reality", "EU-FI-Hy2"],
  );

  const noRelay = filterCandidates(candidates, { excludeRegex: ["relay"] });
  assert.deepEqual(
    noRelay.map((c) => c.name),
    ["EU-DE-Reality", "EU-FI-Hy2"],
  );
});

test("loadNodesFromNekoBox reads all groups by default and filters when groupName is specified", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "throne-sdr-neko-"));
  try {
    fs.mkdirSync(path.join(tmpDir, "groups"), { recursive: true });
    fs.mkdirSync(path.join(tmpDir, "profiles"), { recursive: true });

    fs.writeFileSync(
      path.join(tmpDir, "groups", "1.json"),
      JSON.stringify({ id: 1, name: "Group-A", order: [10] }),
    );
    fs.writeFileSync(
      path.join(tmpDir, "groups", "2.json"),
      JSON.stringify({ id: 2, name: "Group-B", order: [20] }),
    );
    fs.writeFileSync(
      path.join(tmpDir, "profiles", "10.json"),
      JSON.stringify({
        id: 10,
        type: "vless",
        bean: {
          name: "Node-A",
          addr: "203.0.113.50",
          port: 443,
          pass: "00000000-0000-0000-0000-000000000000",
          flow: "xtls-rprx-vision",
          stream: { net: "tcp", sec: "tls", sni: "a.example.com", pbk: "REPLACE_ME" },
        },
      }),
    );
    fs.writeFileSync(
      path.join(tmpDir, "profiles", "20.json"),
      JSON.stringify({
        id: 20,
        type: "hysteria2",
        bean: {
          name: "Node-B",
          addr: "198.51.100.60",
          port: 30443,
          password: "REPLACE_ME_PASS",
          sni: "b.example.com",
        },
      }),
    );

    const all = loadNodesFromNekoBox(tmpDir);
    assert.equal(all.candidates.length, 2);

    const onlyB = loadNodesFromNekoBox(tmpDir, "Group-B");
    assert.equal(onlyB.candidates.length, 1);
    assert.equal(onlyB.candidates[0].name, "Node-B");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("scoreNode ranks low-jitter fast nodes above high-jitter lossy nodes", () => {
  const good = scoreNode({ httpsOk: 4, httpsAvgMs: 50, dlMbps: 90, udp: { lossPct: 0, p95Ms: 56, jitterMs: 1.8 } });
  const bad = scoreNode({ httpsOk: 4, httpsAvgMs: 500, dlMbps: 6, udp: { lossPct: 12, p95Ms: 580, jitterMs: 140 } });
  assert.ok(good.discordScore > bad.discordScore + 200);
  assert.ok(good.generalScore > bad.generalScore + 100);
});

test("toShareLink wraps IPv6 hosts in brackets and round-trips through parseProxyUriList", () => {
  const vlessIpv6 =
    "vless://00000000-0000-0000-0000-000000000000@[2001:db8::10]:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=ipv6.example.com&fp=chrome&pbk=REPLACE_ME_KEY&sid=abcd&type=tcp&packetEncoding=xudp#IPv6-VLESS";
  const hy2Ipv6 =
    "hysteria2://REPLACE_ME_PASS@[2001:db8::20]:30443/?sni=hy6.example.com&obfs=salamander&obfs-password=REPLACE_ME_OBFS#IPv6-Hy2";

  const initial = parseProxyUriList([vlessIpv6, hy2Ipv6].join("\n"));
  assert.equal(initial.candidates.length, 2);
  assert.equal(initial.candidates[0].addr, "2001:db8::10");
  assert.equal(initial.candidates[1].addr, "2001:db8::20");

  const vlessLink = toShareLink(initial.candidates[0].raw);
  const hy2Link = toShareLink(initial.candidates[1].raw);
  assert.ok(vlessLink.includes("@[2001:db8::10]:443?"));
  assert.ok(hy2Link.includes("@[2001:db8::20]:30443/"));

  const roundTrip = parseProxyUriList([vlessLink, hy2Link].join("\n"));
  assert.equal(roundTrip.candidates.length, 2);
  assert.equal(roundTrip.candidates[0].addr, "2001:db8::10");
  assert.equal(roundTrip.candidates[0].port, 443);
  assert.equal(roundTrip.candidates[1].addr, "2001:db8::20");
  assert.equal(roundTrip.candidates[1].port, 30443);
});

test("VLESS security=none ignores stray pbk/sid and security=reality without pbk is rejected", () => {
  const noneWithPbk =
    "vless://00000000-0000-0000-0000-000000000000@203.0.113.30:80?encryption=none&security=none&pbk=STALE_KEY&sid=deadbeef&type=tcp#Plain-With-Stale-Pbk";
  const realityWithoutPbk =
    "vless://00000000-0000-0000-0000-000000000000@203.0.113.31:443?encryption=none&security=reality&sni=broken.example.com&type=tcp#Broken-Reality";
  const tlsWithPbk =
    "vless://00000000-0000-0000-0000-000000000000@203.0.113.32:443?encryption=none&security=tls&sni=tls.example.com&pbk=STALE_KEY&type=tcp#Tls-With-Stale-Pbk";

  const parsed = parseProxyUriList([noneWithPbk, realityWithoutPbk, tlsWithPbk].join("\n"));
  assert.equal(parsed.totalRead, 3);
  assert.equal(parsed.skippedUnsupported, 1);
  assert.equal(parsed.candidates.length, 2);

  const plainNode = parsed.candidates[0];
  assert.equal(plainNode.raw.bean.stream.sec, "");
  assert.equal(plainNode.raw.bean.stream.pbk, "");
  assert.equal(plainNode.raw.bean.stream.sid, "");
  const plainOb = toSingBoxOutbound(plainNode.raw, "vless-plain");
  assert.equal(plainOb.tls, undefined);
  const plainLink = toShareLink(plainNode.raw);
  assert.ok(!plainLink.includes("security=reality"));
  assert.ok(!plainLink.includes("pbk="));

  const tlsNode = parsed.candidates[1];
  assert.equal(tlsNode.raw.bean.stream.sec, "tls");
  assert.equal(tlsNode.raw.bean.stream.pbk, "");
  const tlsOb = toSingBoxOutbound(tlsNode.raw, "vless-tls");
  assert.equal(tlsOb.tls.enabled, true);
  assert.equal(tlsOb.tls.reality, undefined);

  // Direct toSingBoxOutbound guard when raw object carries stray pbk under sec="none" or missing pbk under sec="reality"
  const rawNone = {
    id: 99,
    type: "vless",
    bean: {
      addr: "203.0.113.33",
      port: 80,
      pass: "00000000-0000-0000-0000-000000000000",
      stream: { net: "tcp", sec: "none", pbk: "STALE_KEY" },
    },
  };
  assert.equal(toSingBoxOutbound(rawNone, "vless-raw-none").tls, undefined);

  const rawBrokenReality = {
    id: 100,
    type: "vless",
    bean: {
      addr: "203.0.113.34",
      port: 443,
      pass: "00000000-0000-0000-0000-000000000000",
      stream: { net: "tcp", sec: "reality", sni: "example.com", pbk: "" },
    },
  };
  const brokenRealityOb = toSingBoxOutbound(rawBrokenReality, "vless-raw-broken");
  assert.equal(brokenRealityOb.tls.enabled, true);
  assert.equal(brokenRealityOb.tls.reality, undefined);
});

test("toShareLink preserves host parameter for VLESS WebSocket profiles", () => {
  const wsUri =
    "vless://00000000-0000-0000-0000-000000000000@203.0.113.40:443?encryption=none&security=tls&sni=ws.example.com&type=ws&path=%2Fchat&host=cdn.example.com#WS-Host";
  const parsed = parseProxyUriList(wsUri, { includeNonTcpVless: true });
  assert.equal(parsed.candidates.length, 1);

  const link = toShareLink(parsed.candidates[0].raw);
  assert.ok(link.includes("host=cdn.example.com"));
  assert.ok(link.includes("path=%2Fchat"));

  const roundTrip = parseProxyUriList(link, { includeNonTcpVless: true });
  assert.equal(roundTrip.candidates.length, 1);
  assert.equal(roundTrip.candidates[0].raw.bean.stream.host, "cdn.example.com");
  assert.equal(roundTrip.candidates[0].raw.bean.stream.path, "/chat");
});
