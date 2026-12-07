import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { generateAllConfigs, selectTopVlessNodes } from "../src/generate-configs.mjs";
import { parseProxyUriList } from "../src/node-parser.mjs";
import { mergeRoutingConfig } from "../src/routing-config.mjs";
import { populateThroneDatabase } from "../src/throne-db.mjs";

test("selectTopVlessNodes fallback filters alive VLESS nodes and sorts by generalScore descending", () => {
  const benchWithoutTopVless = {
    allResults: [
      { id: 1, type: "vless", httpsOk: 4, dlMbps: 15, generalScore: 25.0 },
      { id: 2, type: "vless", httpsOk: 4, dlMbps: 95, generalScore: 120.5 },
      { id: 3, type: "vless", httpsOk: 1, dlMbps: 100, generalScore: 999.0 }, // dead httpsOk
      { id: 4, type: "vless", httpsOk: 4, dlMbps: 2, generalScore: 500.0 }, // too slow <= 5Mbps
      { id: 5, type: "hysteria2", httpsOk: 4, dlMbps: 110, generalScore: 200.0 }, // not vless
      { id: 6, type: "vless", httpsOk: 4, dlMbps: 65, generalScore: 88.2 },
      { id: 7, type: "vless", httpsOk: 4, dlMbps: 40, generalScore: 60.1 },
    ],
  };

  const selected = selectTopVlessNodes(benchWithoutTopVless, 3);
  assert.deepEqual(
    selected.map((n) => n.id),
    [2, 6, 7],
  );
});

test("generateAllConfigs builds clean singbox-gaming.json and singbox-work.json with VLESS fallback", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "throne-sdr-gen-"));
  try {
    const outDir = path.join(tmpDir, "out");
    fs.mkdirSync(outDir, { recursive: true });

    const nodesPath = path.join(tmpDir, "nodes.txt");
    fs.writeFileSync(
      nodesPath,
      [
        "hysteria2://REPLACE_ME_1@198.51.100.10:30443/?sni=hy1.example.com#EU-FI-Hy2-Fast",
        "vless://00000000-0000-0000-0000-000000000000@203.0.113.10:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=v1.example.com&fp=chrome&pbk=REPLACE_ME_1&type=tcp&packetEncoding=xudp#EU-DE-Vless-Slow",
        "vless://00000000-0000-0000-0000-000000000000@203.0.113.11:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=v2.example.com&fp=chrome&pbk=REPLACE_ME_2&type=tcp&packetEncoding=xudp#EU-NL-Vless-Fast",
        "vless://00000000-0000-0000-0000-000000000000@203.0.113.12:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=v3.example.com&fp=chrome&pbk=REPLACE_ME_3&type=tcp&packetEncoding=xudp#EU-SE-Vless-Dead",
      ].join("\n"),
      "utf8",
    );

    // Intentionally omit topGeneralVlessNodes to verify fallback selection in end-to-end build
    const bench = {
      benchmarkedAtUtc: "2026-01-01T00:00:00.000Z",
      topDiscordNodes: [
        { id: 1, type: "hysteria2", httpsOk: 4, dlMbps: 95, generalScore: 140, discordScore: 180 },
      ],
      topGeneralAllNodes: [
        { id: 1, type: "hysteria2", httpsOk: 4, dlMbps: 95, generalScore: 140, discordScore: 180 },
        { id: 3, type: "vless", httpsOk: 4, dlMbps: 85, generalScore: 110, discordScore: 95 },
      ],
      allResults: [
        { id: 1, type: "hysteria2", httpsOk: 4, httpsAvgMs: 42, dlMbps: 95, udp: { lossPct: 0, p95Ms: 48, jitterMs: 1.5 }, generalScore: 140, discordScore: 180 },
        { id: 2, type: "vless", httpsOk: 4, httpsAvgMs: 90, dlMbps: 22, udp: { lossPct: 0, p95Ms: 110, jitterMs: 5.0 }, generalScore: 30, discordScore: 40 },
        { id: 3, type: "vless", httpsOk: 4, httpsAvgMs: 48, dlMbps: 85, udp: { lossPct: 0, p95Ms: 60, jitterMs: 2.1 }, generalScore: 110, discordScore: 95 },
        { id: 4, type: "vless", httpsOk: 0, httpsAvgMs: null, dlMbps: 0, udp: { lossPct: 100, p95Ms: null, jitterMs: null }, generalScore: -1, discordScore: -1 },
      ],
    };
    fs.writeFileSync(path.join(outDir, "benchmark-latest.json"), JSON.stringify(bench, null, 2), "utf8");
    fs.writeFileSync(path.join(outDir, "valve-sdr-cidrs.txt"), "192.0.2.0/24\n", "utf8");

    const res = generateAllConfigs({
      input: nodesPath,
      outDir,
      singBoxExe: path.join(tmpDir, "missing-sing-box.exe"),
    });

    assert.equal(res.vlessCount, 2);
    assert.equal(res.valveCidrCount, 1);

    const gaming = JSON.parse(fs.readFileSync(res.gamingPath, "utf8"));
    const work = JSON.parse(fs.readFileSync(res.workPath, "utf8"));
    const guide = fs.readFileSync(res.guidePath, "utf8");

    // DNS matches sing-box 1.14 format and safe default 1.1.1.1
    assert.deepEqual(gaming.dns.servers, [
      { type: "udp", tag: "dns-direct", server: "1.1.1.1" },
      { type: "https", tag: "dns-remote", server: "1.1.1.1", detour: "proxy-auto" },
    ]);
    assert.equal(gaming.dns.optimistic, true);

    // TUN exclude list contains exact RFC1918 + Valve SDR only, without personal overlay CIDRs
    const tun = gaming.inbounds.find((i) => i.type === "tun");
    assert.equal(tun.interface_name, "throne-sdr-tun");
    assert.deepEqual(tun.route_exclude_address, [
      "10.0.0.0/8",
      "127.0.0.0/8",
      "169.254.0.0/16",
      "172.16.0.0/12",
      "192.0.2.0/24",
      "192.168.0.0/16",
    ]);

    // Work preset selects alive VLESS nodes ordered by generalScore DESC (id 3 before id 2, excluding dead id 4)
    const workAuto = work.outbounds.find((o) => o.tag === "proxy-auto");
    assert.deepEqual(workAuto.outbounds, ["vless-3", "vless-2"]);

    // Guide contains no absolute drive paths
    assert.ok(!/[A-Za-z]:\\/.test(guide));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("populateThroneDatabase writes clean SDR Toolkit profiles, route rules, and settings into SQLite", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "throne-sdr-db-"));
  try {
    const dbPath = path.join(tmpDir, "throne.db");
    const db = new DatabaseSync(dbPath);
    db.exec(`
      CREATE TABLE groups (id INTEGER PRIMARY KEY, name TEXT, profiles_json TEXT, route_id INTEGER, updated_at INTEGER);
      CREATE TABLE groups_order (group_id INTEGER PRIMARY KEY, display_order INTEGER);
      CREATE TABLE profiles (
        id INTEGER PRIMARY KEY, type TEXT, name TEXT, gid INTEGER,
        latency INTEGER, latency_at INTEGER, dl_speed TEXT, ul_speed TEXT,
        test_country TEXT, ip_out TEXT, outbound_json TEXT,
        traffic_dl INTEGER, traffic_up INTEGER, endpoint_json TEXT,
        service_checks TEXT, updated_at INTEGER
      );
      CREATE TABLE route_profiles (
        id INTEGER PRIMARY KEY, name TEXT, default_outbound_id INTEGER, is_raw INTEGER,
        raw_route TEXT, prevent_modifications INTEGER, is_remote INTEGER, remote_url TEXT,
        auto_update INTEGER, remote_last_update INTEGER, endpoint_profile_ids TEXT,
        inner_hop_endpoint_ids TEXT, dns_json TEXT, custom_dns INTEGER,
        source_gid INTEGER, remote_rules TEXT, display_order INTEGER
      );
      CREATE TABLE route_rules (
        route_profile_id INTEGER, rule_order INTEGER, name TEXT, type INTEGER,
        ip_cidr_json TEXT, ip_is_private INTEGER, process_name_json TEXT,
        process_path_regex_json TEXT, domain_json TEXT, domain_suffix_json TEXT, rule_set_json TEXT,
        outbound_id INTEGER, action TEXT, disabled INTEGER
      );
      CREATE TABLE entity_ids (profile_last_id INTEGER, group_last_id INTEGER, route_profile_last_id INTEGER);
      CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
      INSERT INTO entity_ids VALUES (0, 0, 0);
    `);
    db.close();

    fs.writeFileSync(path.join(tmpDir, "singbox-gaming.json"), JSON.stringify({ outbounds: [] }), "utf8");
    fs.writeFileSync(path.join(tmpDir, "singbox-work.json"), JSON.stringify({ outbounds: [] }), "utf8");

    const { candidates } = parseProxyUriList(
      "hysteria2://REPLACE_ME@198.51.100.10:30443/?sni=hy.example.com#EU-FI-Node",
    );
    const candidateById = new Map(candidates.map((c) => [c.id, c]));
    const bench = {
      allResults: [{ id: 1, httpsAvgMs: 40, dlMbps: 90, udp: { jitterMs: 1.5 } }],
    };

    const summary = populateThroneDatabase(dbPath, {
      bench,
      valveCidrs: ["192.0.2.0/24"],
      candidateById,
      orderedNodeIds: [1],
      routingConfig: mergeRoutingConfig({}),
      outDir: tmpDir,
    });

    assert.equal(summary.topNodeCount, 1);
    assert.equal(summary.valveCidrCount, 1);

    const checkDb = new DatabaseSync(dbPath);
    const groups = checkDb.prepare("SELECT name FROM groups ORDER BY id").all().map((r) => r.name);
    assert.deepEqual(groups, ["Default", "SDR Toolkit"]);

    const directDns = checkDb.prepare("SELECT value FROM settings WHERE key = 'direct_dns'").get().value;
    assert.equal(directDns, "udp://1.1.1.1");

    const privRanges = JSON.parse(
      checkDb.prepare("SELECT value FROM settings WHERE key = 'vpn_private_ranges'").get().value,
    );
    assert.ok(!privRanges.includes("100.64.0.0/10"));
    assert.ok(privRanges.includes("192.168.0.0/16"));

    const ruleNames = checkDb
      .prepare("SELECT name FROM route_rules ORDER BY rule_order")
      .all()
      .map((r) => r.name);
    assert.deepEqual(ruleNames, [
      "LAN & Private IPs Direct",
      "Valve SDR (Deadlock/CS2/Dota2) L3 TUN Bypass",
      "Direct Processes (Valve/Steam & Custom)",
    ]);
    checkDb.close();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("populateThroneDatabase writes directDomains to domain_json and directDomainSuffixes to domain_suffix_json", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "throne-sdr-db-domains-"));
  try {
    const dbPath = path.join(tmpDir, "throne.db");
    const db = new DatabaseSync(dbPath);
    db.exec(`
      CREATE TABLE groups (id INTEGER PRIMARY KEY, name TEXT, profiles_json TEXT, route_id INTEGER, updated_at INTEGER);
      CREATE TABLE groups_order (group_id INTEGER PRIMARY KEY, display_order INTEGER);
      CREATE TABLE profiles (
        id INTEGER PRIMARY KEY, type TEXT, name TEXT, gid INTEGER,
        latency INTEGER, latency_at INTEGER, dl_speed TEXT, ul_speed TEXT,
        test_country TEXT, ip_out TEXT, outbound_json TEXT,
        traffic_dl INTEGER, traffic_up INTEGER, endpoint_json TEXT,
        service_checks TEXT, updated_at INTEGER
      );
      CREATE TABLE route_profiles (
        id INTEGER PRIMARY KEY, name TEXT, default_outbound_id INTEGER, is_raw INTEGER,
        raw_route TEXT, prevent_modifications INTEGER, is_remote INTEGER, remote_url TEXT,
        auto_update INTEGER, remote_last_update INTEGER, endpoint_profile_ids TEXT,
        inner_hop_endpoint_ids TEXT, dns_json TEXT, custom_dns INTEGER,
        source_gid INTEGER, remote_rules TEXT, display_order INTEGER
      );
      CREATE TABLE route_rules (
        route_profile_id INTEGER, rule_order INTEGER, name TEXT, type INTEGER,
        ip_cidr_json TEXT, ip_is_private INTEGER, process_name_json TEXT,
        process_path_regex_json TEXT, domain_json TEXT, domain_suffix_json TEXT,
        rule_set_json TEXT, outbound_id INTEGER, action TEXT, disabled INTEGER
      );
      CREATE TABLE entity_ids (profile_last_id INTEGER, group_last_id INTEGER, route_profile_last_id INTEGER);
      CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
      INSERT INTO entity_ids VALUES (0, 0, 0);
    `);
    db.close();

    fs.writeFileSync(path.join(tmpDir, "singbox-gaming.json"), JSON.stringify({ outbounds: [] }), "utf8");
    fs.writeFileSync(path.join(tmpDir, "singbox-work.json"), JSON.stringify({ outbounds: [] }), "utf8");

    const { candidates } = parseProxyUriList(
      "hysteria2://REPLACE_ME@198.51.100.10:30443/?sni=hy.example.com#EU-FI-Node",
    );
    const candidateById = new Map(candidates.map((c) => [c.id, c]));
    const bench = {
      allResults: [{ id: 1, httpsAvgMs: 40, dlMbps: 90, udp: { jitterMs: 1.5 } }],
    };

    const routingConfig = mergeRoutingConfig({
      directDomains: ["exact.example.com"],
      directDomainSuffixes: ["local", "lan"],
    });

    populateThroneDatabase(dbPath, {
      bench,
      valveCidrs: ["192.0.2.0/24"],
      candidateById,
      orderedNodeIds: [1],
      routingConfig,
      outDir: tmpDir,
    });

    const checkDb = new DatabaseSync(dbPath);
    const domainRule = checkDb
      .prepare("SELECT domain_json, domain_suffix_json FROM route_rules WHERE name = 'Direct Domains & Rule Sets'")
      .get();
    assert.deepEqual(JSON.parse(domainRule.domain_json), ["exact.example.com"]);
    assert.deepEqual(JSON.parse(domainRule.domain_suffix_json), ["local", "lan"]);
    checkDb.close();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("generateAllConfigs honors topLimit for VLESS nodes without capping at 3", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "throne-sdr-top5-"));
  try {
    const outDir = path.join(tmpDir, "generated");
    fs.mkdirSync(outDir, { recursive: true });

    const lines = [];
    const results = [];
    for (let i = 1; i <= 5; i++) {
      lines.push(
        `vless://00000000-0000-0000-0000-000000000000@203.0.113.${10 + i}:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=v${i}.example.com&fp=chrome&pbk=REPLACE_ME_${i}&type=tcp&packetEncoding=xudp#EU-Vless-${i}`,
      );
      results.push({
        id: i,
        type: "vless",
        httpsOk: 4,
        httpsAvgMs: 40 + i,
        dlMbps: 100 - i * 5,
        udp: { lossPct: 0, p95Ms: 50 + i, jitterMs: 2.0 },
        generalScore: 150 - i * 10,
        discordScore: 140 - i * 10,
      });
    }
    const nodesPath = path.join(tmpDir, "nodes.txt");
    fs.writeFileSync(nodesPath, lines.join("\n"), "utf8");
    fs.writeFileSync(
      path.join(outDir, "benchmark-latest.json"),
      JSON.stringify({
        topDiscordNodes: results.slice(0, 5),
        topGeneralAllNodes: results.slice(0, 5),
        topGeneralVlessNodes: results.slice(0, 5),
        allResults: results,
      }),
      "utf8",
    );

    const res = generateAllConfigs({
      input: nodesPath,
      outDir,
      singBoxExe: path.join(tmpDir, "missing-sing-box.exe"),
      topLimit: 5,
    });
    assert.equal(res.vlessCount, 5);
    const work = JSON.parse(fs.readFileSync(res.workPath, "utf8"));
    const workAuto = work.outbounds.find((o) => o.tag === "proxy-auto");
    assert.equal(workAuto.outbounds.length, 5);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
