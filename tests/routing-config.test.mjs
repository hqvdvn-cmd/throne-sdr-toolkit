import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { buildBenchmarkDnsServer } from "../src/benchmark.mjs";
import { REPO_ROOT } from "../src/paths.mjs";
import { loadRoutingConfig, mergeRoutingConfig, normalizeDirectDns } from "../src/routing-config.mjs";

test("Default routing config has safe universal defaults without personal or regional hardcodes", () => {
  const cfg = mergeRoutingConfig({});
  assert.equal(cfg.throneGroupName, "SDR Toolkit");
  assert.equal(cfg.directDnsServer, "1.1.1.1");
  assert.equal(cfg.directDnsThroneUrl, "udp://1.1.1.1");
  assert.deepEqual(cfg.remoteDnsSingBox, {
    type: "https",
    tag: "dns-remote",
    server: "1.1.1.1",
    detour: "proxy-auto",
  });
  assert.equal(cfg.remoteDnsThroneUrl, "https://1.1.1.1/dns-query");
  assert.ok(cfg.directProcessNames.includes("deadlock.exe"));
  assert.ok(cfg.directProcessNames.includes("cs2.exe"));
  assert.ok(cfg.directProcessNames.includes("dota2.exe"));
  assert.ok(cfg.directProcessNames.includes("steam.exe"));
  assert.ok(cfg.discordProcessNames.includes("discord.exe"));
  assert.deepEqual(cfg.directDomains, []);
  assert.deepEqual(cfg.directDomainSuffixes, []);
  assert.deepEqual(cfg.directProcessPathRegex, []);
  assert.deepEqual(cfg.excludeCidrs, []);
  assert.deepEqual(cfg.ruleSets, []);
  assert.deepEqual(cfg.nodeFilter, { includeRegex: [], excludeRegex: [] });
});

test("examples/routing.example.json loads cleanly and merges with defaults", () => {
  const examplePath = path.join(REPO_ROOT, "examples", "routing.example.json");
  const { config } = loadRoutingConfig(examplePath);
  assert.equal(config.directDnsServer, "1.1.1.1");
  assert.ok(config.excludeCidrs.includes("100.64.0.0/10"));
  assert.ok(config.directDomains.includes("example.com"));
  assert.ok(config.directProcessNames.includes("deadlock.exe"));
  assert.ok(config.directProcessNames.includes("tailscaled.exe"));
  assert.ok(config.directProcessNames.includes("factorio.exe"));
  assert.deepEqual(config.nodeFilter.includeRegex, ["EU|DE|FI|NL|SE"]);
  assert.deepEqual(config.nodeFilter.excludeRegex, ["relay|bridge|expired"]);
});

test("examples/routing.ru.example.json loads regional RU split-tunneling preset", () => {
  const ruPath = path.join(REPO_ROOT, "examples", "routing.ru.example.json");
  const { config } = loadRoutingConfig(ruPath);
  assert.equal(config.directDnsServer, "77.88.8.8");
  assert.ok(config.directDomainSuffixes.includes("ru"));
  assert.ok(config.directDomainSuffixes.includes("su"));
  assert.ok(config.directDomainSuffixes.includes("xn--p1ai"));
  assert.deepEqual(
    config.ruleSets.map((r) => r.tag),
    ["geosite-category-ru", "geoip-ru"],
  );
  assert.equal(config.ruleSets[0].dnsDirect, true);
  assert.equal(config.ruleSets[1].dnsDirect, false);
});

test("Routing config rejects invalid CIDRs and invalid nodeFilter regexes", () => {
  assert.throws(() => mergeRoutingConfig({ excludeCidrs: ["not-a-cidr"] }));
  assert.throws(() => mergeRoutingConfig({ nodeFilter: { includeRegex: ["[unclosed"] } }));
});

test("normalizeDirectDns rejects domain names and accepts IPv4/IPv6 addresses and DoH/DoT URLs", () => {
  assert.throws(() => normalizeDirectDns("dns.google"), /IP address/i);
  assert.throws(() => normalizeDirectDns("https://dns.google/dns-query"), /IP address/i);
  assert.throws(() => normalizeDirectDns("tls://one.one.one.one"), /IP address/i);

  const doh = normalizeDirectDns("https://1.1.1.1:8443/custom-dns");
  assert.deepEqual(doh.singBox, {
    type: "https",
    tag: "dns-direct",
    server: "1.1.1.1",
    server_port: 8443,
    path: "/custom-dns",
  });
  assert.equal(doh.throneUrl, "https://1.1.1.1:8443/custom-dns");

  const ipv6 = normalizeDirectDns("2001:4860:4860::8888");
  assert.equal(ipv6.server, "2001:4860:4860::8888");
  assert.equal(ipv6.throneUrl, "udp://[2001:4860:4860::8888]");

  const cfg = mergeRoutingConfig({ directDns: "https://1.1.1.1:8443/custom-dns" });
  const benchDns = buildBenchmarkDnsServer(cfg, { interfaceName: "Ethernet", ipv4: "192.0.2.2" });
  assert.deepEqual(benchDns, {
    type: "https",
    tag: "dns-direct",
    server: "1.1.1.1",
    server_port: 8443,
    path: "/custom-dns",
    bind_interface: "Ethernet",
    inet4_bind_address: "192.0.2.2",
  });
});

test("loadRoutingConfig throws when THRONE_SDR_CONFIG points to a non-existent file", () => {
  const missingPath = path.join(os.tmpdir(), `throne-sdr-missing-${Date.now()}.json`);
  const prev = process.env.THRONE_SDR_CONFIG;
  process.env.THRONE_SDR_CONFIG = missingPath;
  try {
    assert.throws(() => loadRoutingConfig(), /THRONE_SDR_CONFIG/);
  } finally {
    if (prev === undefined) delete process.env.THRONE_SDR_CONFIG;
    else process.env.THRONE_SDR_CONFIG = prev;
  }
});

test("cli.mjs loads throne-db.mjs dynamically and package.json requires Node.js >=22.13.0", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "package.json"), "utf8"));
  assert.equal(pkg.engines.node, ">=22.13.0");

  const cliSrc = fs.readFileSync(path.join(REPO_ROOT, "src", "cli.mjs"), "utf8");
  assert.ok(!/^import\s+.*throne-db\.mjs/m.test(cliSrc));
  assert.ok(cliSrc.includes('await import("./throne-db.mjs")'));

  const helpOut = execFileSync(process.execPath, [path.join(REPO_ROOT, "src", "cli.mjs"), "--help"], {
    encoding: "utf8",
  });
  assert.ok(helpOut.includes("throne-sdr-toolkit"));
});
