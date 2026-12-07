import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { collapseCidrs } from "./cidr.mjs";
import { loadCandidatesFromSource, toShareLink, toSingBoxOutbound } from "./node-parser.mjs";
import { ensureDir, findSingBoxExe, findThroneDir, resolveOutDir } from "./paths.mjs";
import { DEFAULT_PRIVATE_CIDRS, loadRoutingConfig, mergeRoutingConfig } from "./routing-config.mjs";

export function isAliveNodeResult(r) {
  if (!r || typeof r !== "object") return false;
  if (typeof r.httpsOk === "number") {
    return r.httpsOk >= 2 && (r.dlMbps ?? 0) > 5;
  }
  return Boolean(r.alive) && (r.generalScore ?? -1) > 0;
}

export function selectTopVlessNodes(bench, limit = 5) {
  if (Array.isArray(bench.topGeneralVlessNodes) && bench.topGeneralVlessNodes.length > 0) {
    return bench.topGeneralVlessNodes.slice(0, limit);
  }
  return (bench.allResults || [])
    .filter((r) => r.type === "vless" && isAliveNodeResult(r))
    .sort((a, b) => (b.generalScore ?? -Infinity) - (a.generalScore ?? -Infinity))
    .slice(0, limit);
}

export function buildSingBoxConfig({
  preset = "gaming",
  topDiscordNodes,
  topGeneralNodes,
  topVlessNodes = [],
  candidateById,
  valveCidrs = [],
  valveSrsPath = null,
  routingConfig = mergeRoutingConfig({}),
  outDir = "generated",
}) {
  const uniqueIds = new Set([
    ...topDiscordNodes.map((n) => n.id),
    ...topGeneralNodes.map((n) => n.id),
    ...topVlessNodes.map((n) => n.id),
  ]);

  const nodeOutbounds = [];
  const tagById = new Map();

  for (const id of uniqueIds) {
    const c = candidateById.get(id);
    if (!c) continue;
    const shortTag = `${c.type === "hysteria2" ? "hy2" : "vless"}-${c.id}`;
    const ob = toSingBoxOutbound(c.raw, shortTag);
    if (!ob) continue;
    nodeOutbounds.push(ob);
    tagById.set(id, shortTag);
  }

  const discordTags = topDiscordNodes.map((n) => tagById.get(n.id)).filter(Boolean);
  const generalTags = topGeneralNodes.map((n) => tagById.get(n.id)).filter(Boolean);
  const vlessTags = topVlessNodes.map((n) => tagById.get(n.id)).filter(Boolean);
  const allNodeTags = [...tagById.values()];

  if (allNodeTags.length === 0) {
    throw new Error("No valid outbounds available to build sing-box config.");
  }

  const proxyAutoTags =
    preset === "work" && vlessTags.length > 0
      ? vlessTags
      : generalTags.length > 0
        ? generalTags
        : allNodeTags;

  const routeExcludeAddress = collapseCidrs([
    ...DEFAULT_PRIVATE_CIDRS,
    ...routingConfig.excludeCidrs,
    ...valveCidrs,
  ]);

  const ruleSets = [];
  const hasValveSrs = Boolean(valveSrsPath && fs.existsSync(valveSrsPath));
  if (hasValveSrs) {
    ruleSets.push({
      tag: "valve-sdr",
      type: "local",
      format: "binary",
      path: valveSrsPath.replace(/\\/g, "/"),
    });
  }

  const directRuleSetTags = [];
  const dnsDirectRuleSetTags = [];
  const customOutboundRuleSets = new Map();

  for (const rs of routingConfig.ruleSets) {
    const entry = {
      tag: rs.tag,
      type: rs.type,
      format: rs.format,
      ...(rs.url ? { url: rs.url } : {}),
      ...(rs.path ? { path: rs.path.replace(/\\/g, "/") } : {}),
      ...(rs.download_detour ? { download_detour: rs.download_detour } : {}),
      ...(rs.update_interval ? { update_interval: rs.update_interval } : {}),
    };
    ruleSets.push(entry);

    if (rs.outbound === "direct") {
      directRuleSetTags.push(rs.tag);
    } else if (rs.outbound) {
      if (!customOutboundRuleSets.has(rs.outbound)) {
        customOutboundRuleSets.set(rs.outbound, []);
      }
      customOutboundRuleSets.get(rs.outbound).push(rs.tag);
    }
    if (rs.dnsDirect) {
      dnsDirectRuleSetTags.push(rs.tag);
    }
  }

  const routeRules = [
    { action: "sniff" },
    { protocol: "dns", action: "hijack-dns" },
    { ip_is_private: true, outbound: "direct" },
  ];

  if (routingConfig.excludeCidrs.length > 0) {
    routeRules.push({
      ip_cidr: routingConfig.excludeCidrs,
      outbound: "direct",
    });
  }

  if (hasValveSrs) {
    routeRules.push({ rule_set: ["valve-sdr"], outbound: "direct" });
  } else if (valveCidrs.length > 0) {
    routeRules.push({ ip_cidr: valveCidrs, outbound: "direct" });
  }

  if (routingConfig.directProcessNames.length > 0) {
    routeRules.push({
      process_name: routingConfig.directProcessNames,
      outbound: "direct",
    });
  }

  if (routingConfig.directProcessPathRegex.length > 0) {
    routeRules.push({
      process_path_regex: routingConfig.directProcessPathRegex,
      outbound: "direct",
    });
  }

  if (routingConfig.directDomains.length > 0) {
    routeRules.push({
      domain: routingConfig.directDomains,
      outbound: "direct",
    });
  }

  if (routingConfig.directDomainSuffixes.length > 0) {
    routeRules.push({
      domain_suffix: routingConfig.directDomainSuffixes,
      outbound: "direct",
    });
  }

  if (directRuleSetTags.length > 0) {
    routeRules.push({
      rule_set: directRuleSetTags,
      outbound: "direct",
    });
  }

  for (const [outboundTag, tags] of customOutboundRuleSets.entries()) {
    routeRules.push({
      rule_set: tags,
      outbound: outboundTag,
    });
  }

  if (routingConfig.discordProcessNames.length > 0) {
    routeRules.push({
      process_name: routingConfig.discordProcessNames,
      outbound: "discord-auto",
    });
  }

  if (routingConfig.discordDomainSuffixes.length > 0) {
    routeRules.push({
      domain_suffix: routingConfig.discordDomainSuffixes,
      outbound: "discord-auto",
    });
  }

  if (routingConfig.discordIpCidrs.length > 0) {
    routeRules.push({
      ip_cidr: routingConfig.discordIpCidrs,
      outbound: "discord-auto",
    });
  }

  const dnsRules = [];
  if (routingConfig.directDomains.length > 0) {
    dnsRules.push({
      domain: routingConfig.directDomains,
      action: "route",
      server: "dns-direct",
    });
  }
  if (routingConfig.directDomainSuffixes.length > 0) {
    dnsRules.push({
      domain_suffix: routingConfig.directDomainSuffixes,
      action: "route",
      server: "dns-direct",
    });
  }
  if (dnsDirectRuleSetTags.length > 0) {
    dnsRules.push({
      rule_set: dnsDirectRuleSetTags,
      action: "route",
      server: "dns-direct",
    });
  }

  const routeSection = {
    rules: routeRules,
    ...(ruleSets.length > 0 ? { rule_set: ruleSets } : {}),
    final: "proxy",
    auto_detect_interface: true,
    default_domain_resolver: "dns-direct",
  };

  return {
    log: {
      level: "warn",
      timestamp: true,
    },
    dns: {
      servers: [
        routingConfig.directDnsSingBox,
        routingConfig.remoteDnsSingBox,
      ],
      ...(dnsRules.length > 0 ? { rules: dnsRules } : {}),
      final: "dns-remote",
      strategy: "prefer_ipv4",
      optimistic: true,
    },
    inbounds: [
      {
        type: "tun",
        tag: "tun-in",
        interface_name: "throne-sdr-tun",
        address: ["172.19.0.1/30"],
        mtu: 1420,
        auto_route: true,
        strict_route: false,
        route_exclude_address: routeExcludeAddress,
      },
      {
        type: "mixed",
        tag: "mixed-in",
        listen: "127.0.0.1",
        listen_port: 2080,
      },
    ],
    outbounds: [
      {
        type: "selector",
        tag: "proxy",
        outbounds: ["proxy-auto", "discord-auto", ...allNodeTags],
        default: "proxy-auto",
        interrupt_exist_connections: true,
      },
      {
        type: "urltest",
        tag: "proxy-auto",
        outbounds: proxyAutoTags,
        url: "https://www.gstatic.com/generate_204",
        interval: "3m",
        tolerance: 30,
        interrupt_exist_connections: true,
      },
      {
        type: "urltest",
        tag: "discord-auto",
        outbounds: discordTags.length > 0 ? discordTags : allNodeTags,
        url: "https://www.gstatic.com/generate_204",
        interval: "3m",
        tolerance: 25,
        interrupt_exist_connections: true,
      },
      ...nodeOutbounds,
      {
        type: "direct",
        tag: "direct",
      },
    ],
    route: routeSection,
    experimental: {
      cache_file: {
        enabled: true,
        path: path.join(outDir, `cache-${preset}.db`).replace(/\\/g, "/"),
      },
      clash_api: {
        external_controller: "127.0.0.1:9090",
      },
    },
  };
}

export function generateAllConfigs({
  input,
  nekoBoxDir,
  groupName,
  configPath,
  outDir,
  singBoxExe,
  throneDir,
  directDns,
  includeRegex,
  excludeRegex,
  topLimit = 5,
} = {}) {
  const resolvedOut = resolveOutDir(outDir);
  ensureDir(resolvedOut);

  const { config: routingConfig } = loadRoutingConfig(configPath, {
    directDns,
    includeRegex,
    excludeRegex,
  });

  const benchPath = path.join(resolvedOut, "benchmark-latest.json");
  if (!fs.existsSync(benchPath)) {
    throw new Error(`benchmark-latest.json not found in ${resolvedOut}. Run "npm run bench" first.`);
  }
  const bench = JSON.parse(fs.readFileSync(benchPath, "utf8"));

  const valveTxtPath = path.join(resolvedOut, "valve-sdr-cidrs.txt");
  const valveSrsPath = path.join(resolvedOut, "valve-sdr.srs");
  const valveCidrs = fs.existsSync(valveTxtPath)
    ? fs.readFileSync(valveTxtPath, "utf8").split(/\r?\n/).map((s) => s.trim()).filter(Boolean)
    : [];

  const { candidates } = loadCandidatesFromSource({
    input,
    nekoBoxDir,
    groupName,
    nodeFilter: routingConfig.nodeFilter,
    dedupeByEndpoint: true,
  });
  const candidateById = new Map(candidates.map((c) => [c.id, c]));

  const topDiscord = (bench.topDiscordNodes || []).slice(0, topLimit);
  const topGeneral = (bench.topGeneralAllNodes || []).slice(0, topLimit);
  const topVless = selectTopVlessNodes(bench, topLimit);

  const gamingCfg = buildSingBoxConfig({
    preset: "gaming",
    topDiscordNodes: topDiscord,
    topGeneralNodes: topGeneral,
    topVlessNodes: topVless,
    candidateById,
    valveCidrs,
    valveSrsPath,
    routingConfig,
    outDir: resolvedOut,
  });

  const workCfg = buildSingBoxConfig({
    preset: "work",
    topDiscordNodes: topDiscord,
    topGeneralNodes: topGeneral,
    topVlessNodes: topVless,
    candidateById,
    valveCidrs,
    valveSrsPath,
    routingConfig,
    outDir: resolvedOut,
  });

  const gamingPath = path.join(resolvedOut, "singbox-gaming.json");
  const workPath = path.join(resolvedOut, "singbox-work.json");
  fs.writeFileSync(gamingPath, JSON.stringify(gamingCfg, null, 2) + "\n", "utf8");
  fs.writeFileSync(workPath, JSON.stringify(workCfg, null, 2) + "\n", "utf8");

  const orderedIds = [];
  for (const n of [...topDiscord, ...topGeneral, ...topVless]) {
    if (!orderedIds.includes(n.id)) orderedIds.push(n.id);
  }
  const shareLines = [];
  const summaryRows = [];
  for (const id of orderedIds) {
    const c = candidateById.get(id);
    const stat = (bench.allResults || []).find((r) => r.id === id);
    if (!c || !stat) continue;
    const tag = `[${stat.dlMbps}Mbps|UDP ${stat.udp?.jitterMs ?? "-"}ms] ${c.name}`;
    const link = toShareLink(c.raw, tag);
    if (link) shareLines.push(link);
    const safeName = c.name.replace(/\|/g, "·");
    summaryRows.push(
      `| #${id} | ${c.type} | ${safeName} | ${stat.dlMbps} Mbps | ${stat.httpsAvgMs} ms | ${stat.udp?.lossPct ?? "-"}% / ${stat.udp?.p95Ms ?? "-"} ms / ${stat.udp?.jitterMs ?? "-"} ms |`,
    );
  }
  const sharePath = path.join(resolvedOut, "throne-top-nodes.txt");
  fs.writeFileSync(sharePath, shareLines.join("\n") + "\n", "utf8");

  const sbExe = findSingBoxExe(singBoxExe);
  const checks = {};
  if (sbExe) {
    for (const [label, cfgPath] of [["gaming", gamingPath], ["work", workPath]]) {
      execFileSync(sbExe, ["check", "-c", cfgPath], { stdio: "pipe" });
      checks[label] = "PASS";
    }
  }

  const detectedThroneDir = findThroneDir(throneDir);
  const relOut = path.relative(process.cwd(), resolvedOut).replace(/\\/g, "/") || "generated";
  const relThrone = detectedThroneDir
    ? path.relative(process.cwd(), detectedThroneDir).replace(/\\/g, "/")
    : "runtime/Throne";

  const guide = `# Throne 1.4.5 + throne-sdr-toolkit Setup Guide

Generated: ${new Date().toISOString()}

## Benchmarked Top Nodes

| ID | Type | Name | DL Speed | HTTPS avg | UDP 1200B (loss / p95 / jitter) |
|---|---|---|---|---|---|
${summaryRows.join("\n")}

## Quick Start in Throne 1.4.5

Throne directory: \`${relThrone}\`

### Option 1: Full sing-box config (single profile)
1. Launch \`Throne.exe\`.
2. Open **New Profile** -> **Custom (Full sing-box config)** and paste one of:
   - Gaming + Discord: \`${relOut}/singbox-gaming.json\` (\`proxy-auto\` = top overall nodes, \`discord-auto\` = lowest UDP jitter nodes, plus VLESS XUDP fallback in selector)
   - Work / TCP stability: \`${relOut}/singbox-work.json\` (\`proxy-auto\` = top VLESS XUDP nodes, \`discord-auto\` = lowest UDP jitter nodes)
3. Enable **TUN Mode** and start the profile.
   - Valve SDR (${valveCidrs.length} CIDRs) and configured \`excludeCidrs\` bypass TUN at L3 via \`route_exclude_address\`.
   - Discord traffic routes through \`discord-auto\`.
   - DNS runs with \`optimistic: true\`, direct DNS \`${routingConfig.directDnsServer}\`, remote DNS \`${routingConfig.remoteDnsThroneUrl}\`.

### Option 2: Native Throne GUI profiles + Auto Selector
1. Copy lines from \`${relOut}/throne-top-nodes.txt\` and press \`Ctrl+V\` in Throne, or run \`npm run throne\` to populate \`throne.db\` directly.
2. In **VPN / TUN Settings**: \`MTU = 1420\`, \`Enable Tun Routing = ON\`, \`Strict Route = OFF\`, \`Log Level = warn\`.
3. In **DNS Settings**: enable \`Optimistic DNS\`, \`Timeout = 3s\`, Direct DNS \`${routingConfig.directDnsThroneUrl}\`, Remote DNS \`${routingConfig.remoteDnsThroneUrl}\`.

## Refresh Pipeline
\`\`\`powershell
npm run all
\`\`\`
`;
  const guidePath = path.join(resolvedOut, "throne-setup-guide.md");
  fs.writeFileSync(guidePath, guide, "utf8");

  return {
    gamingPath,
    workPath,
    sharePath,
    guidePath,
    nodeCount: orderedIds.length,
    vlessCount: topVless.length,
    valveCidrCount: valveCidrs.length,
    checks,
  };
}
