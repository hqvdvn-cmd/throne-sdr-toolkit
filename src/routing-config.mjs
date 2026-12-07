import fs from "node:fs";
import net from "node:net";
import { cidrToRange } from "./cidr.mjs";
import { resolveConfigPath } from "./paths.mjs";

export const DEFAULT_PRIVATE_CIDRS = [
  "10.0.0.0/8",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.168.0.0/16",
];

export const DEFAULT_THRONE_EXTRA_PRIVATE_RANGES = [
  "224.0.0.0/4",
  "fc00::/7",
  "fe80::/10",
  "ff00::/8",
];

export const DEFAULT_ROUTING_CONFIG = {
  throneGroupName: "SDR Toolkit",
  throneRouteName: "SDR Toolkit — Valve L3 Bypass",
  directDns: "1.1.1.1",
  remoteDns: {
    type: "https",
    server: "1.1.1.1",
  },
  directProcessNames: [
    "deadlock.exe",
    "cs2.exe",
    "dota2.exe",
    "steam.exe",
    "steamwebhelper.exe",
  ],
  directProcessPathRegex: [],
  directDomains: [],
  directDomainSuffixes: [],
  excludeCidrs: [],
  discordProcessNames: [
    "Discord.exe",
    "discord.exe",
  ],
  discordDomainSuffixes: [
    "discord.com",
    "discordapp.com",
    "discordapp.net",
    "discord.gg",
    "discord.media",
    "discordcdn.com",
    "discordstatus.com",
  ],
  discordIpCidrs: [],
  ruleSets: [],
  nodeFilter: {
    includeRegex: [],
    excludeRegex: [],
  },
};

function dedupeStrings(list) {
  const out = [];
  const seen = new Set();
  for (const item of list) {
    const val = String(item).trim();
    if (!val || seen.has(val)) continue;
    seen.add(val);
    out.push(val);
  }
  return out;
}

function assertStringArray(val, fieldName) {
  if (!Array.isArray(val) || !val.every((x) => typeof x === "string")) {
    throw new Error(`Invalid routing config: "${fieldName}" must be an array of strings.`);
  }
}

export function normalizeDirectDns(directDns) {
  if (typeof directDns !== "string" || !directDns.trim()) {
    throw new Error('Invalid routing config: "directDns" must be a non-empty string.');
  }
  const raw = directDns.trim();
  if (/^[a-z]+:\/\//i.test(raw)) {
    let u;
    try {
      u = new URL(raw);
    } catch (err) {
      throw new Error(`Invalid routing config: "directDns" ("${raw}") is not a valid URL: ${err.message}`);
    }
    const server = u.hostname.replace(/^\[|\]$/g, "");
    if (!net.isIP(server)) {
      throw new Error(
        `Invalid routing config: "directDns" must point to an IP address instead of a domain name ("${server}"). Use an IP such as "1.1.1.1" or "https://1.1.1.1/dns-query" (sing-box 1.14 requires an IP for default_domain_resolver).`,
      );
    }
    const port = u.port ? Number(u.port) : undefined;
    const type = u.protocol.replace(":", "").toLowerCase();
    return {
      singBox: {
        type: type === "udp" || type === "tcp" || type === "https" || type === "tls" ? type : "udp",
        tag: "dns-direct",
        server,
        ...(port ? { server_port: port } : {}),
        ...(type === "https" && u.pathname && u.pathname !== "/" ? { path: u.pathname } : {}),
      },
      server,
      throneUrl: raw,
    };
  }
  const server = raw.replace(/^\[|\]$/g, "");
  if (!net.isIP(server)) {
    throw new Error(
      `Invalid routing config: "directDns" must be an IP address instead of a domain name ("${raw}"). Use an IP such as "1.1.1.1" or "https://1.1.1.1/dns-query" (sing-box 1.14 requires an IP for default_domain_resolver).`,
    );
  }
  const throneHost = server.includes(":") ? `[${server}]` : server;
  return {
    singBox: {
      type: "udp",
      tag: "dns-direct",
      server,
    },
    server,
    throneUrl: `udp://${throneHost}`,
  };
}

export function normalizeRemoteDns(remoteDns) {
  if (typeof remoteDns === "string" && remoteDns.trim()) {
    const raw = remoteDns.trim();
    const u = new URL(/^[a-z]+:\/\//i.test(raw) ? raw : `https://${raw}/dns-query`);
    const type = u.protocol.replace(":", "").toLowerCase();
    const server = u.hostname.replace(/^\[|\]$/g, "");
    const serverPort = u.port ? Number(u.port) : undefined;
    const pathVal = u.pathname && u.pathname !== "/" ? u.pathname : undefined;
    return {
      singBox: {
        type,
        tag: "dns-remote",
        server,
        ...(serverPort ? { server_port: serverPort } : {}),
        ...(type === "https" && pathVal && pathVal !== "/dns-query" ? { path: pathVal } : {}),
        detour: "proxy-auto",
      },
      throneUrl: raw.includes("://") ? raw : `https://${server}/dns-query`,
    };
  }

  if (remoteDns && typeof remoteDns === "object" && !Array.isArray(remoteDns)) {
    const type = String(remoteDns.type || "https").toLowerCase();
    const server = String(remoteDns.server || "").trim();
    if (!server) {
      throw new Error('Invalid routing config: "remoteDns.server" must be a non-empty string.');
    }
    const serverPort = remoteDns.server_port ? Number(remoteDns.server_port) : undefined;
    const pathVal = typeof remoteDns.path === "string" && remoteDns.path.trim() ? remoteDns.path.trim() : undefined;
    const singBox = {
      type,
      tag: "dns-remote",
      server,
      ...(serverPort ? { server_port: serverPort } : {}),
      ...(pathVal ? { path: pathVal } : {}),
      detour: remoteDns.detour || "proxy-auto",
    };
    const portSuffix = serverPort ? `:${serverPort}` : "";
    const throneUrl =
      type === "https"
        ? `https://${server}${portSuffix}${pathVal || "/dns-query"}`
        : `${type}://${server}${portSuffix}`;
    return { singBox, throneUrl };
  }

  throw new Error('Invalid routing config: "remoteDns" must be a sing-box 1.14 DNS object or URL string.');
}

function validateRuleSets(ruleSets) {
  if (!Array.isArray(ruleSets)) {
    throw new Error('Invalid routing config: "ruleSets" must be an array.');
  }
  return ruleSets.map((rs, idx) => {
    if (!rs || typeof rs !== "object" || typeof rs.tag !== "string" || !rs.tag.trim()) {
      throw new Error(`Invalid routing config: ruleSets[${idx}] must have a non-empty string "tag".`);
    }
    const type = rs.type || (rs.url ? "remote" : "local");
    if (type !== "remote" && type !== "local") {
      throw new Error(`Invalid routing config: ruleSets[${idx}].type must be "remote" or "local".`);
    }
    if (type === "remote" && (!rs.url || typeof rs.url !== "string")) {
      throw new Error(`Invalid routing config: remote ruleSets[${idx}] requires "url".`);
    }
    if (type === "local" && (!rs.path || typeof rs.path !== "string")) {
      throw new Error(`Invalid routing config: local ruleSets[${idx}] requires "path".`);
    }
    return {
      tag: rs.tag.trim(),
      type,
      format: rs.format || "binary",
      ...(rs.url ? { url: rs.url } : {}),
      ...(rs.path ? { path: rs.path } : {}),
      ...(rs.download_detour ? { download_detour: rs.download_detour } : type === "remote" ? { download_detour: "proxy-auto" } : {}),
      ...(rs.update_interval ? { update_interval: rs.update_interval } : type === "remote" ? { update_interval: "7d" } : {}),
      outbound: rs.outbound || "direct",
      dnsDirect: Boolean(rs.dnsDirect),
    };
  });
}

export function mergeRoutingConfig(userConfig = {}, overrides = {}) {
  if (!userConfig || typeof userConfig !== "object" || Array.isArray(userConfig)) {
    throw new Error("Invalid routing config: root JSON value must be an object.");
  }

  const replaceDefaults = Boolean(userConfig.replaceDefaults);
  const mergeList = (base, extra, fieldName) => {
    if (extra === undefined) return [...base];
    assertStringArray(extra, fieldName);
    return replaceDefaults ? dedupeStrings(extra) : dedupeStrings([...base, ...extra]);
  };

  const throneGroupName =
    userConfig.throneGroupName !== undefined
      ? String(userConfig.throneGroupName).trim() || DEFAULT_ROUTING_CONFIG.throneGroupName
      : DEFAULT_ROUTING_CONFIG.throneGroupName;

  const throneRouteName =
    userConfig.throneRouteName !== undefined
      ? String(userConfig.throneRouteName).trim() || DEFAULT_ROUTING_CONFIG.throneRouteName
      : DEFAULT_ROUTING_CONFIG.throneRouteName;

  const directDnsRaw = overrides.directDns || userConfig.directDns || DEFAULT_ROUTING_CONFIG.directDns;
  const directDnsParsed = normalizeDirectDns(directDnsRaw);
  const remoteDnsParsed = normalizeRemoteDns(userConfig.remoteDns ?? DEFAULT_ROUTING_CONFIG.remoteDns);

  const directProcessNames = mergeList(
    DEFAULT_ROUTING_CONFIG.directProcessNames,
    userConfig.directProcessNames,
    "directProcessNames",
  );
  const directProcessPathRegex = mergeList(
    DEFAULT_ROUTING_CONFIG.directProcessPathRegex,
    userConfig.directProcessPathRegex,
    "directProcessPathRegex",
  );
  const directDomains = mergeList(
    DEFAULT_ROUTING_CONFIG.directDomains,
    userConfig.directDomains,
    "directDomains",
  );
  const directDomainSuffixes = mergeList(
    DEFAULT_ROUTING_CONFIG.directDomainSuffixes,
    userConfig.directDomainSuffixes,
    "directDomainSuffixes",
  );
  const excludeCidrs = mergeList(
    DEFAULT_ROUTING_CONFIG.excludeCidrs,
    userConfig.excludeCidrs,
    "excludeCidrs",
  );
  const discordProcessNames = mergeList(
    DEFAULT_ROUTING_CONFIG.discordProcessNames,
    userConfig.discordProcessNames,
    "discordProcessNames",
  );
  const discordDomainSuffixes = mergeList(
    DEFAULT_ROUTING_CONFIG.discordDomainSuffixes,
    userConfig.discordDomainSuffixes,
    "discordDomainSuffixes",
  );
  const discordIpCidrs = mergeList(
    DEFAULT_ROUTING_CONFIG.discordIpCidrs,
    userConfig.discordIpCidrs,
    "discordIpCidrs",
  );

  for (const cidr of [...excludeCidrs, ...discordIpCidrs]) {
    cidrToRange(cidr);
  }

  const ruleSets = validateRuleSets(userConfig.ruleSets ?? DEFAULT_ROUTING_CONFIG.ruleSets);

  const nf = userConfig.nodeFilter ?? DEFAULT_ROUTING_CONFIG.nodeFilter;
  if (!nf || typeof nf !== "object" || Array.isArray(nf)) {
    throw new Error('Invalid routing config: "nodeFilter" must be an object.');
  }
  const includeRegex = dedupeStrings([
    ...(nf.includeRegex !== undefined ? (assertStringArray(nf.includeRegex, "nodeFilter.includeRegex"), nf.includeRegex) : []),
    ...(overrides.includeRegex || []),
  ]);
  const excludeRegex = dedupeStrings([
    ...(nf.excludeRegex !== undefined ? (assertStringArray(nf.excludeRegex, "nodeFilter.excludeRegex"), nf.excludeRegex) : []),
    ...(overrides.excludeRegex || []),
  ]);

  for (const pat of [...includeRegex, ...excludeRegex]) {
    try {
      new RegExp(pat, "i");
    } catch (err) {
      throw new Error(`Invalid regex in nodeFilter ("${pat}"): ${err.message}`);
    }
  }

  return {
    throneGroupName,
    throneRouteName,
    directDns: directDnsRaw,
    directDnsServer: directDnsParsed.server,
    directDnsSingBox: directDnsParsed.singBox,
    directDnsThroneUrl: directDnsParsed.throneUrl,
    remoteDns: userConfig.remoteDns ?? DEFAULT_ROUTING_CONFIG.remoteDns,
    remoteDnsSingBox: remoteDnsParsed.singBox,
    remoteDnsThroneUrl: remoteDnsParsed.throneUrl,
    directProcessNames,
    directProcessPathRegex,
    directDomains,
    directDomainSuffixes,
    excludeCidrs,
    discordProcessNames,
    discordDomainSuffixes,
    discordIpCidrs,
    ruleSets,
    nodeFilter: {
      includeRegex,
      excludeRegex,
    },
  };
}

export function loadRoutingConfig(explicitConfigPath = null, overrides = {}) {
  const hasExplicit = Boolean(explicitConfigPath || process.env.THRONE_SDR_CONFIG);
  const resolved = resolveConfigPath(explicitConfigPath);
  if (hasExplicit && (!resolved || !fs.existsSync(resolved))) {
    const source = explicitConfigPath ? "--config" : "THRONE_SDR_CONFIG";
    throw new Error(`Routing config file (${source}) not found: ${resolved}`);
  }
  let userConfig = {};
  if (resolved && fs.existsSync(resolved)) {
    const rawText = fs.readFileSync(resolved, "utf8");
    try {
      userConfig = JSON.parse(rawText);
    } catch (err) {
      throw new Error(`Failed to parse routing config JSON at ${resolved}: ${err.message}`);
    }
  }
  const config = mergeRoutingConfig(userConfig, overrides);
  return {
    configPath: resolved && fs.existsSync(resolved) ? resolved : null,
    config,
  };
}
