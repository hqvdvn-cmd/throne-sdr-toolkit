import { execFileSync } from "node:child_process";
import fs from "node:fs";
import https from "node:https";
import path from "node:path";
import { aggregateRelaysToCidrs, collapseCidrs } from "./cidr.mjs";
import { detectPhysicalInterface, ensureDir, findSingBoxExe, resolveOutDir } from "./paths.mjs";

export const VALVE_SDR_APPS = [
  { appId: 1422450, name: "Deadlock" },
  { appId: 730, name: "CS2" },
  { appId: 570, name: "Dota 2" },
];

// Official Valve AS32590 core prefixes used as fallback/supplement
export const VALVE_CORE_CIDRS = [
  "155.133.224.0/19",
  "162.254.192.0/21",
  "185.25.180.0/22",
  "205.196.6.0/24",
  "208.64.200.0/22",
  "208.78.164.0/22",
];

function fetchJson(url, localAddress) {
  return new Promise((resolve, reject) => {
    const req = https.get(
      url,
      {
        timeout: 10000,
        ...(localAddress ? { localAddress } : {}),
        headers: { "User-Agent": "throne-sdr-toolkit/0.1" },
      },
      (res) => {
        if (res.statusCode !== 200) {
          res.resume();
          return reject(new Error(`HTTP ${res.statusCode} for ${url}`));
        }
        let body = "";
        res.setEncoding("utf8");
        res.on("data", (chunk) => {
          body += chunk;
        });
        res.on("end", () => {
          try {
            resolve(JSON.parse(body));
          } catch (err) {
            reject(err);
          }
        });
      },
    );
    req.on("timeout", () => {
      req.destroy();
      reject(new Error(`Timeout fetching ${url}`));
    });
    req.on("error", reject);
  });
}

export function extractRelayIpsFromSdrConfig(sdrJson) {
  const ips = new Set();
  const pops = sdrJson?.pops || {};
  for (const pop of Object.values(pops)) {
    const relays = pop?.relays || [];
    for (const relay of relays) {
      if (typeof relay?.ipv4 === "string" && /^\d+\.\d+\.\d+\.\d+$/.test(relay.ipv4)) {
        ips.add(relay.ipv4);
      }
    }
  }
  return [...ips];
}

export async function updateValveSdrRules({
  outDir,
  singBoxExe,
  includeCoreAs = true,
} = {}) {
  const resolvedOut = resolveOutDir(outDir);
  ensureDir(resolvedOut);
  const phys = detectPhysicalInterface();
  const allIps = new Set();
  const appStats = [];

  for (const app of VALVE_SDR_APPS) {
    const url = `https://api.steampowered.com/ISteamApps/GetSDRConfig/v1?appid=${app.appId}`;
    let data;
    try {
      data = await fetchJson(url, phys?.ipv4);
    } catch {
      data = await fetchJson(url, undefined);
    }
    const ips = extractRelayIpsFromSdrConfig(data);
    for (const ip of ips) allIps.add(ip);
    appStats.push({
      appId: app.appId,
      name: app.name,
      revision: data?.revision ?? null,
      relayCount: ips.length,
    });
  }

  // Group relay IPs to /24 (Valve allocates relays per POP /24) and merge with AS32590 core ranges
  const sdrCidrs = aggregateRelaysToCidrs([...allIps], 24);
  const combinedCidrs = collapseCidrs(
    includeCoreAs ? [...sdrCidrs, ...VALVE_CORE_CIDRS] : sdrCidrs,
  );

  const ruleSetSource = {
    version: 3,
    rules: [
      {
        ip_cidr: combinedCidrs,
      },
    ],
  };

  const jsonPath = path.join(resolvedOut, "valve-sdr.json");
  const srsPath = path.join(resolvedOut, "valve-sdr.srs");
  const txtPath = path.join(resolvedOut, "valve-sdr-cidrs.txt");
  const metaPath = path.join(resolvedOut, "valve-sdr-meta.json");

  fs.writeFileSync(jsonPath, JSON.stringify(ruleSetSource, null, 2) + "\n", "utf8");
  fs.writeFileSync(txtPath, combinedCidrs.join("\n") + "\n", "utf8");

  let compiledSrs = false;
  const sbExe = findSingBoxExe(singBoxExe);
  if (sbExe) {
    execFileSync(sbExe, ["rule-set", "compile", "--output", srsPath, jsonPath], {
      stdio: "pipe",
    });
    compiledSrs = fs.existsSync(srsPath);
  }

  const meta = {
    updatedAtUtc: new Date().toISOString(),
    apps: appStats,
    uniqueRelayIps: allIps.size,
    sdrCollapsedCidrs: sdrCidrs.length,
    totalCidrs: combinedCidrs.length,
    compiledSrs,
    files: {
      jsonPath: path.basename(jsonPath),
      srsPath: compiledSrs ? path.basename(srsPath) : null,
      txtPath: path.basename(txtPath),
    },
  };
  fs.writeFileSync(metaPath, JSON.stringify(meta, null, 2) + "\n", "utf8");
  return { meta, cidrs: combinedCidrs };
}
