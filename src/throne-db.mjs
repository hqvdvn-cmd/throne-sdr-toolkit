import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { selectTopVlessNodes } from "./generate-configs.mjs";
import { loadCandidatesFromSource, toSingBoxOutbound } from "./node-parser.mjs";
import { ensureDir, findSingBoxExe, findThroneDir, resolveOutDir } from "./paths.mjs";
import {
  DEFAULT_PRIVATE_CIDRS,
  DEFAULT_THRONE_EXTRA_PRIVATE_RANGES,
  loadRoutingConfig,
} from "./routing-config.mjs";

const MANAGED_DEFAULT_PROFILES = [
  {
    name: "Gaming + Discord (Auto + Valve L3)",
    file: "singbox-gaming.json",
  },
  {
    name: "Work Stable (Auto VLESS XUDP + Valve L3)",
    file: "singbox-work.json",
  },
];

const AUTO_SELECTOR_NAME = "Auto Selector — Top Benchmarked (Native GUI)";

function initFreshDbAt(throneExe, throneDir, targetDataDir, outDir) {
  const cfgDir = path.join(targetDataDir, "config");
  ensureDir(cfgDir);
  const dumpDir = path.join(outDir, "throne-dump-init");
  ensureDir(dumpDir);
  execFileSync(throneExe, ["-dump-configs", dumpDir, "-appdata", targetDataDir], {
    cwd: throneDir,
    stdio: "pipe",
  });
  return path.join(cfgDir, "throne.db");
}

function upsertSetting(db, key, value) {
  db.prepare(`
    INSERT INTO settings (key, value) VALUES (?, ?)
    ON CONFLICT(key) DO UPDATE SET value = excluded.value
  `).run(key, String(value));
}

function upsertProfile(db, row) {
  db.prepare(`
    INSERT INTO profiles (
      id, type, name, gid, latency, latency_at, dl_speed, ul_speed,
      test_country, ip_out, outbound_json, traffic_dl, traffic_up,
      endpoint_json, service_checks, updated_at
    ) VALUES (
      ?, ?, ?, ?, ?, ?, ?, ?,
      ?, ?, ?, 0, 0,
      '{}', '', strftime('%s', 'now')
    )
    ON CONFLICT(id) DO UPDATE SET
      type = excluded.type,
      name = excluded.name,
      gid = excluded.gid,
      latency = excluded.latency,
      latency_at = excluded.latency_at,
      dl_speed = excluded.dl_speed,
      ul_speed = excluded.ul_speed,
      test_country = excluded.test_country,
      ip_out = excluded.ip_out,
      outbound_json = excluded.outbound_json,
      updated_at = strftime('%s', 'now')
  `).run(
    row.id,
    row.type,
    row.name,
    row.gid,
    row.latency ?? 0,
    row.latencyAt ?? 0,
    row.dlSpeed ?? "",
    row.ulSpeed ?? "",
    row.testCountry ?? "",
    row.ipOut ?? "",
    row.outboundJson,
  );
}

export function populateThroneDatabase(
  dbPath,
  { bench, valveCidrs, candidateById, orderedNodeIds, routingConfig, outDir },
) {
  const db = new DatabaseSync(dbPath);
  db.exec("PRAGMA foreign_keys = ON;");

  const managedGroupName = routingConfig.throneGroupName;
  const managedRouteName = routingConfig.throneRouteName;
  const nowSec = Math.floor(Date.now() / 1000);

  try {
    db.exec("BEGIN;");

    // 1. Ensure Default group exists (id = 1 in fresh Throne DB)
    let defaultGroup = db.prepare("SELECT id, profiles_json FROM groups ORDER BY id ASC LIMIT 1").get();
    if (!defaultGroup) {
      db.prepare("INSERT INTO groups (id, name, profiles_json, route_id) VALUES (1, 'Default', '[]', -1)").run();
      db.prepare("INSERT OR REPLACE INTO groups_order (group_id, display_order) VALUES (1, 1)").run();
      defaultGroup = { id: 1, profiles_json: "[]" };
    }
    const defaultGid = defaultGroup.id;

    // 2. Ensure managed group exists
    let topGroup = db.prepare("SELECT id, profiles_json FROM groups WHERE name = ?").get(managedGroupName);
    let topGid;
    if (topGroup) {
      topGid = topGroup.id;
    } else {
      const maxGid = db.prepare("SELECT COALESCE(MAX(id), 0) AS m FROM groups").get().m;
      topGid = maxGid + 1;
      db.prepare("INSERT INTO groups (id, name, profiles_json, route_id) VALUES (?, ?, '[]', -1)").run(
        topGid,
        managedGroupName,
      );
      const maxOrder = db.prepare("SELECT COALESCE(MAX(display_order), 0) AS m FROM groups_order").get().m;
      db.prepare("INSERT OR REPLACE INTO groups_order (group_id, display_order) VALUES (?, ?)").run(
        topGid,
        maxOrder + 1,
      );
    }

    // 3. Clean previously managed profiles
    db.prepare("DELETE FROM profiles WHERE gid = ?").run(topGid);

    const managedDefaultNames = [
      ...MANAGED_DEFAULT_PROFILES.map((p) => p.name),
      AUTO_SELECTOR_NAME,
    ];
    const removedDefaultIds = new Set();
    for (const name of managedDefaultNames) {
      const existing = db.prepare("SELECT id FROM profiles WHERE gid = ? AND name = ?").all(defaultGid, name);
      for (const row of existing) {
        removedDefaultIds.add(row.id);
        db.prepare("DELETE FROM profiles WHERE id = ?").run(row.id);
      }
    }

    let nextProfileId = Math.max(
      db.prepare("SELECT COALESCE(profile_last_id, 0) AS m FROM entity_ids").get()?.m ?? 0,
      db.prepare("SELECT COALESCE(MAX(id), 0) AS m FROM profiles").get()?.m ?? 0,
    );
    const allocProfileId = () => {
      nextProfileId += 1;
      return nextProfileId;
    };

    // 4. Insert verified nodes into managed group as CustomOutbound
    const topProfileIds = [];
    for (const nodeId of orderedNodeIds) {
      const c = candidateById.get(nodeId);
      const stat = (bench.allResults || []).find((r) => r.id === nodeId);
      if (!c || !stat) continue;

      const ob = toSingBoxOutbound(c.raw, "proxy");
      if (!ob) continue;
      delete ob.tag;

      const cleanName = `[${stat.dlMbps}M | UDP ${stat.udp?.jitterMs ?? "-"}ms] ${c.name}`;
      const pid = allocProfileId();
      const outboundJson = JSON.stringify({
        name: cleanName,
        type: "custom",
        subtype: "outbound",
        config: JSON.stringify(ob),
      });

      upsertProfile(db, {
        id: pid,
        type: "custom",
        name: cleanName,
        gid: topGid,
        latency: Math.round(stat.httpsAvgMs || 0),
        latencyAt: nowSec,
        dlSpeed: `${stat.dlMbps} Mbps`,
        ulSpeed: `UDP ${stat.udp?.jitterMs ?? "-"}ms`,
        outboundJson,
      });
      topProfileIds.push(pid);
    }

    db.prepare("UPDATE groups SET profiles_json = ?, updated_at = strftime('%s', 'now') WHERE id = ?").run(
      JSON.stringify(topProfileIds),
      topGid,
    );

    // 5. Insert Gaming + Work CustomFullConfig profiles + Native AutoSelector into Default group
    const insertedDefaultIds = [];
    let gamingProfileId = -1;
    let workProfileId = -1;

    for (const item of MANAGED_DEFAULT_PROFILES) {
      const cfgRaw = fs.readFileSync(path.join(outDir, item.file), "utf8");
      const cfgMinified = JSON.stringify(JSON.parse(cfgRaw));
      const pid = allocProfileId();
      if (item.file === "singbox-gaming.json") gamingProfileId = pid;
      if (item.file === "singbox-work.json") workProfileId = pid;

      const outboundJson = JSON.stringify({
        name: item.name,
        type: "custom",
        subtype: "fullconfig",
        config: cfgMinified,
      });

      upsertProfile(db, {
        id: pid,
        type: "custom",
        name: item.name,
        gid: defaultGid,
        outboundJson,
      });
      insertedDefaultIds.push(pid);
    }

    const autoSelectorId = allocProfileId();
    const autoSelectorJson = JSON.stringify({
      name: AUTO_SELECTOR_NAME,
      type: "autoselector",
      gids: [topGid],
      gid: topGid,
      name_filter: "",
      country_filter: "",
      build_limit: Math.min(topProfileIds.length, 9),
      test_url: "https://www.gstatic.com/generate_204",
      connectivity_url: "",
      interval_sec: 180,
      tolerance_ms: 30,
      max_rtt_ms: 0,
      expected: 1,
      interrupt_on_switch: true,
      balance: false,
      balance_mode: "rotate",
      strategy: "latency",
      tiers: [],
      passive: false,
      pool: topProfileIds,
      pool_ranked_at: nowSec,
      pinned_id: -1,
      last_built: topProfileIds,
      last_built_at: nowSec,
      history: [],
    });

    upsertProfile(db, {
      id: autoSelectorId,
      type: "autoselector",
      name: AUTO_SELECTOR_NAME,
      gid: defaultGid,
      outboundJson: autoSelectorJson,
    });
    insertedDefaultIds.push(autoSelectorId);

    const existingDefaultOrder = JSON.parse(defaultGroup.profiles_json || "[]").filter(
      (id) => !removedDefaultIds.has(id),
    );
    const mergedDefaultOrder = [...insertedDefaultIds, ...existingDefaultOrder];
    db.prepare("UPDATE groups SET profiles_json = ?, updated_at = strftime('%s', 'now') WHERE id = ?").run(
      JSON.stringify(mergedDefaultOrder),
      defaultGid,
    );

    // 6. Create/update native RouteProfile
    let routeRow = db.prepare("SELECT id FROM route_profiles WHERE name = ?").get(managedRouteName);
    let routeId;
    if (routeRow) {
      routeId = routeRow.id;
      db.prepare("DELETE FROM route_rules WHERE route_profile_id = ?").run(routeId);
    } else {
      const maxRid = db.prepare("SELECT COALESCE(MAX(id), 0) AS m FROM route_profiles").get().m;
      routeId = maxRid + 1;
      db.prepare(`
        INSERT INTO route_profiles (
          id, name, default_outbound_id, is_raw, raw_route, prevent_modifications,
          is_remote, remote_url, auto_update, remote_last_update,
          endpoint_profile_ids, inner_hop_endpoint_ids, dns_json, custom_dns,
          source_gid, remote_rules, display_order
        ) VALUES (?, ?, -1, 0, '', 0, 0, '', 0, 0, '[]', '[]', '', 0, -1, '[]', ?)
      `).run(routeId, managedRouteName, routeId);
    }

    const insertRule = db.prepare(`
      INSERT INTO route_rules (
        route_profile_id, rule_order, name, type,
        ip_cidr_json, ip_is_private, process_name_json, process_path_regex_json,
        domain_json, domain_suffix_json, rule_set_json, outbound_id, action, disabled
      ) VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, -2, 'route', 0)
    `);

    let ruleOrder = 0;
    insertRule.run(
      routeId,
      ruleOrder++,
      "LAN & Private IPs Direct",
      JSON.stringify(routingConfig.excludeCidrs),
      1,
      "[]",
      "[]",
      "[]",
      "[]",
      "[]",
    );

    if (valveCidrs.length > 0) {
      insertRule.run(
        routeId,
        ruleOrder++,
        "Valve SDR (Deadlock/CS2/Dota2) L3 TUN Bypass",
        JSON.stringify(valveCidrs),
        0,
        "[]",
        "[]",
        "[]",
        "[]",
        "[]",
      );
    }

    if (routingConfig.directProcessNames.length > 0 || routingConfig.directProcessPathRegex.length > 0) {
      insertRule.run(
        routeId,
        ruleOrder++,
        "Direct Processes (Valve/Steam & Custom)",
        "[]",
        0,
        JSON.stringify(routingConfig.directProcessNames),
        JSON.stringify(routingConfig.directProcessPathRegex),
        "[]",
        "[]",
        "[]",
      );
    }

    const directDomains = routingConfig.directDomains;
    const directDomainSuffixes = routingConfig.directDomainSuffixes;
    const directRuleSetTags = routingConfig.ruleSets
      .filter((rs) => rs.outbound === "direct")
      .map((rs) => rs.tag);

    if (directDomains.length > 0 || directDomainSuffixes.length > 0 || directRuleSetTags.length > 0) {
      insertRule.run(
        routeId,
        ruleOrder++,
        "Direct Domains & Rule Sets",
        "[]",
        0,
        "[]",
        "[]",
        JSON.stringify(directDomains),
        JSON.stringify(directDomainSuffixes),
        JSON.stringify(directRuleSetTags),
      );
    }

    // 7. Update entity_ids counters
    const maxGroupId = db.prepare("SELECT COALESCE(MAX(id), 0) AS m FROM groups").get().m;
    const maxRouteId = db.prepare("SELECT COALESCE(MAX(id), 0) AS m FROM route_profiles").get().m;
    db.prepare(`
      UPDATE entity_ids
      SET profile_last_id = MAX(profile_last_id, ?),
          group_last_id = MAX(group_last_id, ?),
          route_profile_last_id = MAX(route_profile_last_id, ?)
    `).run(nextProfileId, maxGroupId, maxRouteId);

    // 8. Apply global settings for Throne 1.4.5
    const vpnPrivateRanges = [
      ...new Set([
        ...DEFAULT_PRIVATE_CIDRS,
        ...routingConfig.excludeCidrs,
        ...DEFAULT_THRONE_EXTRA_PRIVATE_RANGES,
      ]),
    ];

    const optimalSettings = {
      current_group: String(defaultGid),
      current_route_id: String(routeId),
      remember_id: String(gamingProfileId),
      remember_enable: "false",
      vpn_mtu: "1420",
      enable_tun_routing: "true",
      vpn_strict_route: "false",
      disable_private_range_bypass: "false",
      vpn_private_ranges: JSON.stringify(vpnPrivateRanges),
      dns_optimistic: "true",
      dns_query_timeout: "3s",
      direct_dns: routingConfig.directDnsThroneUrl,
      direct_dns_disable_ipv6: "true",
      remote_dns: routingConfig.remoteDnsThroneUrl,
      remote_dns_disable_ipv6: "true",
      log_level: "warn",
    };

    for (const [k, v] of Object.entries(optimalSettings)) {
      upsertSetting(db, k, v);
    }

    db.exec("COMMIT;");
    const integrity = db.prepare("PRAGMA integrity_check").get()?.integrity_check;
    if (integrity !== "ok") {
      throw new Error(`SQLite integrity_check failed: ${integrity}`);
    }

    return {
      dbPath,
      defaultGroupId: defaultGid,
      topGroupId: topGid,
      routeProfileId: routeId,
      gamingProfileId,
      workProfileId,
      autoSelectorProfileId: autoSelectorId,
      topNodeCount: topProfileIds.length,
      valveCidrCount: valveCidrs.length,
    };
  } catch (err) {
    try {
      db.exec("ROLLBACK;");
    } catch {}
    throw err;
  } finally {
    db.close();
  }
}

export function installThroneProfiles({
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
  verifyDump = true,
  targetDataDir = null,
} = {}) {
  const resolvedOut = resolveOutDir(outDir);
  const { config: routingConfig } = loadRoutingConfig(configPath, {
    directDns,
    includeRegex,
    excludeRegex,
  });

  const resolvedThroneDir = findThroneDir(throneDir);
  if (!resolvedThroneDir) {
    throw new Error(
      "Throne directory not found. Extract Throne 1.4.5+ into ./runtime/Throne or pass --throne-dir / THRONE_SDR_THRONE_DIR.",
    );
  }
  const throneExe = path.join(resolvedThroneDir, "Throne.exe");
  if (!fs.existsSync(throneExe)) {
    throw new Error(`Throne.exe not found at ${throneExe}`);
  }

  const benchPath = path.join(resolvedOut, "benchmark-latest.json");
  const gamingPath = path.join(resolvedOut, "singbox-gaming.json");
  const workPath = path.join(resolvedOut, "singbox-work.json");
  const valveTxtPath = path.join(resolvedOut, "valve-sdr-cidrs.txt");

  for (const required of [benchPath, gamingPath, workPath]) {
    if (!fs.existsSync(required)) {
      throw new Error(`Missing generated file: ${required}. Run "npm run build" first.`);
    }
  }

  const bench = JSON.parse(fs.readFileSync(benchPath, "utf8"));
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

  const orderedNodeIds = [];
  for (const n of [...topDiscord, ...topGeneral, ...topVless]) {
    if (!orderedNodeIds.includes(n.id)) orderedNodeIds.push(n.id);
  }

  const effectiveDataDir = targetDataDir || resolvedThroneDir;
  const dbPath = path.join(effectiveDataDir, "config", "throne.db");
  if (!fs.existsSync(dbPath)) {
    initFreshDbAt(throneExe, resolvedThroneDir, effectiveDataDir, resolvedOut);
  }

  const summary = populateThroneDatabase(dbPath, {
    bench,
    valveCidrs,
    candidateById,
    orderedNodeIds,
    routingConfig,
    outDir: resolvedOut,
  });

  if (verifyDump) {
    const verifyDataDir = path.join(resolvedOut, "throne-verify-copy");
    const verifyCfgDir = path.join(verifyDataDir, "config");
    fs.rmSync(verifyDataDir, { recursive: true, force: true });
    ensureDir(verifyCfgDir);
    fs.copyFileSync(dbPath, path.join(verifyCfgDir, "throne.db"));

    const dumpDir = path.join(resolvedOut, "throne-dump-verify");
    fs.rmSync(dumpDir, { recursive: true, force: true });
    ensureDir(dumpDir);

    execFileSync(throneExe, ["-dump-configs", dumpDir, "-appdata", verifyDataDir], {
      cwd: resolvedThroneDir,
      stdio: "pipe",
    });

    const manifestPath = path.join(dumpDir, "manifest.json");
    const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    const errors = [];

    for (const p of manifest.profiles || []) {
      if (p.config?.error) errors.push(`profile #${p.id} (${p.name}) config: ${p.config.error}`);
      if (p.tun?.error) errors.push(`profile #${p.id} (${p.name}) tun: ${p.tun.error}`);
    }
    for (const r of manifest.routes || []) {
      if (r.error) errors.push(`route #${r.id} (${r.name}): ${r.error}`);
    }

    const autoTunPath = path.join(dumpDir, `profile-${summary.autoSelectorProfileId}.tun.json`);
    let nativeTunValveExcludeCount = 0;
    if (fs.existsSync(autoTunPath)) {
      const rawAuto = JSON.parse(fs.readFileSync(autoTunPath, "utf8"));
      const autoTun = rawAuto.singbox || rawAuto;
      const tunIn = (autoTun.inbounds || []).find((i) => i.type === "tun");
      const excl = tunIn?.route_exclude_address || [];
      nativeTunValveExcludeCount = valveCidrs.filter((c) => excl.includes(c)).length;
    }

    const sbExe = findSingBoxExe(singBoxExe);
    const singBoxChecked = [];
    if (sbExe) {
      for (const pid of [summary.gamingProfileId, summary.workProfileId]) {
        const dumped = path.join(dumpDir, `profile-${pid}.tun.json`);
        if (fs.existsSync(dumped)) {
          const raw = JSON.parse(fs.readFileSync(dumped, "utf8"));
          const inner = raw.singbox || raw;
          const tmpCheck = path.join(dumpDir, `check-${pid}.json`);
          fs.writeFileSync(tmpCheck, JSON.stringify(inner, null, 2), "utf8");
          execFileSync(sbExe, ["check", "-c", tmpCheck], { stdio: "pipe" });
          singBoxChecked.push(pid);
        }
      }
    }

    summary.verification = {
      dumpedProfiles: (manifest.profiles || []).length,
      dumpedRoutes: (manifest.routes || []).length,
      errors,
      nativeTunValveExcludeCount,
      singBoxCheckedProfileIds: singBoxChecked,
    };

    if (errors.length > 0) {
      throw new Error(`Throne -dump-configs reported errors:\n${errors.join("\n")}`);
    }
  }

  return summary;
}
