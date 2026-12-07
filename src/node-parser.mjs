import fs from "node:fs";
import path from "node:path";
import { resolveNodeSource } from "./paths.mjs";

const SUPPORTED_URI_PREFIX_RE = /^(?:vless|hysteria2|hy2):\/\//i;
const ANY_PROXY_URI_RE = /(?:vless|hysteria2|hy2|vmess|trojan|ss|ssr):\/\//i;

function safeDecodeURIComponent(val) {
  try {
    return decodeURIComponent(val);
  } catch {
    return val;
  }
}

function parseMbps(val) {
  if (val === undefined || val === null || val === "") return 0;
  const m = String(val).trim().match(/^(\d+(?:\.\d+)?)/);
  if (!m) return 0;
  const num = Number(m[1]);
  return Number.isFinite(num) && num > 0 ? Math.round(num) : 0;
}

export function parseMportToServerPorts(mport) {
  if (!mport || typeof mport !== "string") return [];
  const out = [];
  for (const rawPart of mport.split(",")) {
    const part = rawPart.trim();
    if (!part) continue;
    const rangeMatch = part.match(/^(\d+)[-:](\d+)$/);
    if (rangeMatch) {
      const a = Number(rangeMatch[1]);
      const b = Number(rangeMatch[2]);
      if (a >= 1 && b <= 65535 && a <= b) {
        out.push(`${a}:${b}`);
      }
      continue;
    }
    if (/^\d+$/.test(part)) {
      const p = Number(part);
      if (p >= 1 && p <= 65535) {
        out.push(`${p}:${p}`);
      }
    }
  }
  return out;
}

export function decodeSubscriptionText(text) {
  const trimmed = String(text || "").trim();
  if (!trimmed) return "";
  if (ANY_PROXY_URI_RE.test(trimmed)) return trimmed;

  const compact = trimmed.replace(/\s+/g, "");
  if (!/^[A-Za-z0-9+/=_-]+$/.test(compact) || compact.length < 16) {
    return trimmed;
  }
  try {
    const normalized = compact.replace(/-/g, "+").replace(/_/g, "/");
    const padLen = (4 - (normalized.length % 4)) % 4;
    const decoded = Buffer.from(normalized + "=".repeat(padLen), "base64").toString("utf8");
    if (ANY_PROXY_URI_RE.test(decoded)) {
      return decoded;
    }
  } catch {}
  return trimmed;
}

export function parseVlessUri(uri, id = 1) {
  const u = new URL(uri.trim());
  if (u.protocol.toLowerCase() !== "vless:") {
    throw new Error("Not a vless:// URI");
  }
  const uuid = safeDecodeURIComponent(u.username);
  const addr = u.hostname.replace(/^\[|\]$/g, "");
  const port = Number(u.port || 443);
  if (!uuid || !addr || !Number.isInteger(port) || port < 1 || port > 65535) {
    return null;
  }

  const params = u.searchParams;
  const net = (params.get("type") || "tcp").toLowerCase();
  const rawPbk = (params.get("pbk") || "").trim();
  const rawSid = (params.get("sid") || "").trim();
  const security = (params.get("security") || (rawPbk ? "reality" : "none")).toLowerCase();
  if (security === "reality" && !rawPbk) {
    return null;
  }
  const pbk = security === "reality" ? rawPbk : "";
  const sid = security === "reality" ? rawSid : "";
  const flow = params.get("flow") || "";
  const sni = params.get("sni") || params.get("peer") || "";
  const fp = params.get("fp") || "";
  const insecureVal = (params.get("insecure") || params.get("allowInsecure") || "").toLowerCase();
  const insecure = insecureVal === "1" || insecureVal === "true";
  const packetEncoding = params.get("packetEncoding") || "xudp";
  const serviceName = params.get("serviceName") || "";
  const wsPath = params.get("path") || "";
  const wsHost = params.get("host") || "";
  const name = u.hash ? safeDecodeURIComponent(u.hash.slice(1)).trim() : `vless-${id}`;

  const raw = {
    id,
    type: "vless",
    bean: {
      type: "vless",
      name: name || `vless-${id}`,
      addr,
      port,
      pass: uuid,
      flow,
      packetEncoding,
      stream: {
        net,
        sec: security === "reality" ? "reality" : security === "tls" ? "tls" : "",
        sni,
        utls: fp,
        pbk,
        sid,
        insecure,
        path: net === "grpc" ? serviceName : wsPath,
        host: wsHost,
      },
    },
  };

  return {
    id,
    type: "vless",
    name: raw.bean.name,
    addr,
    port,
    net,
    flow,
    hasObfs: false,
    mport: "",
    raw,
  };
}

export function parseHysteria2Uri(uri, id = 1) {
  const trimmed = uri.trim();
  const normalizedUri = trimmed.replace(/^hy2:\/\//i, "hysteria2://");
  const u = new URL(normalizedUri);
  if (u.protocol.toLowerCase() !== "hysteria2:") {
    throw new Error("Not a hysteria2:// or hy2:// URI");
  }

  const user = safeDecodeURIComponent(u.username);
  const passPart = u.password ? `:${safeDecodeURIComponent(u.password)}` : "";
  const password = `${user}${passPart}`;
  const addr = u.hostname.replace(/^\[|\]$/g, "");
  const port = Number(u.port || 443);
  if (!password || !addr || !Number.isInteger(port) || port < 1 || port > 65535) {
    return null;
  }

  const params = u.searchParams;
  const sni = params.get("sni") || "";
  const insecureVal = (params.get("insecure") || params.get("allowInsecure") || "").toLowerCase();
  const allowInsecure = insecureVal === "1" || insecureVal === "true";
  const obfs = (params.get("obfs") || "").toLowerCase();
  const obfsPassword = params.get("obfs-password") || "";
  const mport = params.get("mport") || "";
  const uploadMbps = parseMbps(params.get("up") || params.get("upmbps"));
  const downloadMbps = parseMbps(params.get("down") || params.get("downmbps"));
  const name = u.hash ? safeDecodeURIComponent(u.hash.slice(1)).trim() : `hysteria2-${id}`;

  const raw = {
    id,
    type: "hysteria2",
    bean: {
      type: "hysteria2",
      name: name || `hysteria2-${id}`,
      addr,
      port,
      password,
      sni,
      allowInsecure,
      obfsType: obfs || (obfsPassword ? "salamander" : ""),
      obfsPassword,
      mport,
      uploadMbps,
      downloadMbps,
    },
  };

  return {
    id,
    type: "hysteria2",
    name: raw.bean.name,
    addr,
    port,
    net: "udp",
    flow: "",
    hasObfs: Boolean(obfsPassword),
    mport,
    raw,
  };
}

export function parseProxyUriList(text, { dedupeByEndpoint = true, includeNonTcpVless = false } = {}) {
  const decoded = decodeSubscriptionText(text);
  const lines = decoded.split(/\r?\n/);
  const seen = new Set();
  const candidates = [];
  let totalRead = 0;
  let skippedUnsupported = 0;
  let nextId = 1;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    totalRead++;

    if (!SUPPORTED_URI_PREFIX_RE.test(line)) {
      skippedUnsupported++;
      continue;
    }

    let parsed = null;
    try {
      if (/^vless:\/\//i.test(line)) {
        parsed = parseVlessUri(line, nextId);
      } else {
        parsed = parseHysteria2Uri(line, nextId);
      }
    } catch {
      skippedUnsupported++;
      continue;
    }

    if (!parsed) {
      skippedUnsupported++;
      continue;
    }

    if (parsed.type === "vless" && !includeNonTcpVless && parsed.net !== "tcp") {
      skippedUnsupported++;
      continue;
    }

    const epKey = parsed.mport
      ? `${parsed.type}:${parsed.addr}:${parsed.port}:${parsed.mport}`
      : `${parsed.type}:${parsed.addr}:${parsed.port}`;
    if (dedupeByEndpoint && seen.has(epKey)) continue;
    seen.add(epKey);

    nextId++;
    candidates.push(parsed);
  }

  return { totalRead, skippedUnsupported, candidates };
}

export function loadNodesFromUriFile(filePath, opts = {}) {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Proxy URI file not found: ${resolved}`);
  }
  const text = fs.readFileSync(resolved, "utf8");
  const parsed = parseProxyUriList(text, opts);
  return {
    sourceKind: "uri",
    sourceLabel: path.basename(resolved),
    ...parsed,
  };
}

export function loadNodesFromNekoBox(nekoBoxDir, groupName = null, { dedupeByEndpoint = true, includeNonTcpVless = false } = {}) {
  const configDir = path.resolve(nekoBoxDir);
  const groupsDir = path.join(configDir, "groups");
  const profilesDir = path.join(configDir, "profiles");
  if (!fs.existsSync(groupsDir) || !fs.existsSync(profilesDir)) {
    throw new Error(`Invalid NekoBox config directory (missing groups/ or profiles/): ${configDir}`);
  }

  const groupFiles = fs
    .readdirSync(groupsDir)
    .filter((f) => /^\d+\.json$/.test(f))
    .sort((a, b) => Number(a.replace(".json", "")) - Number(b.replace(".json", "")));

  const matchedGroups = [];
  for (const f of groupFiles) {
    const data = JSON.parse(fs.readFileSync(path.join(groupsDir, f), "utf8"));
    if (!groupName || (data.name || "").toLowerCase() === groupName.toLowerCase()) {
      matchedGroups.push(data);
    }
  }

  if (groupName && matchedGroups.length === 0) {
    throw new Error(`NekoBox group "${groupName}" not found in ${groupsDir}`);
  }

  const orderedProfileIds = [];
  const seenProfileIds = new Set();
  for (const g of matchedGroups) {
    for (const id of g.order || []) {
      if (!seenProfileIds.has(id)) {
        seenProfileIds.add(id);
        orderedProfileIds.push(id);
      }
    }
  }

  const seenEndpoints = new Set();
  const candidates = [];
  let totalRead = 0;
  let skippedUnsupported = 0;

  for (const id of orderedProfileIds) {
    const pPath = path.join(profilesDir, `${id}.json`);
    if (!fs.existsSync(pPath)) continue;
    totalRead++;
    const raw = JSON.parse(fs.readFileSync(pPath, "utf8"));
    const type = raw.type || raw.bean?.type;
    if (type !== "vless" && type !== "hysteria2") {
      skippedUnsupported++;
      continue;
    }

    const b = raw.bean || {};
    if (type === "vless" && b.stream && b.stream.sec === "tls" && b.stream.pbk) {
      b.stream.sec = "reality";
    }
    const net = type === "vless" ? (b.stream?.net || "tcp").toLowerCase() : "udp";
    if (type === "vless" && !includeNonTcpVless && net !== "tcp") {
      skippedUnsupported++;
      continue;
    }

    const mport = b.mport || "";
    const epKey = mport
      ? `${type}:${b.addr}:${b.port}:${mport}`
      : `${type}:${b.addr}:${b.port}`;
    if (dedupeByEndpoint && seenEndpoints.has(epKey)) continue;
    seenEndpoints.add(epKey);

    candidates.push({
      id: raw.id,
      type,
      name: b.name || `${type}-${raw.id}`,
      addr: b.addr,
      port: Number(b.port),
      net,
      flow: b.flow || "",
      hasObfs: Boolean(b.obfsPassword),
      mport,
      raw,
    });
  }

  return {
    sourceKind: "nekobox",
    sourceLabel: groupName || "all-groups",
    groupName: groupName || null,
    totalRead,
    skippedUnsupported,
    candidates,
  };
}

export function filterCandidates(nodes, { includeRegex = [], excludeRegex = [] } = {}) {
  const inc = (includeRegex || []).map((r) => (r instanceof RegExp ? r : new RegExp(r, "i")));
  const exc = (excludeRegex || []).map((r) => (r instanceof RegExp ? r : new RegExp(r, "i")));
  if (inc.length === 0 && exc.length === 0) return [...nodes];

  return nodes.filter((node) => {
    const target = String(node?.name || "");
    if (inc.length > 0 && !inc.some((re) => re.test(target))) return false;
    if (exc.length > 0 && exc.some((re) => re.test(target))) return false;
    return true;
  });
}

export function loadCandidatesFromSource({
  input,
  nekoBoxDir,
  groupName,
  nodeFilter,
  dedupeByEndpoint = true,
  includeNonTcpVless = false,
} = {}) {
  const source = resolveNodeSource({ input, nekoBoxDir, group: groupName });
  if (!source) {
    throw new Error(
      "No node source configured. Provide --input <nodes.txt> (or THRONE_SDR_INPUT / ./nodes.txt) or --nekobox-dir <dir> (or THRONE_SDR_NEKOBOX_DIR).",
    );
  }

  const loaded =
    source.kind === "uri"
      ? loadNodesFromUriFile(source.filePath, { dedupeByEndpoint, includeNonTcpVless })
      : loadNodesFromNekoBox(source.configDir, source.groupName, { dedupeByEndpoint, includeNonTcpVless });

  const filtered = filterCandidates(loaded.candidates, nodeFilter);
  return {
    ...loaded,
    totalBeforeFilter: loaded.candidates.length,
    candidates: filtered,
  };
}

export function toSingBoxOutbound(profile, tag) {
  const type = profile.type || profile.bean?.type;
  const b = profile.bean || {};

  if (type === "vless") {
    const s = b.stream || {};
    const outbound = {
      type: "vless",
      tag,
      server: b.addr,
      server_port: Number(b.port),
      uuid: b.pass,
      packet_encoding: b.packetEncoding || "xudp",
    };
    if (b.flow) outbound.flow = b.flow;

    const tlsEnabled = s.sec === "tls" || s.sec === "reality";
    if (tlsEnabled) {
      const tls = {
        enabled: true,
        server_name: s.sni || b.addr,
        insecure: Boolean(s.insecure),
        utls: {
          enabled: true,
          fingerprint: s.utls || "chrome",
        },
      };
      if (s.sec === "reality" && Boolean(s.pbk)) {
        tls.reality = {
          enabled: true,
          public_key: s.pbk,
          short_id: s.sid || "",
        };
      }
      outbound.tls = tls;
    }

    if (s.net === "grpc") {
      outbound.transport = {
        type: "grpc",
        service_name: s.path || "",
      };
    } else if (s.net === "ws") {
      outbound.transport = {
        type: "ws",
        path: s.path || "/",
        ...(s.host ? { headers: { Host: s.host } } : {}),
      };
    }
    return outbound;
  }

  if (type === "hysteria2") {
    const serverPorts = parseMportToServerPorts(b.mport);
    const outbound = {
      type: "hysteria2",
      tag,
      server: b.addr,
      ...(serverPorts.length > 0
        ? { server_ports: serverPorts }
        : { server_port: Number(b.port) }),
      password: b.password || b.pass || "",
      tls: {
        enabled: true,
        server_name: b.sni || b.addr,
        insecure: Boolean(b.allowInsecure),
      },
    };
    if (b.uploadMbps > 0) outbound.up_mbps = Number(b.uploadMbps);
    if (b.downloadMbps > 0) outbound.down_mbps = Number(b.downloadMbps);
    if (b.obfsPassword) {
      outbound.obfs = {
        type: b.obfsType || "salamander",
        password: b.obfsPassword,
      };
    }
    return outbound;
  }

  return null;
}

export function toShareLink(profile, customLabel) {
  const type = profile.type || profile.bean?.type;
  const b = profile.bean || {};
  const label = encodeURIComponent(customLabel || b.name || `${type}-${profile.id}`);
  const rawAddr = String(b.addr || "");
  const host = rawAddr.includes(":") && !rawAddr.startsWith("[") ? `[${rawAddr}]` : rawAddr;

  if (type === "vless") {
    const s = b.stream || {};
    const params = new URLSearchParams();
    params.set("encryption", "none");
    params.set("type", s.net || "tcp");
    params.set("packetEncoding", b.packetEncoding || "xudp");
    if (b.flow) params.set("flow", b.flow);
    if (s.sec === "reality" && s.pbk) {
      params.set("security", "reality");
      params.set("pbk", s.pbk);
      if (s.sid) params.set("sid", s.sid);
    } else if (s.sec === "tls") {
      params.set("security", "tls");
    }
    if (s.sni) params.set("sni", s.sni);
    if (s.utls) params.set("fp", s.utls);
    if (s.insecure) params.set("insecure", "1");
    if (s.net === "grpc" && s.path) params.set("serviceName", s.path);
    if (s.net === "ws" && s.path) params.set("path", s.path);
    if (s.host) params.set("host", s.host);
    return `vless://${encodeURIComponent(b.pass)}@${host}:${b.port}?${params.toString()}#${label}`;
  }

  if (type === "hysteria2") {
    const params = new URLSearchParams();
    if (b.sni) params.set("sni", b.sni);
    if (b.allowInsecure) params.set("insecure", "1");
    if (b.obfsPassword) {
      params.set("obfs", b.obfsType || "salamander");
      params.set("obfs-password", b.obfsPassword);
    }
    if (b.mport) params.set("mport", b.mport);
    if (b.uploadMbps > 0) params.set("up", String(b.uploadMbps));
    if (b.downloadMbps > 0) params.set("down", String(b.downloadMbps));
    const qs = params.toString();
    return `hysteria2://${encodeURIComponent(b.password || "")}@${host}:${b.port}/${qs ? `?${qs}` : ""}#${label}`;
  }

  return null;
}

export function sanitizeCandidate(c) {
  return {
    id: c.id,
    type: c.type,
    name: c.name,
    addr: c.addr,
    port: c.port,
    net: c.net,
    flow: c.flow,
    hasObfs: c.hasObfs,
    ...(c.mport ? { mport: c.mport } : {}),
  };
}
