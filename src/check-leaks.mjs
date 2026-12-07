import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { cidrToRange, ipToInt } from "./cidr.mjs";
import { REPO_ROOT } from "./paths.mjs";
import { VALVE_CORE_CIDRS } from "./valve-sdr.mjs";

const PUBLIC_DNS_WHITELIST = new Set([
  "1.1.1.1",
  "1.0.0.1",
  "8.8.8.8",
  "8.8.4.4",
  "77.88.8.8",
  "9.9.9.9",
]);

const NON_PUBLIC_RANGES = [
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10", // RFC 6598 CGNAT / Tailscale
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.0.2.0/24", // RFC 5737 TEST-NET-1
  "192.168.0.0/16",
  "198.51.100.0/24", // RFC 5737 TEST-NET-2
  "203.0.113.0/24", // RFC 5737 TEST-NET-3
  "224.0.0.0/4",
  "240.0.0.0/4",
].map(cidrToRange);

const VALVE_CORE_RANGES = VALVE_CORE_CIDRS.map(cidrToRange);

const RFC5737_RANGES = [
  "192.0.2.0/24",
  "198.51.100.0/24",
  "203.0.113.0/24",
].map(cidrToRange);

const LOCAL_PATH_RES = [
  /[A-Za-z]:[\\/]Users[\\/]/i,
  /(?:^|[\s"'\x60(\[])\/Users\/[A-Za-z0-9._-]+/,
  /(?:^|[\s"'\x60(\[])\/home\/[A-Za-z0-9._-]+/,
];

const PROXY_URI_RE = /\b(?:vless|hysteria2|hy2|vmess|trojan|ss|ssr):\/\/[^\s"'\x60<>)]+/gi;
const UUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;
const OBFS_SECRET_RE = /obfs-?password["'\s:=]+([A-Za-z0-9_+/=-]{10,})/gi;
const SUB_URL_RE = /https?:\/\/[^\s"'\x60]*sub[^\s"'\x60]*(?:token|key|id)=[^\s"'\x60&]+/gi;
const PRIVATE_KEY_RE = /-{5}BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-{5}/;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g;
const IPV4_RE = /\b(\d{1,3}(?:\.\d{1,3}){3})\b/g;

function parseExtraDenylist(raw = process.env.THRONE_SDR_EXTRA_DENYLIST) {
  if (!raw) return [];
  const items = Array.isArray(raw) ? raw : String(raw).split(",");
  return items.map((s) => String(s).trim()).filter(Boolean);
}

function inRanges(ipNum, ranges) {
  for (const [start, end] of ranges) {
    if (ipNum >= start && ipNum <= end) return true;
  }
  return false;
}

function isPlaceholderAllowedFile(relPath) {
  const norm = relPath.replace(/\\/g, "/");
  return (
    norm.startsWith("examples/") ||
    norm.startsWith("tests/") ||
    /^README(?:\.[a-z-]+)?\.md$/i.test(norm)
  );
}

function isValveFile(relPath) {
  const norm = relPath.replace(/\\/g, "/");
  return norm === "src/valve-sdr.mjs";
}

function isSyntheticUuid(uuid) {
  return /^(?:00000000-0000-0000-0000-000000000000|11111111-1111-1111-1111-111111111111)$/i.test(uuid);
}

function isAllowedPlaceholderUri(uri, relPath) {
  if (uri.includes("${")) return true;
  if (!isPlaceholderAllowedFile(relPath)) return false;

  // For vmess:// base64 placeholders, require explicit REPLACE_ME
  if (/^vmess:\/\//i.test(uri)) {
    return /REPLACE_ME|DUMMY/i.test(uri);
  }

  try {
    const normalized = uri.replace(/^hy2:\/\//i, "hysteria2://");
    const u = new URL(normalized);
    const host = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
    const auth = `${u.username}:${u.password}`;
    const isSafeHost =
      host === "example.com" ||
      host.endsWith(".example.com") ||
      host === "example.org" ||
      host.startsWith("2001:db8:") ||
      (/^\d+\.\d+\.\d+\.\d+$/.test(host) && inRanges(ipToInt(host), RFC5737_RANGES));
    const isSafeCred =
      /00000000-0000-0000-0000-000000000000|REPLACE_ME|dummy|example/i.test(auth);
    return isSafeHost && isSafeCred;
  } catch {
    return false;
  }
}

export function scanContentForLeaks(relPath, content, { extraDenylist } = {}) {
  const findings = [];
  const lines = String(content).split(/\r?\n/);
  const denylistTerms = parseExtraDenylist(
    extraDenylist !== undefined ? extraDenylist : process.env.THRONE_SDR_EXTRA_DENYLIST,
  );

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNum = i + 1;

    // 1. Proxy URIs
    for (const m of line.matchAll(PROXY_URI_RE)) {
      if (!isAllowedPlaceholderUri(m[0], relPath)) {
        findings.push({ file: relPath, line: lineNum, rule: "proxy-uri", sample: m[0].slice(0, 48) });
      }
    }

    // 2. Real UUIDs
    for (const m of line.matchAll(UUID_RE)) {
      const allowedSynthetic =
        isSyntheticUuid(m[0]) &&
        (isPlaceholderAllowedFile(relPath) || relPath.replace(/\\/g, "/") === "src/check-leaks.mjs");
      if (!allowedSynthetic) {
        findings.push({ file: relPath, line: lineNum, rule: "uuid", sample: m[0] });
      }
    }

    // 3. Obfs passwords
    for (const m of line.matchAll(OBFS_SECRET_RE)) {
      const val = m[1] || "";
      if (!/REPLACE_ME|dummy|example|\$\{/i.test(val)) {
        findings.push({ file: relPath, line: lineNum, rule: "obfs-password", sample: m[0].slice(0, 40) });
      }
    }

    // 4. Subscription URLs with tokens
    for (const m of line.matchAll(SUB_URL_RE)) {
      if (!/REPLACE_ME|example\.com/i.test(m[0])) {
        findings.push({ file: relPath, line: lineNum, rule: "subscription-url", sample: m[0].slice(0, 48) });
      }
    }

    // 5. Local machine paths
    for (const re of LOCAL_PATH_RES) {
      const hit = line.match(re);
      if (hit) {
        findings.push({ file: relPath, line: lineNum, rule: "local-path", sample: hit[0] });
      }
    }

    // 6. Private keys
    const keyHit = line.match(PRIVATE_KEY_RE);
    if (keyHit) {
      findings.push({ file: relPath, line: lineNum, rule: "private-key", sample: keyHit[0] });
    }

    // 6b. Optional user-provided denylist (THRONE_SDR_EXTRA_DENYLIST)
    if (denylistTerms.length > 0) {
      const lowerLine = line.toLowerCase();
      for (const term of denylistTerms) {
        if (lowerLine.includes(term.toLowerCase())) {
          findings.push({ file: relPath, line: lineNum, rule: "extra-denylist", sample: term });
        }
      }
    }

    // 7. Personal emails
    for (const m of line.matchAll(EMAIL_RE)) {
      const domain = (m[1] || "").toLowerCase();
      if (
        domain === "users.noreply.github.com" ||
        domain === "example.com" ||
        domain === "example.org" ||
        domain === "example.net"
      ) {
        continue;
      }
      findings.push({ file: relPath, line: lineNum, rule: "email", sample: m[0] });
    }

    // 8. Public IPv4 outside RFC 5737 / RFC 1918 / loopback / whitelist
    for (const m of line.matchAll(IPV4_RE)) {
      const ipStr = m[1];
      const octets = ipStr.split(".").map(Number);
      if (octets.some((o) => o > 255)) continue;
      const ipNum = ipToInt(ipStr);
      if (inRanges(ipNum, NON_PUBLIC_RANGES)) continue;
      if (PUBLIC_DNS_WHITELIST.has(ipStr)) continue;
      if (isValveFile(relPath) && inRanges(ipNum, VALVE_CORE_RANGES)) continue;
      findings.push({ file: relPath, line: lineNum, rule: "public-ipv4", sample: ipStr });
    }
  }

  return findings;
}

function listCandidateFiles(rootDir) {
  try {
    const out = execFileSync(
      "git",
      ["-C", rootDir, "ls-files", "--cached", "--others", "--exclude-standard"],
      { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
    );
    return out.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  } catch {
    const ignoredDirs = new Set([".git", "node_modules", "generated", "runtime", "build", "dist"]);
    const results = [];
    const walk = (dir) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          if (!ignoredDirs.has(entry.name)) walk(full);
        } else if (entry.isFile()) {
          const rel = path.relative(rootDir, full).replace(/\\/g, "/");
          if (/\.(?:exe|dll|zip|dat|srs|db|db-wal|db-shm|png|jpg|ico)$/i.test(rel)) continue;
          if (/^(?:routing\.config\.json|nodes\.txt|\.env)$/i.test(path.basename(rel))) continue;
          results.push(rel);
        }
      }
    };
    walk(rootDir);
    return results;
  }
}

export function checkFilesForLeaks({ rootDir = REPO_ROOT, files = null, extraDenylist } = {}) {
  const relFiles = files ? [...files] : listCandidateFiles(rootDir);
  const findings = [];
  let checkedFiles = 0;

  for (const rel of relFiles) {
    const full = path.join(rootDir, rel);
    if (!fs.existsSync(full) || fs.statSync(full).isDirectory()) continue;
    checkedFiles++;
    const content = fs.readFileSync(full, "utf8");
    findings.push(...scanContentForLeaks(rel, content, { extraDenylist }));
  }

  return { checkedFiles, findings };
}
