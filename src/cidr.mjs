export function ipToInt(ip) {
  const parts = String(ip).trim().split(".");
  if (parts.length !== 4) throw new Error(`Invalid IPv4: ${ip}`);
  let n = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) throw new Error(`Invalid IPv4 octet: ${ip}`);
    const v = Number(part);
    if (v < 0 || v > 255) throw new Error(`IPv4 octet out of range: ${ip}`);
    n = n * 256 + v;
  }
  return n >>> 0;
}

export function intToIp(n) {
  const u = n >>> 0;
  return [
    (u >>> 24) & 255,
    (u >>> 16) & 255,
    (u >>> 8) & 255,
    u & 255,
  ].join(".");
}

export function cidrToRange(cidr) {
  const [ipStr, prefixStr] = String(cidr).trim().split("/");
  const prefix = prefixStr === undefined ? 32 : Number(prefixStr);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    throw new Error(`Invalid CIDR prefix: ${cidr}`);
  }
  const ip = ipToInt(ipStr);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const start = (ip & mask) >>> 0;
  const size = prefix === 0 ? 0x100000000 : 2 ** (32 - prefix);
  const end = start + size - 1;
  return [start, end];
}

export function rangeToCidrs(start, end) {
  const out = [];
  let cur = start;
  while (cur <= end) {
    let maxStep = 1;
    while (maxStep * 2 <= end - cur + 1 && cur % (maxStep * 2) === 0) {
      maxStep *= 2;
    }
    const hostBits = Math.round(Math.log2(maxStep));
    const prefix = 32 - hostBits;
    out.push(`${intToIp(cur)}/${prefix}`);
    cur += maxStep;
  }
  return out;
}

export function collapseCidrs(cidrs) {
  if (!cidrs || cidrs.length === 0) return [];
  const ranges = cidrs.map(cidrToRange).sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const merged = [];
  for (const [s, e] of ranges) {
    if (merged.length === 0 || s > merged[merged.length - 1][1] + 1) {
      merged.push([s, e]);
    } else if (e > merged[merged.length - 1][1]) {
      merged[merged.length - 1][1] = e;
    }
  }
  const result = [];
  for (const [s, e] of merged) {
    result.push(...rangeToCidrs(s, e));
  }
  return result;
}

/**
 * Group individual relay IPs into /24 prefixes (matching Valve POP allocation)
 * and collapse any contiguous /24s into minimal supernets.
 */
export function aggregateRelaysToCidrs(ipv4List, prefixLen = 24) {
  const cidrs = ipv4List.map((ip) => `${ip}/${prefixLen}`);
  return collapseCidrs(cidrs);
}
