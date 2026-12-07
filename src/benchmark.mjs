import { spawn } from "node:child_process";
import crypto from "node:crypto";
import dgram from "node:dgram";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { loadCandidatesFromSource, sanitizeCandidate, toSingBoxOutbound } from "./node-parser.mjs";
import { detectPhysicalInterface, ensureDir, findSingBoxExe, resolveOutDir } from "./paths.mjs";
import { loadRoutingConfig } from "./routing-config.mjs";

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function readExact(socket, n, timeoutMs) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    const tryRead = () => {
      while (total < n) {
        const chunk = socket.read(n - total) ?? socket.read();
        if (!chunk) break;
        chunks.push(chunk);
        total += chunk.length;
      }
      if (total >= n) {
        const full = Buffer.concat(chunks);
        const head = full.subarray(0, n);
        const rest = full.subarray(n);
        cleanup();
        if (rest.length > 0) socket.unshift(rest);
        resolve(head);
      }
    };
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error("socks5 read timeout"));
    }, timeoutMs);
    const onErr = (e) => { cleanup(); reject(e); };
    const onEnd = () => { cleanup(); reject(new Error("socks5 eof")); };
    const cleanup = () => {
      clearTimeout(timer);
      socket.off("readable", tryRead);
      socket.off("error", onErr);
      socket.off("close", onEnd);
    };
    socket.on("readable", tryRead);
    socket.on("error", onErr);
    socket.on("close", onEnd);
    tryRead();
  });
}

async function socks5Handshake(port, cmd, targetHost, targetPort, timeoutMs = 4000) {
  const socket = await new Promise((resolve, reject) => {
    const s = net.createConnection({ host: "127.0.0.1", port }, () => resolve(s));
    const t = setTimeout(() => { s.destroy(); reject(new Error("connect timeout")); }, timeoutMs);
    s.once("connect", () => clearTimeout(t));
    s.once("error", (e) => { clearTimeout(t); reject(e); });
  });

  try {
    socket.write(Buffer.from([0x05, 0x01, 0x00]));
    const greet = await readExact(socket, 2, timeoutMs);
    if (greet[0] !== 0x05 || greet[1] !== 0x00) {
      throw new Error(`socks5 auth rejected: ${greet.toString("hex")}`);
    }

    let addrBuf;
    if (net.isIPv4(targetHost)) {
      addrBuf = Buffer.from([0x01, ...targetHost.split(".").map(Number)]);
    } else {
      const hostBytes = Buffer.from(targetHost, "utf8");
      addrBuf = Buffer.concat([Buffer.from([0x03, hostBytes.length]), hostBytes]);
    }
    const portBuf = Buffer.alloc(2);
    portBuf.writeUInt16BE(targetPort, 0);
    socket.write(Buffer.concat([Buffer.from([0x05, cmd, 0x00]), addrBuf, portBuf]));

    const hdr = await readExact(socket, 4, timeoutMs);
    if (hdr[0] !== 0x05 || hdr[1] !== 0x00) {
      throw new Error(`socks5 reply error code ${hdr[1]}`);
    }
    let bindHost;
    if (hdr[3] === 0x01) {
      const ip = await readExact(socket, 4, timeoutMs);
      bindHost = [...ip].join(".");
    } else if (hdr[3] === 0x03) {
      const len = (await readExact(socket, 1, timeoutMs))[0];
      bindHost = (await readExact(socket, len, timeoutMs)).toString("utf8");
    } else if (hdr[3] === 0x04) {
      await readExact(socket, 16, timeoutMs);
      bindHost = "::1";
    }
    const bindPort = (await readExact(socket, 2, timeoutMs)).readUInt16BE(0);
    return { socket, bindHost: bindHost === "0.0.0.0" ? "127.0.0.1" : bindHost, bindPort };
  } catch (err) {
    socket.destroy();
    throw err;
  }
}

async function httpsGetOverSocks(socksPort, host, reqPath, { timeoutMs = 4500, readBodyBytes = false } = {}) {
  const t0 = performance.now();
  const { socket } = await socks5Handshake(socksPort, 0x01, host, 443, timeoutMs);
  return new Promise((resolve, reject) => {
    let settled = false;
    const done = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      tlsSock.destroy();
      socket.destroy();
      if (err) reject(err);
      else resolve(val);
    };
    const timer = setTimeout(() => done(new Error("https timeout")), timeoutMs);
    const tlsSock = tls.connect(
      {
        socket,
        ...(net.isIP(host) ? {} : { servername: host }),
        rejectUnauthorized: true,
      },
      () => {
        tlsSock.write(
          `GET ${reqPath} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: throne-sdr-toolkit/0.1\r\nConnection: close\r\n\r\n`,
        );
      },
    );
    let ttfbMs = null;
    let totalBytes = 0;
    let headersDone = false;
    let headBuf = Buffer.alloc(0);
    tlsSock.on("data", (chunk) => {
      if (ttfbMs === null) ttfbMs = performance.now() - t0;
      if (!headersDone) {
        headBuf = Buffer.concat([headBuf, chunk]);
        const idx = headBuf.indexOf("\r\n\r\n");
        if (idx !== -1) {
          headersDone = true;
          totalBytes += headBuf.length - (idx + 4);
        }
      } else {
        totalBytes += chunk.length;
      }
      if (!readBodyBytes && headersDone) {
        done(null, { ttfbMs, totalMs: performance.now() - t0, bytes: totalBytes });
      }
    });
    tlsSock.on("end", () => {
      if (!headersDone) return done(new Error("incomplete http response"));
      done(null, { ttfbMs: ttfbMs ?? performance.now() - t0, totalMs: performance.now() - t0, bytes: totalBytes });
    });
    tlsSock.on("error", (e) => done(e));
    socket.on("error", (e) => done(e));
  });
}

function buildStunBindingPacket(txId, targetSize = 1200) {
  const padPayloadLen = Math.max(0, targetSize - 24);
  const alignedLen = padPayloadLen - (padPayloadLen % 4);
  const buf = Buffer.alloc(20 + (alignedLen > 0 ? 4 + alignedLen : 0));
  buf.writeUInt16BE(0x0001, 0);
  buf.writeUInt16BE(alignedLen > 0 ? 4 + alignedLen : 0, 2);
  buf.writeUInt32BE(0x2112a442, 4);
  txId.copy(buf, 8, 0, 12);
  if (alignedLen > 0) {
    buf.writeUInt16BE(0x8022, 20);
    buf.writeUInt16BE(alignedLen, 22);
    buf.fill(0x61, 24, 24 + alignedLen);
  }
  return buf;
}

function wrapSocks5Udp(targetHost, targetPort, payload) {
  const portBuf = Buffer.alloc(2);
  portBuf.writeUInt16BE(targetPort, 0);
  if (net.isIPv4(targetHost)) {
    const octets = targetHost.split(".").map(Number);
    return Buffer.concat([Buffer.from([0x00, 0x00, 0x00, 0x01, ...octets]), portBuf, payload]);
  }
  const hostBytes = Buffer.from(targetHost, "utf8");
  return Buffer.concat([Buffer.from([0x00, 0x00, 0x00, 0x03, hostBytes.length]), hostBytes, portBuf, payload]);
}

function unwrapSocks5UdpHeaderLength(msg) {
  if (msg.length < 10) return -1;
  const atyp = msg[3];
  if (atyp === 0x01) return 10;
  if (atyp === 0x03) {
    const len = msg[4];
    return msg.length >= 7 + len ? 7 + len : -1;
  }
  if (atyp === 0x04) return msg.length >= 22 ? 22 : -1;
  return -1;
}

async function udpStunTestOverSocks(
  socksPort,
  { stunHost = "stun.l.google.com", stunPort = 19302, count = 16, intervalMs = 55, packetSize = 1200 } = {},
) {
  let ctrl;
  try {
    ctrl = await socks5Handshake(socksPort, 0x03, "0.0.0.0", 0, 3500);
  } catch (err) {
    return { ok: 0, sent: count, lossPct: 100, avgMs: null, p95Ms: null, jitterMs: null, error: err.message };
  }

  const udp = dgram.createSocket("udp4");
  const pending = new Map();
  const rtts = [];

  try {
    await new Promise((res, rej) => {
      udp.once("error", rej);
      udp.bind(0, "127.0.0.1", res);
    });

    udp.on("message", (msg) => {
      const hdrLen = unwrapSocks5UdpHeaderLength(msg);
      if (hdrLen < 0 || msg.length < hdrLen + 20) return;
      const stun = msg.subarray(hdrLen);
      if (stun.readUInt16BE(0) !== 0x0101) return;
      const key = stun.subarray(8, 20).toString("hex");
      const sentAt = pending.get(key);
      if (sentAt !== undefined) {
        pending.delete(key);
        rtts.push(performance.now() - sentAt);
      }
    });

    for (let i = 0; i < count; i++) {
      const txId = crypto.randomBytes(12);
      const pkt = buildStunBindingPacket(txId, packetSize);
      const datagram = wrapSocks5Udp(stunHost, stunPort, pkt);
      pending.set(txId.toString("hex"), performance.now());
      udp.send(datagram, ctrl.bindPort, ctrl.bindHost);
      await sleep(intervalMs);
    }

    await sleep(600);
  } finally {
    try { udp.close(); } catch {}
    try { ctrl.socket.destroy(); } catch {}
  }

  const ok = rtts.length;
  const lossPct = +(((count - ok) / count) * 100).toFixed(1);
  if (ok === 0) {
    return { ok: 0, sent: count, lossPct: 100, avgMs: null, p95Ms: null, jitterMs: null };
  }

  const sorted = [...rtts].sort((a, b) => a - b);
  const avgMs = +(rtts.reduce((a, b) => a + b, 0) / ok).toFixed(1);
  const p95Ms = +sorted[Math.min(ok - 1, Math.floor(ok * 0.95))].toFixed(1);
  let diffSum = 0;
  for (let i = 1; i < rtts.length; i++) diffSum += Math.abs(rtts[i] - rtts[i - 1]);
  const jitterMs = rtts.length > 1 ? +(diffSum / (rtts.length - 1)).toFixed(2) : 0;

  return { ok, sent: count, lossPct, avgMs, p95Ms, jitterMs };
}

async function waitPortOpen(port, timeoutMs = 6000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      await new Promise((res, rej) => {
        const s = net.createConnection({ host: "127.0.0.1", port }, () => { s.destroy(); res(); });
        s.once("error", rej);
      });
      return true;
    } catch {
      await sleep(100);
    }
  }
  return false;
}

export function scoreNode(result) {
  if (!result.httpsOk || result.httpsOk < 2) return -1;
  const dl = result.dlMbps ?? 0;
  const ttfb = result.httpsAvgMs ?? 9999;
  const udpLoss = result.udp?.lossPct ?? 100;
  const udpJitter = result.udp?.jitterMs ?? 500;
  const udpP95 = result.udp?.p95Ms ?? 500;

  const generalScore =
    Math.min(dl, 120) * 1.4 -
    ttfb * 0.25 -
    udpLoss * 4.0 -
    Math.min(udpJitter, 200) * 0.8;

  const discordScore =
    (udpLoss === 0 ? 100 : -udpLoss * 6) -
    Math.min(udpJitter, 200) * 3.0 -
    Math.min(udpP95, 400) * 0.6 +
    Math.min(dl, 100) * 0.6;

  return {
    generalScore: +generalScore.toFixed(1),
    discordScore: +discordScore.toFixed(1),
  };
}

export function buildBenchmarkDnsServer(routingConfig, phys) {
  return {
    ...routingConfig.directDnsSingBox,
    bind_interface: phys.interfaceName,
    inet4_bind_address: phys.ipv4,
  };
}

export async function runBenchmark({
  input,
  nekoBoxDir,
  groupName,
  configPath,
  outDir,
  singBoxExe,
  directDns,
  includeRegex,
  excludeRegex,
  topLimit = 5,
  dlBytes = 5_000_000,
  basePort = 29800,
  onProgress = () => {},
} = {}) {
  const resolvedOut = resolveOutDir(outDir);
  ensureDir(resolvedOut);

  const { config: routingConfig } = loadRoutingConfig(configPath, {
    directDns,
    includeRegex,
    excludeRegex,
  });

  const sbExe = findSingBoxExe(singBoxExe);
  if (!sbExe) {
    throw new Error(
      "sing-box executable not found. Place sing-box.exe in ./runtime/sing-box, add it to PATH, or pass --sing-box / THRONE_SDR_SINGBOX.",
    );
  }

  const phys = detectPhysicalInterface();
  if (!phys) throw new Error("Could not detect physical IPv4 Ethernet/Wi-Fi interface.");

  const loaded = loadCandidatesFromSource({
    input,
    nekoBoxDir,
    groupName,
    nodeFilter: routingConfig.nodeFilter,
    dedupeByEndpoint: true,
  });
  const candidates = loaded.candidates;
  if (candidates.length === 0) {
    throw new Error("No supported VLESS (TCP) or Hysteria2 candidates matched after filtering.");
  }

  const inbounds = [];
  const outbounds = [{ type: "direct", tag: "direct" }];
  const rules = [];
  const activeCandidates = [];

  candidates.forEach((c, idx) => {
    const listenPort = basePort + idx;
    const inTag = `in-${c.id}`;
    const outTag = `out-${c.id}`;
    const ob = toSingBoxOutbound(c.raw, outTag);
    if (!ob) return;
    ob.bind_interface = phys.interfaceName;
    ob.inet4_bind_address = phys.ipv4;

    inbounds.push({
      type: "socks",
      tag: inTag,
      listen: "127.0.0.1",
      listen_port: listenPort,
    });
    outbounds.push(ob);
    rules.push({ inbound: [inTag], outbound: outTag });
    c._listenPort = listenPort;
    activeCandidates.push(c);
  });

  if (activeCandidates.length === 0) {
    throw new Error("Could not build any valid sing-box outbounds from candidates.");
  }

  const sbConfig = {
    log: { level: "error" },
    dns: {
      servers: [buildBenchmarkDnsServer(routingConfig, phys)],
    },
    inbounds,
    outbounds,
    route: {
      rules,
      final: "direct",
      default_domain_resolver: "dns-direct",
    },
  };

  const tmpCfgPath = path.join(os.tmpdir(), `throne-sdr-bench-${process.pid}-${Date.now()}.json`);
  fs.writeFileSync(tmpCfgPath, JSON.stringify(sbConfig), "utf8");

  const child = spawn(sbExe, ["run", "-c", tmpCfgPath], {
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
  });

  let stderrBuf = "";
  child.stderr.on("data", (d) => {
    stderrBuf += d.toString("utf8").slice(-2000);
  });

  const results = [];
  try {
    const ready = await waitPortOpen(activeCandidates[0]._listenPort, 8000);
    if (!ready) {
      throw new Error(`Isolated sing-box failed to start: ${stderrBuf}`);
    }

    onProgress(
      `Isolated sing-box ready on ${phys.interfaceName} (${phys.ipv4}), DNS=${routingConfig.directDnsServer}, probing ${activeCandidates.length} nodes...`,
    );

    const queue = [...activeCandidates];
    const stage1 = new Map();

    async function worker() {
      while (queue.length > 0) {
        const c = queue.shift();
        const ttfbs = [];
        for (let i = 0; i < 4; i++) {
          try {
            const r = await httpsGetOverSocks(c._listenPort, "one.one.one.one", "/cdn-cgi/trace", { timeoutMs: 4000 });
            ttfbs.push(r.ttfbMs);
          } catch {}
          await sleep(80);
        }
        let udp = { ok: 0, sent: 16, lossPct: 100, avgMs: null, p95Ms: null, jitterMs: null };
        if (ttfbs.length >= 2) {
          udp = await udpStunTestOverSocks(c._listenPort, { count: 16, intervalMs: 55, packetSize: 1200 });
        }
        const httpsAvgMs = ttfbs.length
          ? +(ttfbs.reduce((a, b) => a + b, 0) / ttfbs.length).toFixed(1)
          : null;
        const httpsMaxMs = ttfbs.length ? +Math.max(...ttfbs).toFixed(1) : null;
        stage1.set(c.id, { httpsOk: ttfbs.length, httpsAvgMs, httpsMaxMs, udp });
        onProgress(
          `[probe] #${c.id} (${c.type}) ${c.name} -> HTTPS ${ttfbs.length}/4 avg=${httpsAvgMs ?? "FAIL"}ms | UDP1200 loss=${udp.lossPct}% p95=${udp.p95Ms ?? "-"}ms jit=${udp.jitterMs ?? "-"}ms`,
        );
      }
    }

    await Promise.all(Array.from({ length: 4 }, () => worker()));

    const alive = activeCandidates.filter((c) => (stage1.get(c.id)?.httpsOk ?? 0) >= 2);
    onProgress(`Running sequential ${(dlBytes / 1e6).toFixed(0)}MB download test on ${alive.length} reachable nodes...`);

    for (const c of activeCandidates) {
      const s1 = stage1.get(c.id);
      let dlMbps = null;
      let dlSec = null;
      if (s1.httpsOk >= 2) {
        try {
          const dl = await httpsGetOverSocks(c._listenPort, "speed.cloudflare.com", `/__down?bytes=${dlBytes}`, {
            timeoutMs: 9000,
            readBodyBytes: true,
          });
          dlSec = +(dl.totalMs / 1000).toFixed(2);
          dlMbps = +(((dl.bytes * 8) / (dl.totalMs / 1000)) / 1e6).toFixed(1);
        } catch {
          dlMbps = 0;
        }
        onProgress(`[speed] #${c.id} (${c.type}) ${c.name} -> ${dlMbps} Mbps (${dlSec ?? "err"}s)`);
      }

      const entry = {
        ...sanitizeCandidate(c),
        httpsOk: s1.httpsOk,
        httpsAvgMs: s1.httpsAvgMs,
        httpsMaxMs: s1.httpsMaxMs,
        udp: s1.udp,
        dlMbps,
        dlSec,
        alive: s1.httpsOk >= 2 && (dlMbps ?? 0) > 5,
      };
      const scores = scoreNode(entry);
      entry.generalScore = typeof scores === "object" ? scores.generalScore : -1;
      entry.discordScore = typeof scores === "object" ? scores.discordScore : -1;
      results.push(entry);
    }
  } finally {
    try { child.kill(); } catch {}
    await sleep(200);
    try { fs.unlinkSync(tmpCfgPath); } catch {}
  }

  const rankedGeneral = [...results]
    .filter((r) => r.httpsOk >= 2 && (r.dlMbps ?? 0) > 5)
    .sort((a, b) => b.generalScore - a.generalScore);

  const rankedDiscord = [...results]
    .filter((r) => r.httpsOk >= 2 && r.udp.lossPct <= 10 && (r.dlMbps ?? 0) > 5)
    .sort((a, b) => b.discordScore - a.discordScore);

  const report = {
    benchmarkedAtUtc: new Date().toISOString(),
    physicalInterface: phys,
    directDns: routingConfig.directDnsServer,
    source: {
      kind: loaded.sourceKind,
      label: loaded.sourceLabel,
    },
    totalRead: loaded.totalRead,
    candidatesTested: activeCandidates.length,
    aliveCount: rankedGeneral.length,
    topDiscordNodes: rankedDiscord.slice(0, topLimit),
    topGeneralVlessNodes: rankedGeneral.filter((r) => r.type === "vless").slice(0, topLimit),
    topGeneralAllNodes: rankedGeneral.slice(0, topLimit),
    allResults: results.sort((a, b) => b.generalScore - a.generalScore),
  };

  const outPath = path.join(resolvedOut, "benchmark-latest.json");
  fs.writeFileSync(outPath, JSON.stringify(report, null, 2) + "\n", "utf8");
  return report;
}
