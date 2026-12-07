import { parseArgs } from "node:util";
import { runBenchmark } from "./benchmark.mjs";
import { checkFilesForLeaks } from "./check-leaks.mjs";
import { generateAllConfigs } from "./generate-configs.mjs";
import { REPO_ROOT } from "./paths.mjs";
import { updateValveSdrRules } from "./valve-sdr.mjs";

const HELP_TEXT = `throne-sdr-toolkit — Valve SDR L3 TUN bypass, proxy benchmarker & Throne 1.4.5 builder

Usage:
  node src/cli.mjs <command> [options]

Commands:
  valve        Fetch live Valve SDR relays (Deadlock, CS2, Dota 2) and compile valve-sdr.srs
  bench        Run isolated end-to-end benchmark (HTTPS + 1200B UDP STUN + 5MB DL)
  build        Generate & validate sing-box 1.14+ configs and Throne share links
  throne       Install profiles, AutoSelector & Valve L3 route into Throne 1.4.5 throne.db
  all          Run valve -> bench -> build -> throne
  check-leaks  Scan repository files for accidental credentials, UUIDs, local paths, or IPs

Options:
  -i, --input <path>        Proxy URI file (plain text or base64 subscription)
      --nekobox-dir <dir>   Legacy NekoBox 4.x config/ directory (fallback source)
  -g, --group <name>        NekoBox group name (omit to read all groups)
  -c, --config <path>       Routing config JSON (default: ./routing.config.json if present)
      --sing-box <path>     Path to sing-box executable (default: ./runtime/ or PATH)
      --throne-dir <dir>    Path to Throne 1.4.5 directory containing Throne.exe
  -o, --out <dir>           Output directory for generated files (default: ./generated)
      --direct-dns <ip>     Override direct DNS server (default: 1.1.1.1)
      --include <regex>     Keep only nodes matching regex (repeatable)
      --exclude <regex>     Drop nodes matching regex (repeatable)
      --top <n>             Max top nodes per pool (Discord/General/VLESS, default: 5)
  -h, --help                Show this help message

Environment variables:
  THRONE_SDR_INPUT          Default --input path
  THRONE_SDR_NEKOBOX_DIR    Default --nekobox-dir path
  THRONE_SDR_CONFIG         Default --config path
  THRONE_SDR_SINGBOX        Default --sing-box path
  THRONE_SDR_THRONE_DIR     Default --throne-dir path
  THRONE_SDR_OUT            Default --out directory
  THRONE_SDR_EXTRA_DENYLIST Comma-separated extra stop-words for check-leaks

Examples:
  node src/cli.mjs valve
  node src/cli.mjs bench --input nodes.txt --include "EU|DE|FI" --exclude "relay"
  node src/cli.mjs build --input nodes.txt --config routing.config.json
  node src/cli.mjs all --input nodes.txt --throne-dir runtime/Throne
  node src/cli.mjs check-leaks
`;

function parseCliArgs(argv) {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    strict: true,
    options: {
      input: { type: "string", short: "i" },
      "nekobox-dir": { type: "string" },
      group: { type: "string", short: "g" },
      config: { type: "string", short: "c" },
      "sing-box": { type: "string" },
      "throne-dir": { type: "string" },
      out: { type: "string", short: "o" },
      "direct-dns": { type: "string" },
      include: { type: "string", multiple: true },
      exclude: { type: "string", multiple: true },
      top: { type: "string" },
      help: { type: "boolean", short: "h" },
    },
  });

  let topLimit;
  if (values.top !== undefined) {
    const parsed = Number(values.top);
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > 50) {
      throw new Error(`Invalid --top value "${values.top}": expected an integer between 1 and 50.`);
    }
    topLimit = parsed;
  }

  return {
    cmd: positionals[0] || "help",
    opts: {
      input: values.input,
      nekoBoxDir: values["nekobox-dir"],
      groupName: values.group,
      configPath: values.config,
      singBoxExe: values["sing-box"],
      throneDir: values["throne-dir"],
      outDir: values.out,
      directDns: values["direct-dns"],
      includeRegex: values.include || [],
      excludeRegex: values.exclude || [],
      ...(topLimit ? { topLimit } : {}),
    },
    help: Boolean(values.help),
  };
}

async function main() {
  const { cmd, opts, help } = parseCliArgs(process.argv.slice(2));
  if (help || cmd === "help") {
    console.log(HELP_TEXT);
    return;
  }

  if (cmd === "valve") {
    console.log("==> Updating Valve SDR CIDRs (Deadlock, CS2, Dota 2)...");
    const { meta } = await updateValveSdrRules({
      outDir: opts.outDir,
      singBoxExe: opts.singBoxExe,
    });
    console.log(JSON.stringify(meta, null, 2));
    return;
  }

  if (cmd === "bench") {
    console.log("==> Running isolated end-to-end node benchmark...");
    const report = await runBenchmark({
      ...opts,
      onProgress: (msg) => console.log(msg),
    });
    console.log("\n=== TOP DISCORD (LOWEST UDP JITTER) ===");
    for (const n of report.topDiscordNodes) {
      console.log(
        `#${n.id} [${n.type}] ${n.name} | DL=${n.dlMbps}Mbps | HTTPS=${n.httpsAvgMs}ms | UDP1200 loss=${n.udp.lossPct}% p95=${n.udp.p95Ms}ms jit=${n.udp.jitterMs}ms | score=${n.discordScore}`,
      );
    }
    console.log("\n=== TOP GENERAL (ALL) ===");
    for (const n of report.topGeneralAllNodes) {
      console.log(
        `#${n.id} [${n.type}] ${n.name} | DL=${n.dlMbps}Mbps | HTTPS=${n.httpsAvgMs}ms | UDP1200 loss=${n.udp.lossPct}% jit=${n.udp.jitterMs}ms | score=${n.generalScore}`,
      );
    }
    return;
  }

  if (cmd === "build") {
    console.log("==> Generating & validating sing-box 1.14+ configs and Throne bundle...");
    const res = generateAllConfigs(opts);
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === "throne") {
    console.log("==> Installing profiles, native AutoSelector & Valve L3 route into Throne 1.4.5 DB...");
    const { installThroneProfiles } = await import("./throne-db.mjs");
    const res = installThroneProfiles(opts);
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === "all") {
    console.log("==> [1/4] Updating Valve SDR CIDRs...");
    const { meta } = await updateValveSdrRules({
      outDir: opts.outDir,
      singBoxExe: opts.singBoxExe,
    });
    console.log(`Valve SDR: ${meta.uniqueRelayIps} relays -> ${meta.totalCidrs} CIDRs (srs=${meta.compiledSrs})`);

    console.log("\n==> [2/4] Running isolated end-to-end benchmark...");
    const report = await runBenchmark({
      ...opts,
      onProgress: (msg) => console.log(msg),
    });
    console.log(`Tested ${report.candidatesTested} nodes; ${report.aliveCount} alive >5Mbps.`);

    console.log("\n==> [3/4] Generating & validating configs...");
    const res = generateAllConfigs(opts);
    console.log(JSON.stringify(res, null, 2));

    console.log("\n==> [4/4] Installing profiles into Throne 1.4.5 DB...");
    const { installThroneProfiles } = await import("./throne-db.mjs");
    const throneRes = installThroneProfiles(opts);
    console.log(JSON.stringify(throneRes, null, 2));
    return;
  }

  if (cmd === "check-leaks") {
    const res = checkFilesForLeaks({ rootDir: REPO_ROOT });
    console.log(JSON.stringify(res, null, 2));
    if (res.findings.length > 0) process.exit(1);
    return;
  }

  console.error(`Unknown command: ${cmd}\n`);
  console.log(HELP_TEXT);
  process.exit(1);
}

main().catch((err) => {
  console.error("ERROR:", err.message || err);
  process.exit(1);
});
