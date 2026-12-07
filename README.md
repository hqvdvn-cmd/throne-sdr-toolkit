# throne-sdr-toolkit

[English](README.md) | [Русский](README.ru.md)

Zero-dependency Windows CLI toolkit built on Node.js 22.13+ ESM and built-in `node:sqlite`. It fetches live Valve Steam Datagram Relay (SDR) subnets, benchmarks VLESS and Hysteria2 nodes through an isolated physical-interface `sing-box` instance, builds `sing-box 1.14+` TUN split-tunneling configs, and writes verified profiles directly into `Throne 1.4.5+` (`throne.db`).

> **Disclaimer:** This is an independent community tool. It has no affiliation with Valve Corporation, SagerNet (`sing-box`), or the Throne project.

## Requirements

- **OS:** Windows 10/11 (PowerShell / cmd)
- **Node.js:** `>= 22.13.0` (uses unflagged built-in `node:sqlite`, `node:util` `parseArgs`, and `node:test`; zero npm dependencies)
- **sing-box:** `>= 1.14.0` (required for `valve` `.srs` compilation, `bench`, `build` validation, and `throne` verification)
- **Throne:** `>= 1.4.5` (optional; required only for the `throne` command)

## Quick Start

### 1. Place official binaries

Download official release archives and extract them under `./runtime/` (gitignored), or keep `sing-box.exe` in your `PATH`:

- **sing-box:** download Windows amd64 from [SagerNet/sing-box Releases](https://github.com/SagerNet/sing-box/releases) and extract `sing-box.exe` to `runtime/sing-box/sing-box.exe` (or pass `--sing-box` / `THRONE_SDR_SINGBOX`).
- **Throne:** download Windows release from [throneproj/Throne Releases](https://github.com/throneproj/Throne/releases) and extract to `runtime/Throne/` so `Throne.exe` sits inside `runtime/Throne/` or `runtime/Throne/Throne/` (or pass `--throne-dir` / `THRONE_SDR_THRONE_DIR`).

### 2. Prepare your node list

Copy `examples/nodes.example.txt` to `nodes.txt` (gitignored) and put your own `vless://` (TCP + Reality/TLS) or `hysteria2://` / `hy2://` URIs inside. Plain text (one URI per line, `#` comments ignored) and base64-encoded subscriptions are auto-detected.

```powershell
Copy-Item examples/nodes.example.txt nodes.txt
```

If you already have a legacy NekoBox 4.x installation, you can point directly to its `config/` folder instead of `nodes.txt`:

```powershell
node src/cli.mjs bench --nekobox-dir path/to/nekoray/config --group my-group
```

### 3. Configure routing (optional)

By default the toolkit routes LAN/RFC1918, Valve SDR subnets, and Steam/Valve game processes (`deadlock.exe`, `cs2.exe`, `dota2.exe`, `steam.exe`, `steamwebhelper.exe`) directly, routes Discord (`discord.exe` and Discord domains) through the lowest-jitter pool, and uses `1.1.1.1` for direct DNS and DoH `1.1.1.1` over proxy for remote DNS.

To add custom processes, direct domains, overlay CIDRs (such as Tailscale `100.64.0.0/10`), or node regex filters, copy an example config to `routing.config.json` (gitignored):

```powershell
Copy-Item examples/routing.example.json routing.config.json
```

For optional regional RU split-tunneling (`geosite-category-ru`, `geoip-ru`, `.ru/.su/.xn--p1ai`, direct DNS `77.88.8.8`):

```powershell
Copy-Item examples/routing.ru.example.json routing.config.json
```

> **Note on `ruleSets`:** Custom local or third-party `ruleSets` apply to generated `singbox-*.json` configs. Throne's native `route_profiles` expect built-in rule-set tags (`geosite-*` / `geoip-*`) or remote URLs.

### 4. Run the pipeline

Run all four stages in sequence:

```powershell
npm run all
```

Or run stages individually:

```powershell
npm run valve
npm run bench -- --input nodes.txt
npm run build -- --input nodes.txt
npm run throne -- --input nodes.txt
```

Generated configs, share links, and `throne-setup-guide.md` are written to `generated/` (gitignored).

## Pipeline Architecture

1. **Valve SDR L3 TUN bypass (`valve`)**
   Queries Steam Web API `ISteamApps/GetSDRConfig/v1` for Deadlock (`1422450`), CS2 (`730`), and Dota 2 (`570`), aggregates relay IPv4 addresses into `/24` blocks, merges them with official Valve AS32590 core prefixes, collapses contiguous ranges into minimal CIDRs, and compiles `generated/valve-sdr.srs` via `sing-box rule-set compile`. During `build` and `throne`, these CIDRs are added to TUN `route_exclude_address` so game packets bypass the virtual TUN adapter at Layer 3.
2. **Active-TUN-safe isolated benchmark (`bench`)**
   Detects the physical IPv4 Ethernet or Wi-Fi adapter and spawns a temporary isolated `sing-box` instance with `bind_interface` and `inet4_bind_address` pinned to that physical interface. Each candidate node gets its own local SOCKS5 port (`127.0.0.1:29800+`), allowing accurate measurement even while another VPN or TUN client is active.
3. **WebRTC/Discord UDP + HTTPS + Throughput scoring (`bench`)**
   Runs 4 HTTPS TTFB probes (`one.one.one.one/cdn-cgi/trace`), 16 padded 1200-byte STUN Binding packets over SOCKS5 UDP (`stun.l.google.com:19302`) to measure UDP loss, p95 RTT, and jitter, followed by a sequential 5 MB download (`speed.cloudflare.com/__down`) for reachable nodes. Ranks nodes separately for general speed (`generalScore`) and voice/WebRTC stability (`discordScore`).
4. **Config generation & Throne 1.4.5 SQLite installation (`build`, `throne`)**
   Generates `singbox-gaming.json` (top general + lowest-jitter `discord-auto` + VLESS XUDP fallback) and `singbox-work.json` (top VLESS XUDP for TCP stability), validating both with `sing-box check`. The `throne` step writes the managed group, `AutoSelector`, full-config profiles, Valve L3 route profile, and TUN/DNS settings into `config/throne.db` inside a single transaction, then verifies an isolated copy of the database via `Throne.exe -dump-configs` and `sing-box check`.

## CLI Reference

### Commands

| Command | Script | Description |
|---|---|---|
| `valve` | `npm run valve` | Fetch live Valve SDR relays and compile `valve-sdr.srs` |
| `bench` | `npm run bench` | Benchmark candidate nodes via isolated `sing-box` |
| `build` | `npm run build` | Build and validate `singbox-gaming.json`, `singbox-work.json`, share links, and local guide |
| `throne` | `npm run throne` | Install generated profiles, `AutoSelector`, and route rules into `throne.db` |
| `all` | `npm run all` | Run `valve` -> `bench` -> `build` -> `throne` |
| `check-leaks` | `npm run check-leaks` | Scan repository files for real proxy URIs, UUIDs, local paths, emails, and public IPv4s |

### Flags

| Flag | Short | Description |
|---|---|---|
| `--input <path>` | `-i` | Proxy URI file (plain text or base64 subscription) |
| `--nekobox-dir <dir>` | | Legacy NekoBox 4.x `config/` directory |
| `--group <name>` | `-g` | NekoBox group filter (omitting reads all groups) |
| `--config <path>` | `-c` | Routing JSON config (default: `./routing.config.json` if present) |
| `--sing-box <path>` | | Path to `sing-box.exe` (default: `./runtime/` or `PATH`) |
| `--throne-dir <dir>` | | Path to Throne directory containing `Throne.exe` |
| `--out <dir>` | `-o` | Output directory (default: `./generated`) |
| `--direct-dns <ip>` | | Override direct DNS server (default: `1.1.1.1`) |
| `--include <regex>` | | Keep only nodes whose name matches regex (repeatable) |
| `--exclude <regex>` | | Drop nodes whose name matches regex (repeatable) |
| `--top <n>` | | Maximum top nodes per pool (Discord, General, VLESS; 1–50, default: `5`) |
| `--help` | `-h` | Print CLI help |

### Environment Variables

| Variable | Equivalent Flag |
|---|---|
| `THRONE_SDR_INPUT` | `--input` |
| `THRONE_SDR_NEKOBOX_DIR` | `--nekobox-dir` |
| `THRONE_SDR_CONFIG` | `--config` |
| `THRONE_SDR_SINGBOX` | `--sing-box` |
| `THRONE_SDR_THRONE_DIR` | `--throne-dir` |
| `THRONE_SDR_OUT` | `--out` |
| `THRONE_SDR_EXTRA_DENYLIST` | Comma-separated extra stop-words for `check-leaks` |

## Security & Leak Prevention

- Local node lists (`nodes.txt`), routing overrides (`routing.config.json`), binaries (`runtime/`), generated configs (`generated/`), SQLite databases (`*.db*`), and `.env` files are listed in `.gitignore`.
- Run `npm run check-leaks` before committing or publishing changes. The scanner inspects all non-ignored repository files for proxy credentials, real UUIDs, machine-specific user paths, personal emails, and public IPv4 addresses outside RFC 5737, RFC 1918, RFC 6598, public DNS allowlist, and Valve AS32590 prefixes in `src/valve-sdr.mjs`.
- Run the local unit test suite with `npm test`.

## License

[MIT](LICENSE)
