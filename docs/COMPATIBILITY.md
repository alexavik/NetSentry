# Platform Compatibility Report

## Tested Environment (Verified Live)

| Component | Observed Value |
| --- | --- |
| Operating System | Android 13 (Linux `4.19.157-perf+` `aarch64`) via Termux `0.118.0` (non-root) |
| Python Version | `3.14.10` (`aarch64-linux-android`) |
| Node.js / Package Manager | Node `v26.13.1`, `pnpm` `12.22.0` |
| Backend Tests | `19/19 passed` (`pytest -v`) |
| Frontend Tests & Build | `3/3 passed` (`vitest run`), `tsc --noEmit` & `vite build` succeeded |

## Feature Support Matrix

| Feature | Android Termux (Non-Root, Tested) | Linux (Desktop, CI-checked) | Windows 10/11 (CI-checked) |
| --- | --- | --- | --- |
| Interface enumeration | Limited (`ifconfig` / UDP fallback) | Full (`psutil`) | Full (`psutil`) |
| Interface byte/bandwidth counters | Unavailable (`/proc/net/dev` SELinux denied) | Full (`psutil`) | Full (`psutil`) |
| Active OS socket count | Unavailable (`/proc/net/tcp` & netlink denied) | Full/Limited (`psutil`) | Full (`psutil`) |
| DNS lookup & latency probes | Full (UDP DNS + `getaddrinfo`) | Full | Full |
| TCP connectivity & latency probes | Full (`asyncio` sockets) | Full | Full |
| ICMP ping & packet loss | Full (`ping` binary) | Full | Full |
| Authorized local subnet discovery | Limited (conservative TCP probes; ARP denied) | Full (ARP + TCP probes) | Full (ARP + TCP probes) |
| Default gateway detection | Limited (`.1` subnet candidate; `/proc/net/route` denied) | Full (`/proc/net/route`) | Full (`ipconfig`) |
| Raw packet capture | Unavailable (requires root) | Root / `CAP_NET_RAW` only | Admin / Npcap (not enabled) |

*Note: Linux and Windows runtime tests are configured via GitHub Actions CI matrix; only Android Termux ARM64 was directly executed on this device.*
