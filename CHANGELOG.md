# Changelog — Spoof Toolkit

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

---

## [2.0.0] — 2026-06-12

### Complete rewrite — god-level async architecture

This version is a ground-up rewrite of the original spoofing toolkit.
Everything from the architecture to the UI has been replaced.

### Added

**Core Infrastructure**
- `core/session.py` — Shared session state dataclass. Single source of truth passed to all modules. Includes `CapturedCredential`, `PacketStats`, and `Session` types with full serialization support.
- `core/logger.py` — HMAC-SHA256-chained structlog audit logger. Each log entry is chained to the previous via HMAC, creating a tamper-evident evidence trail for forensic use.
- `core/banner.py` — Animated 256-color ASCII art banner spelling "SPOOF" in large block letters with wave color cycling. Detects terminal width, 256-color support, and UTF-8 locale. Falls back to compact mode automatically.
- `core/preflight.py` — Comprehensive preflight check system (16 checks): root privileges, Python version, all dependencies, iptables, airmon-ng, network interfaces, wireless adapters, terminal capabilities.
- `core/menu.py` — Reusable numbered menu engine with submenus, breadcrumbs, and `PromptHelper` for consistent input collection.
- `core/reporter.py` — Session report generator producing JSON, Markdown, and HTML from session state. HTML reports are self-contained, styled, dark-themed. Each report includes HMAC integrity checksum.

**Attack Modules (fully async)**
- `attacks/arp_spoof.py` — Async ARP cache poisoner. Modes: `mitm`, `dos`, `oneway`, `gateway_only`. New features: ARP storm detection (auto-pause at >500 pkt/s), MAC randomization, gratuitous ARP mode, CIDR range targeting, asyncio.sleep poison loop (no threading.Thread), IP forwarding enable/disable, 5x genuine ARP restore on exit.
- `attacks/dns_spoof.py` — Async DNS response injector. Modes: `selective`, `spoof_all`, `rules_file`, `nxdomain`. New features: wildcard domain matching (`*.google.com`), per-domain fake IP, DNSSEC bypass (strip RRSIG), DoH detection warning, AsyncSniffer bridged to asyncio queue.
- `attacks/combined_mitm.py` — Full MitM orchestrator running ARP + DNS + credential sniffer as concurrent asyncio tasks via `TaskGroup` (Python 3.11+) or `asyncio.gather` (3.10). Phase-based display. Auto-generates report on stop.
- `attacks/ssl_strip.py` — **NEW** — Transparent HTTPS-downgrade proxy. Uses iptables REDIRECT to intercept port-80 traffic, rewrites `Location: https://` to `http://`, strips `Strict-Transport-Security` headers. Async aiohttp-based proxy. Warns about HSTS-preloaded sites. Cleans iptables rules in finally block.
- `attacks/rogue_dhcp.py` — **NEW** — Rogue DHCP server. Races legitimate DHCP server with offers that advertise the attacker as default gateway and DNS server. Race condition mode. Lease table with rich display. No ARP poisoning required — stealthier on monitored networks.

**Wireless**
- `wireless/adapter.py` — Full wireless adapter manager. Auto-detects via `/sys/class/net`, `iw dev`, `iwconfig`. Enables monitor mode via airmon-ng (with `airmon-ng check kill`) or `iw`/`ip link` fallback. Async channel hopping. Rich table report with name/MAC/mode/driver/chipset columns.

**Capture**
- `capture/credential_sniffer.py` — Async credential extractor. Protocols: HTTP Basic Auth, HTTP POST forms, HTTP session cookies, FTP USER/PASS, Telnet login reconstruction, SMTP AUTH PLAIN/LOGIN (base64 decode), IMAP LOGIN, POP3 USER/PASS. Uses AsyncSniffer bridged to asyncio via `run_coroutine_threadsafe`.

**Dashboard**
- `dashboard/prism.py` — PRISM live TUI dashboard. Three-panel `rich.Live` layout: Attack Log (scrolling with color-coded events) | Packet Stats (counters + uptime + session info) | Captured Credentials (last 20, colored by severity). Updates every 0.5s. Accessible via menu option 7 or `--prism` flag.

**Entry Point**
- `spoof_toolkit.py` — Interactive entry point with animated banner, wireless auto-detection, language auto-detection, full main menu with submenus for all modules, Ctrl+C handling, exit summary with optional report generation.

**i18n / Localization**
- `i18n/en.json` — English UI strings
- `i18n/hi.json` — Hindi UI strings (हिन्दी)
- `i18n/ar.json` — Arabic stub
- `i18n/zh.json` — Chinese stub
- `i18n/fr.json` — French stub
- `i18n/es.json` — Spanish stub
- Auto-detect from `LANG` environment variable. Switch via menu option L.

**Installation**
- `install.sh` — Auto-detect OS (apt/pacman/dnf), install system deps, create venv at `~/.spoof-toolkit/venv`, pip install Python deps, symlink to `/usr/local/bin/spoof-toolkit`.
- `requirements.txt` — `scapy`, `rich`, `aiofiles`, `structlog`, `aiohttp`, `pytest`, `pytest-asyncio`

**Tests**
- `tests/test_arp.py` — ARP packet construction, MAC randomization, mode selection, stop-event termination
- `tests/test_dns.py` — Rule matching (exact, wildcard, spoof_all), rules file parsing, edge cases
- `tests/test_session.py` — Session creation, credential storage, packet stats, DNS log, serialization

**Other**
- `wordlists/domains.txt` — Top ~170 domains for spoof-all mode
- `rules/spoof_rules.txt` — Updated example DNS rules with wildcard examples
- `.gitignore` — Excludes output/, pcaps/, logs, venv, pycache
- `CHANGELOG.md` — This file

### Changed

- `attacks/arp_spoof.py` — Complete rewrite. Threading replaced with asyncio. All scapy send calls run in executor. Storm detection added. Restore sends 5x genuine replies.
- `attacks/dns_spoof.py` — Complete rewrite. Full async with AsyncSniffer. DoH detection. DNSSEC bypass.
- `attacks/combined_mitm.py` — Complete rewrite. TaskGroup orchestration. Phase display. Auto-report.
- `rules/spoof_rules.txt` — Expanded with wildcard examples and comments.

### Removed

- `utils/spoof_utils.py` — Functionality absorbed into `core/` modules.
- `attacks/menu.py` — Replaced by `core/menu.py` with full reusable engine.
- All `threading.Thread` usage — replaced with asyncio throughout.
- All `time.sleep()` in attack loops — replaced with `asyncio.sleep()`.

### Architecture Notes

- **Single language**: Python 3.10+ only. No Go/C shims. Scapy handles raw packets; asyncio handles concurrency.
- **Async bridge pattern**: AsyncSniffer (thread-based) bridges to asyncio via `run_coroutine_threadsafe()` + `asyncio.Queue`.
- **Always restore**: Every attack module has `finally` blocks that restore ARP tables and clean iptables rules.
- **Session state**: All runtime data lives in `Session` and is serialized to reports on exit.
- **Evidence integrity**: HMAC-chained audit log — any post-hoc modification breaks the chain.

---

## [1.0.0] — 2025-01-01

### Initial release

- `attacks/arp_spoof.py` — ARP cache poisoning (MitM, DoS, one-way) using threading.Thread
- `attacks/dns_spoof.py` — DNS response injection with domain hijacking
- `attacks/combined_mitm.py` — Combined ARP + DNS chain with threading
- `utils/spoof_utils.py` — Shared utilities (WirelessChecker, MAC resolution, credential sniffer)
- `rules/spoof_rules.txt` — Basic DNS spoof rules file
- Wireless adapter auto-detection via WirelessChecker class
- Basic credential capture: HTTP, FTP, Telnet
- Clean ARP table restore on Ctrl+C
