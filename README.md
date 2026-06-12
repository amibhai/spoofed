# Spoof Toolkit v2.0

**Professional-grade async Python network spoofing suite**
**Interactive menu-driven UI — modelled after wifi_down's architecture**
**Authorized security testing only — by amibhai**

---

## Features at a glance

| Feature | Details |
|---------|---------|
| Architecture | 100% async Python 3.10+ — zero `threading.Thread` |
| UI | Animated 256-color banner + numbered menus + breadcrumbs |
| Dashboard | PRISM live 3-panel TUI (attack log / packet stats / credentials) |
| Logging | HMAC-SHA256-chained structlog audit trail (tamper-evident) |
| Reports | Auto-generated JSON + Markdown + HTML after every session |
| Languages | Auto-detect from `LANG` + manual switch (en, hi, ar, zh, fr, es) |
| Preflight | 16-check system (root, Python, deps, interfaces, terminal) |
| Cleanup | Always restores ARP tables and iptables rules in `finally` blocks |

---

## Attack Modules

| Module | File | What it does |
|--------|------|--------------|
| ARP Spoofing | `attacks/arp_spoof.py` | Cache poison — MitM, DoS, one-way, gateway-only |
| DNS Spoofing | `attacks/dns_spoof.py` | Response injection — selective, spoof-all, rules file, NXDOMAIN |
| Combined MitM | `attacks/combined_mitm.py` | Full ARP + DNS + credential capture as concurrent asyncio tasks |
| SSL Strip | `attacks/ssl_strip.py` | **NEW** — transparent HTTPS downgrade proxy (Linux, iptables) |
| Rogue DHCP | `attacks/rogue_dhcp.py` | **NEW** — hijack default gateway via fake DHCP server |

---

## Quick Start

```bash
# 1. Install
sudo bash install.sh

# 2. Run (interactive menu)
sudo spoof-toolkit

# 3. Or run directly
sudo python3 spoof_toolkit.py

# 4. Preflight check only
sudo python3 spoof_toolkit.py --preflight

# 5. Launch PRISM dashboard directly
sudo python3 spoof_toolkit.py --prism
```

---

## Main Menu

```
╔══════════════════════════════════════════════════════════════════════╗
║             SPOOF TOOLKIT  —  INTERACTIVE MENU                      ║
║                                                                      ║
║   1. ARP Spoofing       — cache poison, MitM, DoS, one-way          ║
║   2. DNS Spoofing       — domain hijack, spoof-all, rules file       ║
║   3. Combined MitM      — full ARP + DNS + credential chain          ║
║   4. SSL Strip          — HTTPS downgrade interception               ║
║   5. Rogue DHCP         — gateway hijack via fake DHCP server        ║
║                                                                      ║
║   6. Wireless Adapter   — detect, monitor mode, channel hop          ║
║   7. PRISM Dashboard    — live 3-panel TUI attack monitor            ║
║   8. Session Report     — generate JSON / Markdown / HTML report     ║
║   9. Preflight Check    — verify all dependencies and privileges      ║
║   L. Language           — switch UI language                         ║
║   0. Exit                                                            ║
╚══════════════════════════════════════════════════════════════════════╝
```

Every option opens a submenu. After any attack completes or is interrupted,
the tool returns to the submenu — never drops you to a shell prompt.

---

## Project Structure

```
spoofing/
├── spoof_toolkit.py          # Entry point — banner, preflight, main menu
├── install.sh                # Auto-install (apt / pacman / dnf)
├── requirements.txt          # scapy, rich, aiofiles, structlog, aiohttp
├── pytest.ini                # asyncio_mode = auto
├── CHANGELOG.md
│
├── core/
│   ├── banner.py             # Animated 256-color ASCII "SPOOF" art + status bar
│   ├── preflight.py          # 16-check dependency/privilege system
│   ├── menu.py               # Reusable numbered menu engine + PromptHelper
│   ├── session.py            # Session state dataclass (shared across all modules)
│   ├── logger.py             # HMAC-SHA256-chained structlog audit logger
│   └── reporter.py           # JSON + Markdown + HTML report generator
│
├── attacks/
│   ├── arp_spoof.py          # Async ARP poisoner (mitm/dos/oneway/gateway_only)
│   ├── dns_spoof.py          # Async DNS injector (selective/spoof_all/rules/nxdomain)
│   ├── combined_mitm.py      # asyncio.TaskGroup orchestrator
│   ├── ssl_strip.py          # Transparent HTTPS-downgrade proxy (Linux)
│   └── rogue_dhcp.py         # Rogue DHCP server
│
├── wireless/
│   └── adapter.py            # WirelessManager — detect, monitor mode, channel hop
│
├── capture/
│   └── credential_sniffer.py # Async credential extractor (HTTP/FTP/SMTP/IMAP/POP3)
│
├── dashboard/
│   └── prism.py              # PRISM live TUI — rich.Live 3-panel layout
│
├── i18n/
│   ├── en.json               # English
│   ├── hi.json               # Hindi (हिन्दी)
│   ├── ar.json               # Arabic (العربية)
│   ├── zh.json               # Chinese (中文)
│   ├── fr.json               # French (Français)
│   └── es.json               # Spanish (Español)
│
├── rules/
│   └── spoof_rules.txt       # DNS spoof rules (domain → fake_ip, wildcards)
│
├── wordlists/
│   └── domains.txt           # ~170 domains for spoof-all mode
│
├── tests/
│   ├── test_arp.py           # ARP packet construction, mode selection, MAC randomize
│   ├── test_dns.py           # Rule matching, wildcard, rules file parsing
│   └── test_session.py       # Session state, credentials, stats, serialization
│
└── output/                   # Reports and logs saved here (gitignored)
```

---

## ARP Spoofing

**Modes:**

| Mode | Poisons | IP Forwarding | Effect |
|------|---------|---------------|--------|
| `mitm` | Victim + Gateway | Yes | Full bidirectional intercept |
| `dos` | Victim (dead MAC) | No | Kill victim connectivity |
| `oneway` | Victim only | No | Capture outbound only |
| `gateway_only` | Gateway only | No | Capture inbound only |

**New in v2.0:**
- ARP storm detection: auto-pause at >500 pkt/s (avoids IDS triggering)
- MAC randomization: randomize source MAC per poison packet
- Gratuitous ARP: broadcast mode affecting entire subnet
- CIDR targeting: `scan_network("192.168.1.0/24", "eth0")` for host discovery
- `asyncio.sleep()` poison loop — no blocking `time.sleep()`
- 5x genuine ARP replies on exit to restore victim/gateway tables

**ARP poison mechanics:**
```
To Victim:   "Gateway (192.168.1.1) is at OUR MAC"  → victim traffic → us
To Gateway:  "Victim (192.168.1.100) is at OUR MAC" → gateway traffic → us
Both poison: all bidirectional traffic flows through attacker
```

---

## DNS Spoofing

**Modes:**

| Mode | Description |
|------|-------------|
| `selective` | Spoof only configured domains |
| `spoof_all` | Redirect every DNS query to fake IP |
| `rules_file` | Load mappings from `rules/spoof_rules.txt` |
| `nxdomain` | Inject NXDOMAIN (DNS-level DoS for specific domains) |

**New in v2.0:**
- Wildcard matching: `*.google.com` matches `maps.google.com`, etc.
- DNSSEC bypass: strip RRSIG records from forged responses
- DoH detection: warns when DNS-over-HTTPS traffic to 8.8.8.8:443 / 1.1.1.1:443 is detected
- AsyncSniffer bridged to asyncio queue — non-blocking alongside ARP loop

**Rules file format** (`rules/spoof_rules.txt`):
```
# domain              fake_ip
google.com            10.0.0.100
*.google.com          10.0.0.100
facebook.com          10.0.0.100
*.bank.com            10.0.0.100
```

**Forged DNS response:**
```
Original query:   192.168.1.100 → DNS: "What is google.com?" (txid: 0x4A2F)

Forged response:
  txid:    0x4A2F  (matches — victim accepts it)
  QR=1, AA=1       (authoritative response)
  Answer:  google.com → 10.0.0.100
  TTL:     60s     (low — prevents long caching)
  RRSIG:   stripped (DNSSEC bypass attempt)
```

---

## Combined MitM

Orchestrates ARP + DNS + credential capture as **concurrent asyncio tasks**:

```
Phase 1: Setup
  ├── Resolve victim and gateway MACs via ARP
  ├── Enable IP forwarding (/proc/sys/net/ipv4/ip_forward)
  └── Configure DNS spoof rules

Phase 2: Attack (concurrent asyncio tasks)
  ├── ARP task:   poison victim ↔ gateway every 2s
  ├── DNS task:   intercept and forge DNS responses
  ├── Cred task:  extract credentials from HTTP/FTP/SMTP/IMAP/POP3
  └── Watchdog:   auto-stop after session.duration seconds (if set)

Phase 3: Cleanup (on Ctrl+C or duration expiry)
  ├── Restore victim ARP table (5x genuine replies)
  ├── Restore gateway ARP table
  ├── Disable IP forwarding
  └── Generate JSON + Markdown + HTML session report
```

Python 3.11+: uses `asyncio.TaskGroup` (structured concurrency).
Python 3.10: falls back to `asyncio.gather`.

---

## SSL Strip (Linux only)

```
Flow:
  1. iptables REDIRECT: victim port-80 → our port 8080
  2. Async transparent proxy on :8080
  3. Rewrite:  Location: https://  →  Location: http://
  4. Strip:    Strict-Transport-Security header
  5. Forward modified traffic to victim

Cleanup: iptables rule removed in finally block (always)
```

> **Note:** HSTS-preloaded sites (Google, Facebook, GitHub, etc.) are protected
> by browser preload lists and cannot be stripped by modern browsers. Most
> effective against custom applications and non-browser HTTP clients.

---

## Rogue DHCP

```
Strategy (no ARP poisoning needed — stealthier):
  1. Listen for DHCPDISCOVER broadcasts
  2. Race the legitimate DHCP server with a DHCPOFFER
  3. DHCPOFFER advertises attacker IP as:
       - default gateway (router option)
       - DNS server (name_server option)
  4. Victim accepts → all traffic routes through attacker
  5. DHCPACK confirms the lease
```

---

## Credential Sniffer

| Protocol | What is extracted |
|----------|-------------------|
| HTTP | Basic Auth (base64), POST form fields, session cookies |
| FTP | USER + PASS commands |
| Telnet | Reconstructed login stream |
| SMTP | AUTH PLAIN / AUTH LOGIN (base64 decode) |
| IMAP | LOGIN username + password |
| POP3 | USER + PASS commands |

All captured credentials appear in real time in the PRISM dashboard and
are written to the session report.

---

## PRISM Live Dashboard

```
┌──────────────────────────────┬──────────────────┬──────────────────────┐
│  ATTACK LOG                  │  PACKET STATS    │  CAPTURED CREDS (3)  │
│  [14:32:01] ARP poison       │  ARP sent:  142  │  [14:31:55] HTTP     │
│  [14:32:03] DNS google.com   │  DNS forged:  37 │  http://example.com  │
│  [14:32:05] CRED HTTP admin  │  Total pkts: 891 │  user: admin         │
│  [14:32:07] ARP poison       │  Creds:       3  │  pass: secret        │
│                              │  ─────────────── │  ─────               │
│                              │  Uptime:  04:12  │  [14:31:58] FTP      │
│                              │  Target: .1.100  │  user: ftpuser       │
└──────────────────────────────┴──────────────────┴──────────────────────┘
```

Updates every 0.5s. Launch via menu option 7 or `--prism` flag.

---

## Session Reports

Generated automatically on Ctrl+C and via menu option 8:

```
output/
  report_YYYYMMDD_HHMMSS.json   — structured data + HMAC integrity hash
  report_YYYYMMDD_HHMMSS.md     — Markdown with tables
  report_YYYYMMDD_HHMMSS.html   — self-contained dark-themed HTML
  session_YYYYMMDD_HHMMSS.jsonl — HMAC-chained audit log
```

Verify audit chain integrity:
```bash
python3 -c "
from core.logger import HMACChainedLogger
from pathlib import Path
valid, count, err = HMACChainedLogger.verify_chain(Path('output/session_XXX.jsonl'))
print('Valid:', valid, 'Entries:', count, 'Error:', err or 'none')
"
```

---

## Wireless Adapter

Auto-detected on startup. Managed via menu option 6.

```python
wm.auto_detect()          # scan /sys/class/net, iw dev, iwconfig
wm.report()               # rich table: name | MAC | mode | driver | chipset
wm.enable_monitor(iface)  # airmon-ng first, then iw fallback
wm.disable_monitor(iface) # restore managed mode
wm.channel_hop(iface, channels=[1..14], interval=0.5)  # async
wm.get_best_interface()   # prefer monitor > managed > wired
```

---

## Preflight Checks

`sudo python3 spoof_toolkit.py --preflight`

| Check | Required |
|-------|----------|
| Running as root | Yes |
| Python >= 3.10 | Yes |
| scapy, rich, aiofiles, structlog | Yes |
| aiohttp | Warn (ssl_strip) |
| iptables, airmon-ng, iw | Warn (Linux features) |
| Network interfaces found | Yes |
| Wireless adapter | Warn (falls back to wired) |
| Terminal width >= 90 | Warn (compact banner) |
| UTF-8 locale, 256-color | Warn |

---

## Installation

```bash
# Full auto-install (Debian/Ubuntu/Arch/Fedora)
sudo bash install.sh

# Manual install
pip3 install scapy rich aiofiles structlog aiohttp pytest pytest-asyncio
sudo apt install aircrack-ng iw net-tools iptables   # Debian/Ubuntu

# Verify
python3 -m pytest tests/ -v    # 35 tests, all should pass
sudo python3 spoof_toolkit.py --preflight
```

---

## Running Tests

```bash
python3 -m pytest tests/ -v
# Expected: 35 passed in ~1s

python3 -m pytest tests/test_arp.py -v     # 8 tests — ARP mode, MAC random, stop event
python3 -m pytest tests/test_dns.py -v     # 10 tests — rule matching, wildcard, file parsing
python3 -m pytest tests/test_session.py -v # 17 tests — state, credentials, stats, serialize
```

---

## Architecture Notes

**Why Python-only:** Scapy is irreplaceable for raw packet crafting and real-time
ARP/DNS injection. asyncio closes the I/O-concurrency gap for attack loops. One
language = one test suite, one install script, one mental model.

**AsyncSniffer bridge pattern:** Scapy's `AsyncSniffer` runs in a background
thread. Packets are forwarded to the asyncio event loop via
`run_coroutine_threadsafe()` + `asyncio.Queue`. Never `asyncio.run()` from a
thread — always `run_coroutine_threadsafe`.

**HMAC audit chain:** Each log entry stores
`_hmac = HMAC-SHA256(prev_hmac + entry_json)`. Any post-hoc modification
breaks the chain from that point forward — detectable via `verify_chain()`.

**Always restore:** Every attack module's `start()` has a `finally` block.
`ARPSpoofer` sends 5x genuine ARP replies. `SSLStrip` removes its iptables rule.
`WirelessManager` restores managed mode. Ctrl+C is always safe.

---

## Legal

**For authorized security testing, CTF competitions, and educational use only.**
Running these tools against networks or systems you do not own or have explicit
written permission to test is illegal in most jurisdictions.

The authors accept no liability for unauthorized use.
