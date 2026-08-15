"""Session state — single source of truth passed to all attack modules."""

from __future__ import annotations

import platform
import time
import uuid
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Dict, List, Optional

if TYPE_CHECKING:
    from core.authorization import EngagementScope


@dataclass
class CapturedCredential:
    """A single credential extracted from network traffic."""
    protocol: str
    url: str
    username: str
    password: str
    timestamp: float = field(default_factory=time.time)
    source_ip: str = ""

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to dict for report generation."""
        return {
            "protocol": self.protocol,
            "url": self.url,
            "username": self.username,
            "password": self.password,
            "timestamp": self.timestamp,
            "source_ip": self.source_ip,
        }


@dataclass
class PacketStats:
    """Live packet counters updated by attack modules."""
    arp_sent: int = 0
    arp_received: int = 0
    dns_intercepted: int = 0
    dns_forged: int = 0
    http_captured: int = 0
    ftp_captured: int = 0
    total_captured: int = 0
    dhcp_offers_sent: int = 0
    ssl_stripped: int = 0
    # 802.11
    deauth_sent: int = 0
    beacon_sent: int = 0
    # IPv6
    ra_sent: int = 0
    ndp_sent: int = 0
    # LLMNR / NBT-NS / mDNS
    llmnr_answered: int = 0
    # Captive portal
    portal_captures: int = 0
    # WPAD
    wpad_served: int = 0
    # Dry-run: packets crafted and validated but deliberately not transmitted
    simulated: int = 0

    def to_dict(self) -> Dict[str, int]:
        """Serialize to dict for report generation."""
        return {
            "arp_sent": self.arp_sent,
            "arp_received": self.arp_received,
            "dns_intercepted": self.dns_intercepted,
            "dns_forged": self.dns_forged,
            "http_captured": self.http_captured,
            "ftp_captured": self.ftp_captured,
            "total_captured": self.total_captured,
            "dhcp_offers_sent": self.dhcp_offers_sent,
            "ssl_stripped": self.ssl_stripped,
            "deauth_sent": self.deauth_sent,
            "beacon_sent": self.beacon_sent,
            "ra_sent": self.ra_sent,
            "ndp_sent": self.ndp_sent,
            "llmnr_answered": self.llmnr_answered,
            "portal_captures": self.portal_captures,
            "wpad_served": self.wpad_served,
            "simulated": self.simulated,
        }


@dataclass
class Session:
    """Global session state shared across all toolkit modules."""

    # Identity
    session_id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    version: str = "2.1.0"
    start_time: float = field(default_factory=time.time)

    # Network configuration
    iface: str = ""
    target_ip: str = ""
    gateway_ip: str = ""
    target_mac: str = ""
    gateway_mac: str = ""
    attacker_ip: str = ""
    attacker_mac: str = ""
    fake_ip: str = ""

    # DNS configuration
    spoof_domains: List[str] = field(default_factory=list)
    spoof_all: bool = False
    dns_rules: Dict[str, str] = field(default_factory=dict)

    # Attack mode
    arp_mode: str = "mitm"          # mitm | dos | oneway | gateway_only
    dns_mode: str = "selective"     # selective | spoof_all | rules_file | nxdomain
    duration: Optional[int] = None  # seconds, None = run until Ctrl+C
    mac_randomize: bool = False
    gratuitous: bool = False

    # Runtime state
    attacks_run: List[str] = field(default_factory=list)
    dns_log: List[Dict[str, Any]] = field(default_factory=list)
    captured_creds: List[CapturedCredential] = field(default_factory=list)
    stats: PacketStats = field(default_factory=PacketStats)
    event_log: List[str] = field(default_factory=list)

    # Wireless
    monitor_iface: Optional[str] = None
    wireless_manager: Any = None

    # Language
    language: str = "en"

    # Evasion
    timing_jitter: float = 0.0   # ±seconds of random delay added to each packet burst

    # Authorization / scope control
    scope: Optional["EngagementScope"] = None   # loaded rules-of-engagement, if any
    safe_mode: bool = False                      # True = build packets but never transmit

    # Flags
    ip_forwarding_enabled: bool = False
    running: bool = False

    @property
    def duration_seconds(self) -> float:
        """Elapsed time since session start."""
        return time.time() - self.start_time

    @property
    def os_info(self) -> str:
        """Platform string for display."""
        return f"{platform.system()} {platform.machine()}"

    def log_event(self, msg: str) -> None:
        """Append a timestamped event to the session event log."""
        ts = time.strftime("%H:%M:%S")
        self.event_log.append(f"[{ts}] {msg}")

    def add_credential(self, cred: CapturedCredential) -> None:
        """Thread-safe credential append (list.append is GIL-safe)."""
        self.captured_creds.append(cred)
        self.log_event(f"CRED {cred.protocol} {cred.username}@{cred.url}")

    def add_dns_entry(self, domain: str, qtype: str, forged_to: str) -> None:
        """Record a DNS intercept in the session log."""
        entry = {
            "timestamp": time.strftime("%H:%M:%S"),
            "domain": domain,
            "type": qtype,
            "forged_to": forged_to,
        }
        self.dns_log.append(entry)

    # ── Authorization / scope control ────────────────────────────────────────

    def is_live(self) -> bool:
        """True only when packets may actually be transmitted.

        Live fire requires (a) a loaded engagement scope and (b) safe_mode off.
        With no scope the toolkit is *dry-run only* — it builds and validates
        packets but never puts them on the wire.
        """
        return self.scope is not None and not self.safe_mode

    def guard(
        self,
        *,
        ip: Optional[str] = None,
        mac: Optional[str] = None,
        ssid: Optional[str] = None,
        bssid: Optional[str] = None,
        kind: str = "",
    ) -> None:
        """Enforce engagement scope for a target before an attack touches it.

        Raises ``core.authorization.AuthorizationError`` if a scope is loaded
        and the target falls outside it. When no scope is loaded this is a
        no-op (the dry-run guarantee in :meth:`is_live` still applies), so the
        call is always safe to make from any attack module.
        """
        if self.scope is None:
            return
        self.scope.assert_target(ip=ip, mac=mac, ssid=ssid, bssid=bssid, kind=kind)

    def authorization_dict(self) -> Optional[Dict[str, Any]]:
        """Serializable record of the authorization in force (or None)."""
        return self.scope.to_dict() if self.scope is not None else None

    def to_dict(self) -> Dict[str, Any]:
        """Serialize full session state for report generation."""
        return {
            "session_id": self.session_id,
            "version": self.version,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "os": self.os_info,
            "interface": self.iface,
            "target": self.target_ip,
            "gateway": self.gateway_ip,
            "fake_ip": self.fake_ip,
            "attacks_run": self.attacks_run,
            "duration_seconds": round(self.duration_seconds, 1),
            "mode": "live" if self.is_live() else ("safe" if self.safe_mode else "dry-run"),
            "authorization": self.authorization_dict(),
            "packets": self.stats.to_dict(),
            "credentials": [c.to_dict() for c in self.captured_creds],
            "dns_log": self.dns_log[-500:],
            "events": self.event_log[-200:],
        }


def new_session() -> Session:
    """Create a fresh session with default values."""
    return Session()
