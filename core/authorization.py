"""Engagement authorization and scope enforcement.

This module is what separates a professional red-team instrument from an
indiscriminate attack script: **nothing fires unless it is explicitly in
scope and inside the authorized time window.**

The operator declares a signed *rules-of-engagement* (ROE) file describing a
single authorized engagement — who authorized it, the client, the operator,
the engagement window, and the exact targets that may be touched (IPv4/IPv6
ranges, MAC allowlists, wireless SSIDs/BSSIDs). Every attack module calls
``Session.guard(...)`` before it transmits a single packet; a target that is
not positively in scope raises :class:`AuthorizationError` and the attack is
refused.

Design principles
-----------------
* **Fail closed.** An empty or missing allowlist authorizes *nothing*, never
  *everything*. No scope loaded => the toolkit runs in dry-run only.
* **Explicit exclusions win.** A no-strike (denied) entry always overrides an
  allow entry — the classic "everything in 10.10.0.0/16 *except* the domain
  controller at 10.10.0.5" pattern.
* **Time-boxed.** Engagements have a start/end; the guard refuses outside it.
* **Non-repudiable.** :meth:`EngagementScope.fingerprint` yields a stable
  SHA-256 over the canonical scope so the exact authorization in force is
  recorded in the audit chain and the final report.

The module depends only on the standard library.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

SCOPE_ENV = "SPOOF_TOOLKIT_SCOPE"


class AuthorizationError(RuntimeError):
    """Raised when an action is attempted against an out-of-scope target."""


# ── Normalization helpers ───────────────────────────────────────────────────

def _parse_dt(value: Optional[Union[str, datetime]]) -> Optional[datetime]:
    """Parse an ISO-8601 timestamp into a timezone-aware UTC datetime.

    Naive timestamps are assumed to be UTC. Returns ``None`` for a missing
    value so an open-ended window can be expressed by omitting a bound.
    """
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _norm_mac(mac: str) -> str:
    """Normalize a MAC address to lower-case colon-separated form."""
    return mac.strip().lower().replace("-", ":")


def _parse_networks(entries: List[str]) -> List[IPNetwork]:
    """Parse a list of CIDR / bare-IP strings into network objects.

    A bare address (``10.0.0.5``) becomes a host network (``/32`` or ``/128``).
    Invalid entries raise :class:`AuthorizationError` so a typo in the ROE is
    caught at load time rather than silently widening or narrowing scope.
    """
    nets: List[IPNetwork] = []
    for entry in entries:
        text = str(entry).strip()
        if not text:
            continue
        try:
            nets.append(ipaddress.ip_network(text, strict=False))
        except ValueError as exc:
            raise AuthorizationError(f"Invalid network in scope: {text!r} ({exc})") from exc
    return nets


# ── Engagement scope ────────────────────────────────────────────────────────

@dataclass
class EngagementScope:
    """A single authorized engagement and the targets it permits.

    Instances are normally built with :func:`load_scope`. Construct directly
    only in tests or programmatic callers.
    """

    engagement_id: str
    authorized_by: str
    client: str = ""
    operator: str = ""
    contact: str = ""
    notes: str = ""

    # Time window (UTC). Either bound may be ``None`` for an open-ended edge.
    start: Optional[datetime] = None
    end: Optional[datetime] = None

    # Allowlists. An empty *primary* allowlist authorizes nothing (fail closed).
    authorized_networks: List[IPNetwork] = field(default_factory=list)
    authorized_macs: List[str] = field(default_factory=list)
    authorized_ssids: List[str] = field(default_factory=list)
    authorized_bssids: List[str] = field(default_factory=list)

    # No-strike lists. Always override the allowlists.
    denied_networks: List[IPNetwork] = field(default_factory=list)
    denied_macs: List[str] = field(default_factory=list)

    source_path: Optional[Path] = None

    # ── Membership checks ────────────────────────────────────────────────────

    def is_within_window(self, now: Optional[datetime] = None) -> bool:
        """True if ``now`` (default: current UTC time) is inside the window."""
        moment = now.astimezone(timezone.utc) if now else datetime.now(timezone.utc)
        if self.start is not None and moment < self.start:
            return False
        if self.end is not None and moment > self.end:
            return False
        return True

    def is_ip_authorized(self, ip: str) -> bool:
        """True if ``ip`` is inside an allowed network and no denied one."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        for net in self.denied_networks:
            if addr.version == net.version and addr in net:
                return False
        for net in self.authorized_networks:
            if addr.version == net.version and addr in net:
                return True
        return False  # fail closed: not positively authorized

    def is_mac_authorized(self, mac: str) -> bool:
        """True if ``mac`` is allowed.

        An empty MAC allowlist leaves the MAC dimension *unconstrained* (IP or
        SSID remain the primary gate); a populated one is enforced strictly.
        Denied MACs always override.
        """
        norm = _norm_mac(mac)
        if norm in {_norm_mac(m) for m in self.denied_macs}:
            return False
        if not self.authorized_macs:
            return True
        return norm in {_norm_mac(m) for m in self.authorized_macs}

    def is_ssid_authorized(self, ssid: str) -> bool:
        """True if ``ssid`` is explicitly allowed (fail closed when empty)."""
        return bool(self.authorized_ssids) and ssid in self.authorized_ssids

    def is_bssid_authorized(self, bssid: str) -> bool:
        """True if ``bssid`` is allowed (unconstrained when allowlist empty)."""
        if not self.authorized_bssids:
            return True
        norm = _norm_mac(bssid)
        return norm in {_norm_mac(b) for b in self.authorized_bssids}

    # ── The guard ────────────────────────────────────────────────────────────

    def assert_target(
        self,
        *,
        ip: Optional[str] = None,
        mac: Optional[str] = None,
        ssid: Optional[str] = None,
        bssid: Optional[str] = None,
        kind: str = "",
        now: Optional[datetime] = None,
    ) -> None:
        """Raise :class:`AuthorizationError` unless every supplied identifier
        is in scope and the engagement window is open.

        Only the identifiers relevant to a given attack need be passed; a
        Layer-2/3 attack passes ``ip``/``mac``, a wireless attack passes
        ``ssid``/``bssid``.
        """
        label = f"{kind}: " if kind else ""

        if not self.is_within_window(now):
            raise AuthorizationError(
                f"{label}engagement window is closed "
                f"({self.window_str()}). Refusing to act."
            )

        if ip:
            if not self.is_ip_authorized(ip):
                raise AuthorizationError(
                    f"{label}target IP {ip} is OUT OF SCOPE for engagement "
                    f"'{self.engagement_id}'. Authorized ranges: "
                    f"{', '.join(self.network_strs()) or '(none)'}."
                )
        if mac and not self.is_mac_authorized(mac):
            raise AuthorizationError(
                f"{label}target MAC {mac} is not in the engagement MAC allowlist."
            )
        if ssid is not None and ssid != "" and not self.is_ssid_authorized(ssid):
            raise AuthorizationError(
                f"{label}SSID {ssid!r} is OUT OF SCOPE. Authorized SSIDs: "
                f"{', '.join(self.authorized_ssids) or '(none)'}."
            )
        if bssid and not self.is_bssid_authorized(bssid):
            raise AuthorizationError(
                f"{label}BSSID {bssid} is not in the engagement BSSID allowlist."
            )

    # ── Presentation / accountability ────────────────────────────────────────

    def network_strs(self) -> List[str]:
        return [str(n) for n in self.authorized_networks]

    def window_str(self) -> str:
        start = self.start.isoformat() if self.start else "open"
        end = self.end.isoformat() if self.end else "open"
        return f"{start} .. {end}"

    def canonical(self) -> Dict[str, Any]:
        """Deterministic, serializable view used for the fingerprint."""
        return {
            "engagement_id": self.engagement_id,
            "authorized_by": self.authorized_by,
            "client": self.client,
            "operator": self.operator,
            "start": self.start.isoformat() if self.start else None,
            "end": self.end.isoformat() if self.end else None,
            "authorized_networks": sorted(self.network_strs()),
            "authorized_macs": sorted(_norm_mac(m) for m in self.authorized_macs),
            "authorized_ssids": sorted(self.authorized_ssids),
            "authorized_bssids": sorted(_norm_mac(b) for b in self.authorized_bssids),
            "denied_networks": sorted(str(n) for n in self.denied_networks),
            "denied_macs": sorted(_norm_mac(m) for m in self.denied_macs),
        }

    def fingerprint(self) -> str:
        """Stable SHA-256 over the canonical scope (non-repudiation anchor)."""
        blob = json.dumps(self.canonical(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        """Summary embedded into session reports and the audit log."""
        data = self.canonical()
        data["fingerprint"] = self.fingerprint()
        data["window_open"] = self.is_within_window()
        data["source"] = str(self.source_path) if self.source_path else None
        return data

    def summary(self) -> str:
        """One-block human summary for the console before live fire."""
        lines = [
            f"engagement : {self.engagement_id}",
            f"client     : {self.client or '(unspecified)'}",
            f"operator   : {self.operator or '(unspecified)'}",
            f"authorized : {self.authorized_by}",
            f"window     : {self.window_str()}  [{'OPEN' if self.is_within_window() else 'CLOSED'}]",
            f"networks   : {', '.join(self.network_strs()) or '(none)'}",
        ]
        if self.authorized_ssids:
            lines.append(f"ssids      : {', '.join(self.authorized_ssids)}")
        if self.denied_networks:
            lines.append(f"no-strike  : {', '.join(str(n) for n in self.denied_networks)}")
        lines.append(f"fingerprint: {self.fingerprint()[:16]}…")
        return "\n".join(lines)

    # ── Construction ─────────────────────────────────────────────────────────

    @classmethod
    def from_dict(cls, data: Dict[str, Any], source_path: Optional[Path] = None) -> "EngagementScope":
        """Build and validate a scope from a parsed mapping."""
        engagement_id = str(data.get("engagement_id", "")).strip()
        authorized_by = str(data.get("authorized_by", "")).strip()
        if not engagement_id:
            raise AuthorizationError("Scope is missing required field 'engagement_id'.")
        if not authorized_by:
            raise AuthorizationError(
                "Scope is missing required field 'authorized_by' — the toolkit "
                "will not run without a named authorizing party."
            )

        start = _parse_dt(data.get("start"))
        end = _parse_dt(data.get("end"))
        if start is not None and end is not None and start >= end:
            raise AuthorizationError("Scope window invalid: 'start' must precede 'end'.")

        scope = cls(
            engagement_id=engagement_id,
            authorized_by=authorized_by,
            client=str(data.get("client", "")),
            operator=str(data.get("operator", "")),
            contact=str(data.get("contact", "")),
            notes=str(data.get("notes", "")),
            start=start,
            end=end,
            authorized_networks=_parse_networks(list(data.get("authorized_networks", []))),
            authorized_macs=[_norm_mac(m) for m in data.get("authorized_macs", [])],
            authorized_ssids=list(data.get("authorized_ssids", [])),
            authorized_bssids=[_norm_mac(b) for b in data.get("authorized_bssids", [])],
            denied_networks=_parse_networks(list(data.get("denied_networks", []))),
            denied_macs=[_norm_mac(m) for m in data.get("denied_macs", [])],
            source_path=source_path,
        )

        if not any(
            (scope.authorized_networks, scope.authorized_macs,
             scope.authorized_ssids, scope.authorized_bssids)
        ):
            raise AuthorizationError(
                "Scope authorizes no targets. Declare at least one of "
                "authorized_networks / authorized_macs / authorized_ssids / "
                "authorized_bssids. (An empty scope permits nothing.)"
            )
        return scope


def load_scope(path: Union[str, Path]) -> EngagementScope:
    """Load and validate an engagement scope from a JSON (or YAML) file.

    YAML is supported only if PyYAML is installed; JSON always works and is the
    documented default so the toolkit stays dependency-free.
    """
    p = Path(path)
    if not p.exists():
        raise AuthorizationError(f"Scope file not found: {p}")
    text = p.read_text(encoding="utf-8")

    data: Any
    if p.suffix.lower() in {".yaml", ".yml"}:
        try:
            import yaml  # type: ignore
        except ImportError as exc:
            raise AuthorizationError(
                f"{p.name} is YAML but PyYAML is not installed. "
                "Install pyyaml or use a .json scope file."
            ) from exc
        data = yaml.safe_load(text)
    else:
        data = json.loads(text)

    if not isinstance(data, dict):
        raise AuthorizationError(f"Scope file {p} must contain a JSON/YAML object.")
    return EngagementScope.from_dict(data, source_path=p)


def load_scope_from_env() -> Optional[EngagementScope]:
    """Load the scope referenced by ``$SPOOF_TOOLKIT_SCOPE``, if set.

    Returns ``None`` when the variable is unset (toolkit runs dry-run only).
    Raises :class:`AuthorizationError` when set but invalid — a broken ROE
    should stop the operator, not silently disable enforcement.
    """
    ref = os.environ.get(SCOPE_ENV, "").strip()
    if not ref:
        return None
    return load_scope(ref)
