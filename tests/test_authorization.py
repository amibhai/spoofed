"""Tests for engagement authorization and scope enforcement."""

from __future__ import annotations

import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.authorization import (  # noqa: E402
    SCOPE_ENV,
    AuthorizationError,
    EngagementScope,
    load_scope,
    load_scope_from_env,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_SCOPE = REPO_ROOT / "rules" / "engagement.example.json"

# A moment inside the example engagement window.
IN_WINDOW = datetime(2026, 8, 15, 12, 0, tzinfo=timezone.utc)


def _scope(**overrides) -> EngagementScope:
    """Build a minimal valid scope via from_dict, with open-ended window."""
    data = {
        "engagement_id": "TEST-1",
        "authorized_by": "Test Authorizer",
        "authorized_networks": ["10.0.0.0/24"],
    }
    data.update(overrides)
    return EngagementScope.from_dict(data)


# ── IP scope ────────────────────────────────────────────────────────────────

class TestIPScope:
    def test_in_scope_ip_authorized(self):
        s = _scope()
        assert s.is_ip_authorized("10.0.0.50") is True

    def test_out_of_scope_ip_rejected(self):
        s = _scope()
        assert s.is_ip_authorized("10.0.1.50") is False
        assert s.is_ip_authorized("8.8.8.8") is False

    def test_bare_host_address(self):
        s = _scope(authorized_networks=["192.168.1.10"])
        assert s.is_ip_authorized("192.168.1.10") is True
        assert s.is_ip_authorized("192.168.1.11") is False

    def test_ipv6_scope(self):
        s = _scope(authorized_networks=["fd00:abcd::/64"])
        assert s.is_ip_authorized("fd00:abcd::1") is True
        assert s.is_ip_authorized("fd00:beef::1") is False

    def test_denied_overrides_allow(self):
        s = _scope(authorized_networks=["10.0.0.0/16"], denied_networks=["10.0.5.0/24"])
        assert s.is_ip_authorized("10.0.4.9") is True
        assert s.is_ip_authorized("10.0.5.9") is False  # no-strike wins

    def test_empty_networks_fail_closed(self):
        # SSID present so from_dict accepts it, but IP dimension authorizes nothing.
        s = _scope(authorized_networks=[], authorized_ssids=["LAB"])
        assert s.is_ip_authorized("10.0.0.1") is False

    def test_malformed_ip_is_not_authorized(self):
        s = _scope()
        assert s.is_ip_authorized("not-an-ip") is False


# ── MAC / SSID / BSSID scope ─────────────────────────────────────────────────

class TestOtherDimensions:
    def test_mac_unconstrained_when_allowlist_empty(self):
        s = _scope()  # no authorized_macs
        assert s.is_mac_authorized("aa:bb:cc:dd:ee:ff") is True

    def test_mac_allowlist_enforced(self):
        s = _scope(authorized_macs=["AA-BB-CC-DD-EE-FF"])
        assert s.is_mac_authorized("aa:bb:cc:dd:ee:ff") is True   # normalization
        assert s.is_mac_authorized("11:22:33:44:55:66") is False

    def test_denied_mac_overrides(self):
        s = _scope(denied_macs=["aa:bb:cc:dd:ee:ff"])
        assert s.is_mac_authorized("aa:bb:cc:dd:ee:ff") is False

    def test_ssid_fail_closed(self):
        s = _scope()  # no authorized_ssids
        assert s.is_ssid_authorized("anything") is False

    def test_ssid_allowlist(self):
        s = _scope(authorized_ssids=["LAB-NET"])
        assert s.is_ssid_authorized("LAB-NET") is True
        assert s.is_ssid_authorized("CorpNet") is False

    def test_bssid_unconstrained_when_empty(self):
        s = _scope()
        assert s.is_bssid_authorized("00:11:22:33:44:55") is True


# ── Time window ──────────────────────────────────────────────────────────────

class TestWindow:
    def _windowed(self):
        now = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
        return _scope(
            start=(now - timedelta(hours=1)).isoformat(),
            end=(now + timedelta(hours=1)).isoformat(),
        ), now

    def test_within_window(self):
        s, now = self._windowed()
        assert s.is_within_window(now) is True

    def test_before_window(self):
        s, now = self._windowed()
        assert s.is_within_window(now - timedelta(hours=2)) is False

    def test_after_window(self):
        s, now = self._windowed()
        assert s.is_within_window(now + timedelta(hours=2)) is False

    def test_open_ended_window_always_valid(self):
        s = _scope()  # no start/end
        assert s.is_within_window(datetime(2000, 1, 1, tzinfo=timezone.utc)) is True


# ── assert_target guard ──────────────────────────────────────────────────────

class TestAssertTarget:
    def test_in_scope_passes(self):
        _scope().assert_target(ip="10.0.0.5", kind="arp_spoof")  # no raise

    def test_out_of_scope_raises_with_ip_in_message(self):
        with pytest.raises(AuthorizationError) as ei:
            _scope().assert_target(ip="10.9.9.9", kind="arp_spoof")
        assert "10.9.9.9" in str(ei.value)
        assert "OUT OF SCOPE" in str(ei.value)

    def test_closed_window_raises_even_when_ip_in_scope(self):
        s = _scope(
            start="2030-01-01T00:00:00+00:00",
            end="2030-01-02T00:00:00+00:00",
        )
        with pytest.raises(AuthorizationError) as ei:
            s.assert_target(ip="10.0.0.5", now=datetime(2026, 1, 1, tzinfo=timezone.utc))
        assert "window" in str(ei.value).lower()

    def test_mac_allowlist_violation_raises(self):
        s = _scope(authorized_macs=["aa:bb:cc:dd:ee:ff"])
        with pytest.raises(AuthorizationError):
            s.assert_target(ip="10.0.0.5", mac="00:00:00:00:00:01")

    def test_out_of_scope_ssid_raises(self):
        s = _scope(authorized_ssids=["LAB"])
        with pytest.raises(AuthorizationError):
            s.assert_target(ssid="NeighborWiFi")


# ── Fingerprint / serialization ──────────────────────────────────────────────

class TestFingerprint:
    def test_fingerprint_is_deterministic(self):
        assert _scope().fingerprint() == _scope().fingerprint()

    def test_fingerprint_changes_with_scope(self):
        a = _scope(authorized_networks=["10.0.0.0/24"])
        b = _scope(authorized_networks=["10.0.1.0/24"])
        assert a.fingerprint() != b.fingerprint()

    def test_fingerprint_is_sha256_hex(self):
        fp = _scope().fingerprint()
        assert len(fp) == 64
        int(fp, 16)  # parses as hex

    def test_to_dict_carries_fingerprint_and_window(self):
        d = _scope().to_dict()
        assert d["fingerprint"] == _scope().fingerprint()
        assert "window_open" in d


# ── from_dict validation ─────────────────────────────────────────────────────

class TestValidation:
    def test_missing_engagement_id(self):
        with pytest.raises(AuthorizationError):
            EngagementScope.from_dict({"authorized_by": "x", "authorized_networks": ["10.0.0.0/24"]})

    def test_missing_authorized_by(self):
        with pytest.raises(AuthorizationError):
            EngagementScope.from_dict({"engagement_id": "x", "authorized_networks": ["10.0.0.0/24"]})

    def test_start_after_end(self):
        with pytest.raises(AuthorizationError):
            _scope(start="2026-02-01T00:00:00+00:00", end="2026-01-01T00:00:00+00:00")

    def test_no_authorized_dimension(self):
        with pytest.raises(AuthorizationError):
            EngagementScope.from_dict({"engagement_id": "x", "authorized_by": "y"})

    def test_invalid_network_string(self):
        with pytest.raises(AuthorizationError):
            _scope(authorized_networks=["10.0.0.0/999"])


# ── File / env loading ───────────────────────────────────────────────────────

class TestLoading:
    def test_load_example_scope(self):
        s = load_scope(EXAMPLE_SCOPE)
        assert s.engagement_id == "ACME-2026-Q3-INTERNAL"
        assert s.is_ip_authorized("10.20.0.50") is True
        assert s.is_ip_authorized("10.20.0.5") is False   # no-strike DC
        assert s.is_ssid_authorized("ACME-LAB-TEST") is True

    def test_load_missing_file(self):
        with pytest.raises(AuthorizationError):
            load_scope(REPO_ROOT / "rules" / "does-not-exist.json")

    def test_env_unset_returns_none(self, monkeypatch):
        monkeypatch.delenv(SCOPE_ENV, raising=False)
        assert load_scope_from_env() is None

    def test_env_set_loads_scope(self, monkeypatch):
        monkeypatch.setenv(SCOPE_ENV, str(EXAMPLE_SCOPE))
        s = load_scope_from_env()
        assert s is not None
        assert s.engagement_id == "ACME-2026-Q3-INTERNAL"


# ── Session integration ──────────────────────────────────────────────────────

class TestSessionIntegration:
    def test_no_scope_is_dry_run(self):
        from core.session import new_session
        s = new_session()
        assert s.scope is None
        assert s.is_live() is False
        s.guard(ip="1.2.3.4")  # no-op, must not raise

    def test_scope_enables_live_fire(self):
        from core.session import new_session
        s = new_session()
        s.scope = _scope()
        assert s.is_live() is True

    def test_safe_mode_forces_dry_run_even_with_scope(self):
        from core.session import new_session
        s = new_session()
        s.scope = _scope()
        s.safe_mode = True
        assert s.is_live() is False

    def test_guard_raises_on_out_of_scope(self):
        from core.session import new_session
        s = new_session()
        s.scope = _scope()
        with pytest.raises(AuthorizationError):
            s.guard(ip="10.9.9.9", kind="arp_spoof")

    def test_to_dict_reports_mode_and_authorization(self):
        from core.session import new_session
        s = new_session()
        d = s.to_dict()
        assert d["mode"] == "dry-run"
        assert d["authorization"] is None

        s.scope = _scope()
        d2 = s.to_dict()
        assert d2["mode"] == "live"
        assert d2["authorization"]["engagement_id"] == "TEST-1"
