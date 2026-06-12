"""Tests for attacks/deauth.py — 802.11 deauthentication module."""

from __future__ import annotations

import asyncio
import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from core.session import new_session, Session
from attacks.deauth import Deauth80211, APScanner, scan_clients, BROADCAST_MAC


# ── Fixtures ───────────────────────────────────────────────────────────────


@pytest.fixture
def session() -> Session:
    s = new_session()
    s.iface = "wlan0mon"
    s.monitor_iface = "wlan0mon"
    return s


@pytest.fixture
def deauth(session: Session) -> Deauth80211:
    d = Deauth80211(session)
    d.bssid = "aa:bb:cc:dd:ee:ff"
    d.channel = 6
    return d


# ── Unit Tests ─────────────────────────────────────────────────────────────


class TestDeauth80211:

    def test_default_target_is_broadcast(self, deauth: Deauth80211) -> None:
        assert deauth.target_mac == BROADCAST_MAC

    def test_targeted_mode_preserves_mac(self, deauth: Deauth80211) -> None:
        client_mac = "11:22:33:44:55:66"
        deauth.target_mac = client_mac
        assert deauth.target_mac == client_mac

    def test_default_reason_code(self, deauth: Deauth80211) -> None:
        from attacks.deauth import REASON_DEAUTH_LEAVING
        assert deauth.reason == REASON_DEAUTH_LEAVING

    def test_bssid_stored(self, deauth: Deauth80211) -> None:
        assert deauth.bssid == "aa:bb:cc:dd:ee:ff"

    def test_channel_default(self, deauth: Deauth80211) -> None:
        assert deauth.channel == 6

    def test_count_zero_means_infinite(self, deauth: Deauth80211) -> None:
        assert deauth.count == 0

    async def test_stop_terminates_loop(self, deauth: Deauth80211) -> None:
        """Deauth loop must stop when stop_event is set."""
        deauth._stop_event.set()  # pre-set stop
        with patch.object(deauth, "_send_deauth_burst") as mock_send:
            loop = asyncio.get_event_loop()
            await deauth._deauth_loop("wlan0mon")
            mock_send.assert_not_called()

    async def test_count_limits_bursts(self, deauth: Deauth80211, session: Session) -> None:
        """When count=N, exactly N bursts are sent."""
        deauth.count = 3
        deauth.interval = 0.001

        sent_calls = []

        def _fake_burst(iface):
            sent_calls.append(iface)

        with patch.object(deauth, "_send_deauth_burst", side_effect=_fake_burst):
            await deauth._deauth_loop("wlan0mon")

        assert len(sent_calls) == 3

    async def test_stats_incremented(self, deauth: Deauth80211, session: Session) -> None:
        deauth.count = 2
        deauth.interval = 0.001

        with patch.object(deauth, "_send_deauth_burst"):
            await deauth._deauth_loop("wlan0mon")

        assert session.stats.deauth_sent == 4  # 2 frames per burst × 2 bursts

    async def test_attack_name_appended(self, session: Session) -> None:
        d = Deauth80211(session)
        d.bssid = "aa:bb:cc:dd:ee:ff"
        d.channel = 1
        d.count = 1
        d.interval = 0.001

        with patch.object(d, "_send_deauth_burst"), \
             patch.object(d, "_set_channel", new_callable=AsyncMock):
            await d.start()

        assert "deauth" in session.attacks_run

    async def test_jitter_applied(self, deauth: Deauth80211, session: Session) -> None:
        """With timing_jitter set, delay must still be >= 0.05."""
        session.timing_jitter = 0.5
        deauth.count = 1
        deauth.interval = 0.1

        delays_observed = []

        real_wait_for = asyncio.wait_for

        async def _patched_wait_for(coro, timeout):
            delays_observed.append(timeout)
            raise asyncio.TimeoutError()

        with patch("asyncio.wait_for", side_effect=_patched_wait_for), \
             patch.object(deauth, "_send_deauth_burst"):
            await deauth._deauth_loop("wlan0mon")

        if delays_observed:
            assert delays_observed[0] >= 0.05


class TestAPScanner:

    def test_init(self) -> None:
        scanner = APScanner("wlan0mon", duration=10.0)
        assert scanner.iface == "wlan0mon"
        assert scanner.duration == 10.0
        assert scanner.aps == {}

    def test_print_results_empty(self) -> None:
        scanner = APScanner("wlan0mon")
        # Should not raise on empty results
        scanner.print_results()

    def test_print_results_with_data(self) -> None:
        scanner = APScanner("wlan0mon")
        scanner.aps["aa:bb:cc:dd:ee:ff"] = {
            "ssid": "TestNet",
            "channel": 6,
            "signal": -65,
            "seen": 10,
        }
        scanner.print_results()  # should render without error
