"""Tests for ARP spoofing packet construction and helper functions."""

from __future__ import annotations

import asyncio
import os
import sys

import pytest

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class TestResolveMAC:
    """Unit tests for resolve_mac helper."""

    def test_returns_none_on_timeout(self, monkeypatch):
        """resolve_mac should return None when ARP gets no response."""
        from attacks.arp_spoof import resolve_mac

        def mock_srp(*args, **kwargs):
            return [], []

        try:
            from scapy import all as scapy_all
            monkeypatch.setattr(scapy_all, "srp", mock_srp)
        except ImportError:
            pytest.skip("scapy not installed")

        result = resolve_mac("192.168.1.1", "eth0")
        assert result is None

    def test_returns_mac_on_success(self, monkeypatch):
        """resolve_mac should return the MAC from a successful ARP reply."""
        from attacks.arp_spoof import resolve_mac

        class MockReply:
            hwsrc = "aa:bb:cc:dd:ee:ff"

        class MockPair:
            def __getitem__(self, idx):
                return MockReply()

        def mock_srp(*args, **kwargs):
            return [MockPair()], []

        try:
            import scapy.all as scapy_all
            monkeypatch.setattr(scapy_all, "srp", mock_srp)
        except ImportError:
            pytest.skip("scapy not installed")

        result = resolve_mac("192.168.1.1", "eth0")
        assert result == "aa:bb:cc:dd:ee:ff"


class TestARPSpooferModes:
    """Tests for ARPSpoofer mode selection and packet routing logic."""

    def _make_session(self, mode="mitm"):
        from core.session import new_session
        s = new_session()
        s.iface       = "eth0"
        s.target_ip   = "192.168.1.100"
        s.target_mac  = "aa:bb:cc:dd:ee:01"
        s.gateway_ip  = "192.168.1.1"
        s.gateway_mac = "aa:bb:cc:dd:ee:02"
        s.attacker_mac = "aa:bb:cc:dd:ee:03"
        s.arp_mode    = mode
        return s

    def test_mitm_requires_two_poisons(self):
        """mitm mode should poison both victim and gateway."""
        from attacks.arp_spoof import ARPSpoofer
        s = self._make_session("mitm")
        spoofer = ARPSpoofer(s)
        assert spoofer._packets_per_round() == 2

    def test_dos_requires_one_poison(self):
        """dos mode should only poison the victim."""
        from attacks.arp_spoof import ARPSpoofer
        s = self._make_session("dos")
        spoofer = ARPSpoofer(s)
        assert spoofer._packets_per_round() == 1

    def test_oneway_requires_one_poison(self):
        """oneway mode should only poison the victim."""
        from attacks.arp_spoof import ARPSpoofer
        s = self._make_session("oneway")
        spoofer = ARPSpoofer(s)
        assert spoofer._packets_per_round() == 1

    def test_mac_randomize_returns_valid_mac(self):
        """MAC randomization should produce a valid 6-octet MAC string."""
        from attacks.arp_spoof import ARPSpoofer
        s = self._make_session("mitm")
        s.mac_randomize = True
        spoofer = ARPSpoofer(s)
        mac = spoofer._pick_source_mac()
        parts = mac.split(":")
        assert len(parts) == 6
        for part in parts:
            assert len(part) == 2
            int(part, 16)  # should not raise

    def test_mac_fixed_when_not_randomized(self):
        """Without mac_randomize, source MAC should equal attacker_mac."""
        from attacks.arp_spoof import ARPSpoofer
        s = self._make_session("mitm")
        s.mac_randomize = False
        spoofer = ARPSpoofer(s)
        mac = spoofer._pick_source_mac()
        assert mac == s.attacker_mac


class TestSessionStats:
    """Tests that ARPSpoofer correctly updates session packet counters."""

    @pytest.mark.asyncio
    async def test_stop_event_terminates_loop(self):
        """stop() should cause _poison_loop to exit within 3 seconds."""
        from attacks.arp_spoof import ARPSpoofer
        from core.session import new_session

        s = new_session()
        s.iface = "lo"
        s.target_ip = "127.0.0.1"
        s.target_mac = "00:00:00:00:00:00"
        s.gateway_ip = "127.0.0.1"
        s.gateway_mac = "00:00:00:00:00:00"
        s.attacker_mac = "00:00:00:00:00:00"
        s.arp_mode = "oneway"

        spoofer = ARPSpoofer(s)

        # Patch out actual packet sending
        spoofer._send_poison_packets = lambda: None
        spoofer._send_restore_packets = lambda: None

        async def stopper():
            await asyncio.sleep(0.1)
            await spoofer.stop()

        loop_task = asyncio.create_task(spoofer._poison_loop())
        await asyncio.gather(stopper(), asyncio.wait_for(loop_task, timeout=3))
