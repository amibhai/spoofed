"""Tests for attacks/llmnr_nbt.py — LLMNR/NBT-NS poisoner."""

from __future__ import annotations

import asyncio
import struct
import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from core.session import new_session, Session
from attacks.llmnr_nbt import LLMNRPoisoner, CapturedHash


# ── Fixtures ───────────────────────────────────────────────────────────────


@pytest.fixture
def session() -> Session:
    s = new_session()
    s.iface = "eth0"
    s.attacker_ip = "192.168.1.200"
    s.attacker_mac = "aa:bb:cc:dd:ee:ff"
    return s


@pytest.fixture
def poisoner(session: Session) -> LLMNRPoisoner:
    return LLMNRPoisoner(session)


# ── CapturedHash tests ─────────────────────────────────────────────────────


class TestCapturedHash:

    def test_hashcat_line_format(self) -> None:
        h = CapturedHash(
            source_ip="192.168.1.5",
            hostname="fileserver",
            username="alice",
            domain="CORP",
            hash_value="AABBCCDD:EEFF0011:abcdef",
        )
        line = h.hashcat_line()
        assert line.startswith("alice::CORP:")
        assert "AABBCCDD:EEFF0011:abcdef" in line

    def test_to_dict_keys(self) -> None:
        h = CapturedHash("1.2.3.4", "host", "user", "DOM", "hash123")
        d = h.to_dict()
        assert "source_ip" in d
        assert "username"  in d
        assert "domain"    in d
        assert "hash"      in d
        assert "protocol"  in d
        assert "timestamp" in d

    def test_default_protocol_ntlmv2(self) -> None:
        h = CapturedHash("1.2.3.4", "host", "user", "DOM", "hash")
        assert h.protocol == "NTLMv2"

    def test_custom_protocol(self) -> None:
        h = CapturedHash("1.2.3.4", "host", "user", "DOM", "hash", protocol="NTLMv1")
        assert h.protocol == "NTLMv1"


# ── LLMNRPoisoner tests ────────────────────────────────────────────────────


class TestLLMNRPoisoner:

    def test_poison_all_default_true(self, poisoner: LLMNRPoisoner) -> None:
        assert poisoner._poison_all is True

    def test_should_poison_all_accepts_any(self, poisoner: LLMNRPoisoner) -> None:
        poisoner._poison_all = True
        assert poisoner._should_poison("anything") is True
        assert poisoner._should_poison("fileserver.corp.local") is True

    def test_should_poison_targeted_match(self, poisoner: LLMNRPoisoner) -> None:
        poisoner._poison_all = False
        poisoner._targets = ["fileserver", "nas"]
        assert poisoner._should_poison("fileserver") is True

    def test_should_poison_targeted_no_match(self, poisoner: LLMNRPoisoner) -> None:
        poisoner._poison_all = False
        poisoner._targets = ["fileserver"]
        assert poisoner._should_poison("webserver") is False

    def test_should_poison_case_insensitive(self, poisoner: LLMNRPoisoner) -> None:
        poisoner._poison_all = False
        poisoner._targets = ["FILESERVER"]
        assert poisoner._should_poison("fileserver") is True

    def test_should_poison_partial_hostname(self, poisoner: LLMNRPoisoner) -> None:
        poisoner._poison_all = False
        poisoner._targets = ["file"]
        assert poisoner._should_poison("fileserver01") is True

    def test_decode_netbios_name_basic(self, poisoner: LLMNRPoisoner) -> None:
        """Test NetBIOS name decoding."""
        # NBT-NS encoding: each char → 2 nibble-chars + 0x41 offset
        hostname = "WORKSTATION"
        padded = (hostname + " " * 15)[:15] + "\x00"
        encoded = b""
        for ch in padded:
            hi = (ord(ch) >> 4) + 0x41
            lo = (ord(ch) & 0xF) + 0x41
            encoded += bytes([hi, lo])

        # Build minimal NBT-NS packet (12-byte header + length byte + encoded name)
        header = b"\x00\x01" + b"\x00\x00" + b"\x00\x00" * 4
        raw = header + b"\x20" + encoded + b"\x00" * 4  # padding

        result = poisoner._decode_netbios_name(raw)
        assert result == hostname

    def test_decode_netbios_name_short_packet(self, poisoner: LLMNRPoisoner) -> None:
        """Short packet should not raise, returns 'unknown'."""
        result = poisoner._decode_netbios_name(b"\x00" * 5)
        assert result == "unknown"

    async def test_stop_terminates_loop(self, poisoner: LLMNRPoisoner) -> None:
        """Setting stop_event should exit the main loop."""
        poisoner._stop_event.set()
        with patch("scapy.all.AsyncSniffer"), \
             patch.object(poisoner, "_print_capture_summary"):
            # The loop checks stop_event immediately, so start() should return quickly
            # We need a mock sniffer so it doesn't actually bind
            mock_sniffer = MagicMock()
            mock_sniffer.start = MagicMock()
            mock_sniffer.stop = MagicMock()
            with patch("attacks.llmnr_nbt.AsyncSniffer", return_value=mock_sniffer):
                # Should not hang — exits because stop_event is pre-set
                await asyncio.wait_for(poisoner.start(), timeout=2.0)

    def test_export_hashes_creates_file(
        self, poisoner: LLMNRPoisoner, tmp_path
    ) -> None:
        h = CapturedHash("10.0.0.1", "host", "bob", "CORP", "deadbeef")
        poisoner.captured_hashes.append(h)

        out_file = tmp_path / "hashes.txt"
        poisoner.export_hashes(str(out_file))

        content = out_file.read_text()
        assert "bob::CORP:" in content

    def test_export_hashes_empty(
        self, poisoner: LLMNRPoisoner, tmp_path
    ) -> None:
        out_file = tmp_path / "empty.txt"
        poisoner.export_hashes(str(out_file))
        assert out_file.read_text() == ""

    async def test_stats_incremented_on_llmnr(
        self, poisoner: LLMNRPoisoner, session: Session
    ) -> None:
        """llmnr_answered stat increments for each spoofed query."""

        # Build a minimal mock pkt that looks like a LLMNR DNS query
        mock_pkt = MagicMock()
        mock_pkt.haslayer.return_value = True

        mock_dns = MagicMock()
        mock_dns.qr = 0
        mock_dns.qd.qname = b"fileserver\x00"

        mock_pkt.__getitem__ = lambda self, key: {
            "DNS": mock_dns,
            "IP": MagicMock(src="192.168.1.5"),
            "UDP": MagicMock(sport=5355),
        }.get(key, MagicMock())

        poisoner._poison_all = True

        with patch.object(poisoner, "_send_llmnr_response"):
            await poisoner._handle_llmnr(mock_pkt)

        assert session.stats.llmnr_answered == 1
