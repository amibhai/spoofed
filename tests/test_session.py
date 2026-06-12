"""Tests for session state management and credential handling."""

from __future__ import annotations

import sys
import os
import time
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class TestSessionCreation:
    """Tests for new_session() factory and Session defaults."""

    def test_new_session_has_unique_ids(self):
        from core.session import new_session
        s1 = new_session()
        s2 = new_session()
        assert s1.session_id != s2.session_id

    def test_new_session_default_values(self):
        from core.session import new_session
        s = new_session()
        assert s.iface == ""
        assert s.target_ip == ""
        assert s.gateway_ip == ""
        assert s.arp_mode == "mitm"
        assert s.dns_mode == "selective"
        assert s.spoof_all is False
        assert s.running is False
        assert s.ip_forwarding_enabled is False
        assert len(s.captured_creds) == 0
        assert len(s.attacks_run) == 0

    def test_session_id_is_8_chars(self):
        from core.session import new_session
        s = new_session()
        assert len(s.session_id) == 8

    def test_duration_seconds_increases(self):
        from core.session import new_session
        s = new_session()
        t0 = s.duration_seconds
        time.sleep(0.05)
        t1 = s.duration_seconds
        assert t1 > t0


class TestSessionCredentials:
    """Tests for credential storage and event logging."""

    def _make_cred(self, proto="HTTP", url="http://example.com", user="admin", pwd="secret"):
        from core.session import CapturedCredential
        return CapturedCredential(proto, url, user, pwd)

    def test_add_credential_appends_to_list(self):
        from core.session import new_session
        s = new_session()
        c = self._make_cred()
        s.add_credential(c)
        assert len(s.captured_creds) == 1
        assert s.captured_creds[0].username == "admin"

    def test_add_credential_logs_event(self):
        from core.session import new_session
        s = new_session()
        c = self._make_cred()
        s.add_credential(c)
        assert any("CRED" in e for e in s.event_log)

    def test_multiple_credentials_preserved_in_order(self):
        from core.session import new_session
        s = new_session()
        for i in range(5):
            s.add_credential(self._make_cred(user=f"user{i}", pwd=f"pass{i}"))
        assert len(s.captured_creds) == 5
        assert s.captured_creds[0].username == "user0"
        assert s.captured_creds[4].username == "user4"

    def test_credential_to_dict_has_all_fields(self):
        c = self._make_cred()
        d = c.to_dict()
        assert "protocol"  in d
        assert "url"       in d
        assert "username"  in d
        assert "password"  in d
        assert "timestamp" in d
        assert "source_ip" in d

    def test_credential_timestamp_is_recent(self):
        c = self._make_cred()
        assert abs(c.timestamp - time.time()) < 2


class TestPacketStats:
    """Tests for PacketStats dataclass."""

    def test_default_stats_are_zero(self):
        from core.session import PacketStats
        st = PacketStats()
        assert st.arp_sent == 0
        assert st.dns_forged == 0
        assert st.total_captured == 0

    def test_to_dict_contains_all_keys(self):
        from core.session import PacketStats
        st = PacketStats()
        d = st.to_dict()
        assert "arp_sent"        in d
        assert "dns_intercepted" in d
        assert "dns_forged"      in d
        assert "total_captured"  in d

    def test_stats_increment(self):
        from core.session import new_session
        s = new_session()
        s.stats.arp_sent += 10
        s.stats.dns_forged += 5
        assert s.stats.arp_sent == 10
        assert s.stats.dns_forged == 5


class TestDNSLog:
    """Tests for DNS intercept logging."""

    def test_add_dns_entry(self):
        from core.session import new_session
        s = new_session()
        s.add_dns_entry("google.com", "A", "10.0.0.100")
        assert len(s.dns_log) == 1
        entry = s.dns_log[0]
        assert entry["domain"] == "google.com"
        assert entry["type"]   == "A"
        assert entry["forged_to"] == "10.0.0.100"
        assert "timestamp" in entry

    def test_to_dict_includes_dns_log(self):
        from core.session import new_session
        s = new_session()
        s.add_dns_entry("example.com", "A", "1.2.3.4")
        d = s.to_dict()
        assert len(d["dns_log"]) == 1


class TestSessionToDict:
    """Tests for session serialization."""

    def test_to_dict_has_required_top_level_keys(self):
        from core.session import new_session
        s = new_session()
        d = s.to_dict()
        for key in ("session_id", "timestamp", "interface", "target",
                    "gateway", "attacks_run", "duration_seconds",
                    "packets", "credentials", "dns_log"):
            assert key in d, f"Missing key: {key}"

    def test_to_dict_packets_is_dict(self):
        from core.session import new_session
        s = new_session()
        d = s.to_dict()
        assert isinstance(d["packets"], dict)

    def test_to_dict_credentials_is_list(self):
        from core.session import new_session
        s = new_session()
        d = s.to_dict()
        assert isinstance(d["credentials"], list)
