"""Tests for DNS spoofing rule matching and response forging logic."""

from __future__ import annotations

import sys
import os
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _make_spoofer(mode="selective", spoof_all=False, rules=None):
    from attacks.dns_spoof import DNSSpoofer
    from core.session import new_session
    s = new_session()
    s.iface    = "eth0"
    s.fake_ip  = "10.0.0.100"
    s.dns_mode = mode
    s.spoof_all = spoof_all
    if rules:
        s.dns_rules = rules
    spoofer = DNSSpoofer(s)
    return spoofer, s


class TestDNSRuleMatching:
    """Tests for _resolve_fake_ip() domain matching logic."""

    def test_exact_match_returns_correct_ip(self):
        spoofer, s = _make_spoofer(rules={"google.com": "1.2.3.4"})
        assert spoofer._resolve_fake_ip("google.com") == "1.2.3.4"

    def test_no_match_returns_none(self):
        spoofer, s = _make_spoofer(rules={"google.com": "1.2.3.4"})
        assert spoofer._resolve_fake_ip("example.com") is None

    def test_wildcard_subdomain_matches(self):
        spoofer, s = _make_spoofer(rules={"*.google.com": "5.6.7.8"})
        assert spoofer._resolve_fake_ip("maps.google.com") == "5.6.7.8"
        assert spoofer._resolve_fake_ip("mail.google.com") == "5.6.7.8"

    def test_wildcard_does_not_match_apex(self):
        """*.google.com should not match google.com itself."""
        spoofer, s = _make_spoofer(rules={"*.google.com": "5.6.7.8"})
        result = spoofer._resolve_fake_ip("google.com")
        assert result is None

    def test_spoof_all_returns_fake_ip_for_any_domain(self):
        spoofer, s = _make_spoofer(mode="spoof_all", spoof_all=True)
        assert spoofer._resolve_fake_ip("anything.example.com") == "10.0.0.100"
        assert spoofer._resolve_fake_ip("google.com") == "10.0.0.100"

    def test_multiple_rules_each_match(self):
        rules = {
            "google.com":   "1.1.1.1",
            "facebook.com": "2.2.2.2",
            "*.evil.com":   "3.3.3.3",
        }
        spoofer, s = _make_spoofer(rules=rules)
        assert spoofer._resolve_fake_ip("google.com")   == "1.1.1.1"
        assert spoofer._resolve_fake_ip("facebook.com") == "2.2.2.2"
        assert spoofer._resolve_fake_ip("sub.evil.com") == "3.3.3.3"

    def test_per_domain_ip_overrides_catch_all(self):
        """Explicit domain rule should take precedence over wildcard."""
        rules = {
            "*.google.com":    "5.5.5.5",
            "maps.google.com": "9.9.9.9",
        }
        spoofer, s = _make_spoofer(rules=rules)
        assert spoofer._resolve_fake_ip("maps.google.com") == "9.9.9.9"


class TestRulesFileLoading:
    """Tests for _load_rules_file() parsing."""

    def test_loads_valid_rules(self, tmp_path):
        rules_file = tmp_path / "rules.txt"
        rules_file.write_text(
            "# comment\n"
            "google.com   1.2.3.4\n"
            "*.evil.com   5.6.7.8\n"
            "\n"
            "  # another comment\n"
            "example.com  9.9.9.9\n",
            encoding="utf-8",
        )
        spoofer, s = _make_spoofer(mode="rules_file")
        spoofer._load_rules_file(str(rules_file))

        assert s.dns_rules.get("google.com") == "1.2.3.4"
        assert s.dns_rules.get("*.evil.com") == "5.6.7.8"
        assert s.dns_rules.get("example.com") == "9.9.9.9"

    def test_ignores_comments_and_blank_lines(self, tmp_path):
        rules_file = tmp_path / "rules.txt"
        rules_file.write_text("# just comments\n\n# another\n", encoding="utf-8")
        spoofer, s = _make_spoofer(mode="rules_file")
        spoofer._load_rules_file(str(rules_file))
        assert len(s.dns_rules) == 0

    def test_missing_file_does_not_raise(self):
        spoofer, s = _make_spoofer(mode="rules_file")
        # Should not raise — just prints a warning
        spoofer._load_rules_file("/nonexistent/path/rules.txt")
        assert len(s.dns_rules) == 0
