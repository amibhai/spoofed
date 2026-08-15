"""Preflight dependency and privilege checks."""

from __future__ import annotations

import os
import platform
import shutil
import sys
from typing import List, Tuple

from rich import box
from rich.console import Console
from rich.table import Table

# Force UTF-8 on Windows so Unicode symbols render correctly
if platform.system() == "Windows":
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass
    console = Console(force_terminal=True, legacy_windows=False)
else:
    console = Console()

Check = Tuple[str, bool, str]  # (label, passed, note)


def _check(label: str, fn) -> Check:
    """Run a single check function, catching exceptions as failures."""
    try:
        passed, note = fn()
        return label, passed, note
    except Exception as e:
        return label, False, str(e)


def check_root() -> Tuple[bool, str]:
    if hasattr(os, "geteuid"):
        is_root = os.geteuid() == 0
        return is_root, "OK" if is_root else "Run with sudo"
    return True, "Cannot check on this platform"


def check_python_version() -> Tuple[bool, str]:
    major, minor = sys.version_info[:2]
    ok = (major, minor) >= (3, 10)
    return ok, f"Python {major}.{minor} {'(OK)' if ok else '(need 3.10+)'}"


def check_scapy() -> Tuple[bool, str]:
    try:
        import importlib.metadata

        import scapy  # noqa: F401
        from scapy.all import conf  # noqa: F401
        ver = importlib.metadata.version("scapy")
        return True, f"v{ver}"
    except ImportError:
        return False, "pip install scapy"


def check_rich() -> Tuple[bool, str]:
    try:
        import importlib.metadata

        import rich  # noqa: F401
        ver = importlib.metadata.version("rich")
        return True, f"v{ver}"
    except ImportError:
        return False, "pip install rich"


def check_aiofiles() -> Tuple[bool, str]:
    try:
        import aiofiles  # noqa: F401
        return True, "OK"
    except ImportError:
        return False, "pip install aiofiles"


def check_structlog() -> Tuple[bool, str]:
    try:
        import structlog  # noqa: F401
        return True, "OK"
    except ImportError:
        return False, "pip install structlog"


def check_aiohttp() -> Tuple[bool, str]:
    try:
        import aiohttp  # noqa: F401
        return True, "OK"
    except ImportError:
        return False, "pip install aiohttp (needed for ssl_strip)"


def check_ip_forwarding() -> Tuple[bool, str]:
    path = "/proc/sys/net/ipv4/ip_forward"
    if not os.path.exists(path):
        return True, "Not applicable (non-Linux)"
    try:
        val = open(path).read().strip()
        return True, f"readable (current={val})"
    except Exception as e:
        return False, str(e)


def check_iptables() -> Tuple[bool, str]:
    if platform.system() != "Linux":
        return True, "Not applicable (non-Linux)"
    found = shutil.which("iptables") is not None
    return found, shutil.which("iptables") or "not found (needed for ssl_strip)"


def check_airmon() -> Tuple[bool, str]:
    if platform.system() != "Linux":
        return True, "Not applicable (non-Linux)"
    found = shutil.which("airmon-ng") is not None
    return found, "found" if found else "not found (install aircrack-ng for monitor mode)"


def check_iw() -> Tuple[bool, str]:
    if platform.system() != "Linux":
        return True, "Not applicable (non-Linux)"
    found = shutil.which("iw") is not None
    return found, "found" if found else "not found (install iw)"


def check_interfaces() -> Tuple[bool, str]:
    try:
        from scapy.all import get_if_list
        ifaces = get_if_list()
        count = len([i for i in ifaces if i != "lo"])
        return count > 0, f"{count} interface(s) found"
    except Exception:
        return False, "Cannot enumerate interfaces"


def check_wireless() -> Tuple[bool, str]:
    if platform.system() == "Linux":
        sys_path = "/sys/class/net"
        if os.path.exists(sys_path):
            wireless = []
            for iface in os.listdir(sys_path):
                if os.path.exists(f"{sys_path}/{iface}/wireless"):
                    wireless.append(iface)
            if wireless:
                return True, f"Found: {', '.join(wireless)}"
            return False, "No wireless adapters (warn only)"
    return False, "Cannot detect on this platform (warn only)"


def check_terminal_width() -> Tuple[bool, str]:
    import shutil
    w = shutil.get_terminal_size().columns
    return w >= 90, f"{w} cols {'(OK)' if w >= 90 else '(compact mode will be used)'}"


def check_utf8() -> Tuple[bool, str]:
    enc = sys.stdout.encoding or ""
    ok = "utf" in enc.lower()
    return ok, enc if ok else f"{enc} (UTF-8 preferred)"


def check_256color() -> Tuple[bool, str]:
    term = os.environ.get("TERM", "")
    colorterm = os.environ.get("COLORTERM", "")
    ok = "256color" in term or colorterm in ("truecolor", "24bit") or platform.system() == "Windows"
    return ok, f"TERM={term} COLORTERM={colorterm}"


def check_scope() -> Tuple[bool, str]:
    """Report the engagement scope status.

    Passes when a valid scope is loaded (live fire is authorized). Warns when
    none is set — the toolkit still runs, but in dry-run only. Warns loudly
    when a scope is referenced but fails to load.
    """
    from core.authorization import SCOPE_ENV, AuthorizationError, load_scope_from_env

    ref = os.environ.get(SCOPE_ENV, "").strip()
    if not ref:
        return False, f"no {SCOPE_ENV} set — DRY-RUN only (no packets transmitted)"
    try:
        scope = load_scope_from_env()
    except AuthorizationError as e:
        return False, f"scope invalid: {e}"
    assert scope is not None
    window = "window OPEN" if scope.is_within_window() else "window CLOSED"
    return True, f"'{scope.engagement_id}' loaded — {window}, fp={scope.fingerprint()[:12]}"


CHECKS: List[Tuple[str, callable, bool]] = [
    # (label, fn, is_warning_only)
    ("Engagement scope loaded",  check_scope,           True),
    ("Running as root",          check_root,            False),
    ("Python ≥ 3.10",            check_python_version,  False),
    ("scapy installed",          check_scapy,           False),
    ("rich installed",           check_rich,            False),
    ("aiofiles installed",       check_aiofiles,        False),
    ("structlog installed",      check_structlog,       False),
    ("aiohttp installed",        check_aiohttp,         True),
    ("IP forwarding readable",   check_ip_forwarding,   True),
    ("iptables available",       check_iptables,        True),
    ("airmon-ng available",      check_airmon,          True),
    ("iw available",             check_iw,              True),
    ("Network interfaces found", check_interfaces,      False),
    ("Wireless adapter found",   check_wireless,        True),
    ("Terminal width ≥ 90",      check_terminal_width,  True),
    ("UTF-8 locale",             check_utf8,            True),
    ("256-color terminal",       check_256color,        True),
]


def run_preflight(verbose: bool = True) -> bool:
    """
    Run all preflight checks and display a rich table.

    Returns True if all non-warning checks passed.
    """
    table = Table(
        title="Preflight Check — Spoof Toolkit v2.0",
        box=box.ROUNDED,
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("Check", style="white", min_width=28)
    table.add_column("Status", justify="center", min_width=6)
    table.add_column("Note", style="dim")

    all_required_pass = True

    for label, fn, warn_only in CHECKS:
        label_str, passed, note = _check(label, fn)
        if passed:
            status = "[bold green]  ✓  [/bold green]"
        elif warn_only:
            status = "[bold yellow]  ⚠  [/bold yellow]"
        else:
            status = "[bold red]  ✗  [/bold red]"
            all_required_pass = False

        table.add_row(label_str, status, note)

    if verbose:
        console.print()
        console.print(table)
        console.print()
        if all_required_pass:
            console.print("  [bold green]All required checks passed.[/bold green] Ready to attack.\n")
        else:
            console.print("  [bold red]Some required checks failed.[/bold red] Fix them before running attacks.\n")

    return all_required_pass
