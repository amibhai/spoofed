"""
Platform compatibility layer — abstracts firewall/packet-redirect APIs.

Linux  : iptables / ip6tables
macOS  : pf (Packet Filter) via pfctl
Windows: Npcap + WinDivert (limited support)

Usage:
    from core.platform_compat import get_firewall, Platform

    fw = get_firewall()
    await fw.redirect_port(iface="eth0", from_port=80, to_port=8080)
    await fw.restore()
"""

from __future__ import annotations

import asyncio
import platform
import shutil
import sys
from abc import ABC, abstractmethod
from typing import List, Optional

from rich.console import Console

console = Console()

_SYSTEM = platform.system()


class Platform:
    LINUX   = "Linux"
    MACOS   = "Darwin"
    WINDOWS = "Windows"

    @staticmethod
    def current() -> str:
        return _SYSTEM

    @staticmethod
    def is_linux() -> bool:
        return _SYSTEM == "Linux"

    @staticmethod
    def is_macos() -> bool:
        return _SYSTEM == "Darwin"

    @staticmethod
    def is_windows() -> bool:
        return _SYSTEM == "Windows"


class FirewallBase(ABC):
    """Abstract firewall/NAT interface used by ssl_strip and other modules."""

    def __init__(self) -> None:
        self._rules_applied: List[str] = []

    @abstractmethod
    async def redirect_port(
        self,
        iface: str,
        from_port: int,
        to_port: int,
        proto: str = "tcp",
    ) -> bool:
        """Redirect incoming traffic from from_port → to_port."""
        ...

    @abstractmethod
    async def restore(self) -> None:
        """Remove all rules added during this session."""
        ...

    @abstractmethod
    async def enable_ip_forwarding(self) -> bool:
        """Enable kernel IP forwarding."""
        ...

    @abstractmethod
    async def disable_ip_forwarding(self) -> bool:
        """Disable kernel IP forwarding."""
        ...

    async def _run(self, cmd: str) -> bool:
        """Run a shell command, return True on success."""
        try:
            proc = await asyncio.create_subprocess_shell(
                cmd,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )
            _, stderr = await proc.communicate()
            if proc.returncode != 0 and stderr:
                console.print(f"  [dim yellow]cmd warn: {stderr.decode().strip()}[/dim yellow]")
            return proc.returncode == 0
        except Exception as e:
            console.print(f"  [red]cmd error: {e}[/red]")
            return False


class LinuxFirewall(FirewallBase):
    """iptables/ip6tables backend for Linux."""

    async def redirect_port(
        self, iface: str, from_port: int, to_port: int, proto: str = "tcp"
    ) -> bool:
        rule = (
            f"iptables -t nat -A PREROUTING -i {iface} -p {proto} "
            f"--dport {from_port} -j REDIRECT --to-port {to_port}"
        )
        ok = await self._run(rule)
        if ok:
            self._rules_applied.append(rule)
            console.print(f"  [green]✓ iptables: {from_port} → {to_port}[/green]")
        else:
            console.print(f"  [red]✗ iptables redirect failed[/red]")
        return ok

    async def restore(self) -> None:
        for rule in self._rules_applied:
            delete_rule = rule.replace("-A PREROUTING", "-D PREROUTING")
            await self._run(delete_rule)
        self._rules_applied.clear()
        console.print("  [green]✓ iptables rules removed[/green]")

    async def enable_ip_forwarding(self) -> bool:
        ok = await self._run("sysctl -w net.ipv4.ip_forward=1 > /dev/null 2>&1")
        if ok:
            console.print("  [green]✓ IPv4 forwarding enabled[/green]")
        return ok

    async def disable_ip_forwarding(self) -> bool:
        ok = await self._run("sysctl -w net.ipv4.ip_forward=0 > /dev/null 2>&1")
        if ok:
            console.print("  [green]✓ IPv4 forwarding disabled[/green]")
        return ok

    async def enable_ip6_forwarding(self) -> bool:
        return await self._run("sysctl -w net.ipv6.conf.all.forwarding=1 > /dev/null 2>&1")

    async def disable_ip6_forwarding(self) -> bool:
        return await self._run("sysctl -w net.ipv6.conf.all.forwarding=0 > /dev/null 2>&1")


class MacOSFirewall(FirewallBase):
    """
    pf (Packet Filter) backend for macOS.

    macOS does not have iptables. We use pfctl with a temporary anchor rule.
    The anchor file is written to /tmp/spoof-toolkit-anchor.conf.
    """

    _ANCHOR_NAME = "spoof-toolkit"
    _ANCHOR_FILE = "/tmp/spoof-toolkit-anchor.conf"

    def __init__(self) -> None:
        super().__init__()
        self._rdr_rules: List[str] = []

    async def redirect_port(
        self, iface: str, from_port: int, to_port: int, proto: str = "tcp"
    ) -> bool:
        rule = (
            f"rdr on {iface} proto {proto} from any to any port {from_port} "
            f"-> 127.0.0.1 port {to_port}"
        )
        self._rdr_rules.append(rule)
        return await self._apply_anchor()

    async def restore(self) -> None:
        self._rdr_rules.clear()
        await self._run(f"pfctl -a {self._ANCHOR_NAME} -F all")
        console.print("  [green]✓ pf anchor cleared[/green]")

    async def enable_ip_forwarding(self) -> bool:
        ok = await self._run("sysctl -w net.inet.ip.forwarding=1")
        if ok:
            console.print("  [green]✓ IPv4 forwarding enabled (pf/sysctl)[/green]")
        return ok

    async def disable_ip_forwarding(self) -> bool:
        return await self._run("sysctl -w net.inet.ip.forwarding=0")

    async def _apply_anchor(self) -> bool:
        content = "\n".join(self._rdr_rules) + "\n"
        try:
            with open(self._ANCHOR_FILE, "w") as f:
                f.write(content)
        except OSError as e:
            console.print(f"  [red]pf anchor write failed: {e}[/red]")
            return False

        ok1 = await self._run(f"pfctl -a {self._ANCHOR_NAME} -f {self._ANCHOR_FILE}")
        ok2 = await self._run("pfctl -e")  # enable pf if not already running
        if ok1:
            console.print(f"  [green]✓ pf anchor applied ({len(self._rdr_rules)} rule(s))[/green]")
        return ok1


class WindowsFirewall(FirewallBase):
    """
    Windows stub — Npcap required for raw capture; WinDivert for redirects.

    Most features work via Npcap (installed with Wireshark).
    Port redirection requires WinDivert (not commonly available).
    """

    def __init__(self) -> None:
        super().__init__()
        self._warned = False

    def _warn(self) -> None:
        if not self._warned:
            console.print(
                "  [bold yellow]⚠ Windows: port-redirect features require WinDivert.[/bold yellow]\n"
                "  [dim]Raw packet capture works via Npcap (install with Wireshark).[/dim]"
            )
            self._warned = True

    async def redirect_port(
        self, iface: str, from_port: int, to_port: int, proto: str = "tcp"
    ) -> bool:
        self._warn()
        rule = f"netsh interface portproxy add v4tov4 listenport={from_port} connectport={to_port} connectaddress=127.0.0.1"
        ok = await self._run(rule)
        if ok:
            self._rules_applied.append(str(from_port))
        return ok

    async def restore(self) -> None:
        for port in self._rules_applied:
            await self._run(f"netsh interface portproxy delete v4tov4 listenport={port}")
        self._rules_applied.clear()

    async def enable_ip_forwarding(self) -> bool:
        return await self._run(
            'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters" '
            '/v IPEnableRouter /t REG_DWORD /d 1 /f'
        )

    async def disable_ip_forwarding(self) -> bool:
        return await self._run(
            'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters" '
            '/v IPEnableRouter /t REG_DWORD /d 0 /f'
        )


def get_firewall() -> FirewallBase:
    """Return the appropriate firewall backend for the current OS."""
    sys_ = Platform.current()
    if sys_ == Platform.LINUX:
        return LinuxFirewall()
    elif sys_ == Platform.MACOS:
        return MacOSFirewall()
    elif sys_ == Platform.WINDOWS:
        return WindowsFirewall()
    else:
        console.print(f"  [yellow]Unknown platform '{sys_}' — using Linux firewall stub[/yellow]")
        return LinuxFirewall()


def check_raw_socket_support() -> bool:
    """Return True if raw sockets are likely available (root/admin + driver)."""
    if Platform.is_windows():
        return shutil.which("WinDump") is not None or shutil.which("tshark") is not None
    return True  # Linux/macOS: just need root


def get_platform_info() -> str:
    """Human-readable platform description for preflight display."""
    sys_ = Platform.current()
    ver = platform.version()[:30]
    if sys_ == Platform.LINUX:
        distro = ""
        try:
            import distro as _d
            distro = f" ({_d.name(pretty=True)})"
        except ImportError:
            pass
        fw = "iptables" if shutil.which("iptables") else "no-iptables"
        return f"Linux{distro} — {fw}"
    elif sys_ == Platform.MACOS:
        mac_ver = platform.mac_ver()[0]
        fw = "pf" if shutil.which("pfctl") else "no-pf"
        return f"macOS {mac_ver} — {fw}"
    elif sys_ == Platform.WINDOWS:
        return f"Windows {ver} — netsh+Npcap"
    return f"{sys_} {ver}"
