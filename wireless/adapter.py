"""Wireless adapter manager — detect, monitor mode, channel hop."""

from __future__ import annotations

import asyncio
import os
import platform
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from typing import List, Optional

from rich.console import Console
from rich.table import Table
from rich import box

console = Console()


@dataclass
class WirelessAdapter:
    """Represents one detected wireless network adapter."""
    name: str
    mac: str = ""
    mode: str = "managed"
    driver: str = ""
    chipset: str = ""
    channel: Optional[int] = None

    def is_monitor(self) -> bool:
        return self.mode.lower() == "monitor"


class WirelessManager:
    """
    Manage wireless adapters: detection, monitor mode, channel hopping.

    Modelled on wifi_down's adapter management layer.
    Primary: airmon-ng. Fallback: iw / ip link.
    """

    def __init__(self) -> None:
        self.adapters: List[WirelessAdapter] = []
        self._monitor_ifaces: List[str] = []

    # ── Detection ─────────────────────────────────────────────────────────

    def auto_detect(self) -> List[WirelessAdapter]:
        """
        Scan for wireless adapters.

        Uses /sys/class/net (Linux), iw dev, and iwconfig as data sources.
        Returns a list of WirelessAdapter instances.
        """
        self.adapters = []

        if platform.system() == "Linux":
            self._detect_linux()
        else:
            self._detect_fallback()

        return self.adapters

    def _detect_linux(self) -> None:
        """Detect wireless adapters on Linux via /sys/class/net and iw."""
        sys_net = "/sys/class/net"
        if not os.path.exists(sys_net):
            self._detect_fallback()
            return

        for iface in os.listdir(sys_net):
            wireless_path = f"{sys_net}/{iface}/wireless"
            phy_path      = f"{sys_net}/{iface}/phy80211"
            if not (os.path.exists(wireless_path) or os.path.exists(phy_path)):
                continue

            adapter = WirelessAdapter(name=iface)
            adapter.mac    = self._read_mac(iface)
            adapter.mode   = self._get_mode_iw(iface)
            adapter.driver = self._get_driver(iface)
            adapter.chipset = self._get_chipset(iface)
            self.adapters.append(adapter)

    def _detect_fallback(self) -> None:
        """Detect adapters using iwconfig when /sys/class/net is unavailable."""
        if not shutil.which("iwconfig"):
            return
        try:
            out = subprocess.check_output(
                ["iwconfig"], stderr=subprocess.STDOUT, text=True, timeout=5
            )
            for line in out.splitlines():
                m = re.match(r"^(\w+)\s+IEEE", line)
                if m:
                    iface = m.group(1)
                    adapter = WirelessAdapter(name=iface)
                    adapter.mac  = self._read_mac(iface)
                    adapter.mode = "monitor" if "Mode:Monitor" in out else "managed"
                    self.adapters.append(adapter)
        except Exception:
            pass

    def _read_mac(self, iface: str) -> str:
        mac_path = f"/sys/class/net/{iface}/address"
        if os.path.exists(mac_path):
            return open(mac_path).read().strip()
        try:
            out = subprocess.check_output(
                ["ip", "link", "show", iface], text=True, timeout=3
            )
            m = re.search(r"link/ether\s+([\da-f:]+)", out)
            return m.group(1) if m else ""
        except Exception:
            return ""

    def _get_mode_iw(self, iface: str) -> str:
        if not shutil.which("iw"):
            return "managed"
        try:
            out = subprocess.check_output(
                ["iw", "dev", iface, "info"], text=True, timeout=3, stderr=subprocess.DEVNULL
            )
            m = re.search(r"type\s+(\w+)", out)
            return m.group(1).lower() if m else "managed"
        except Exception:
            return "managed"

    def _get_driver(self, iface: str) -> str:
        driver_link = f"/sys/class/net/{iface}/device/driver"
        if os.path.islink(driver_link):
            return os.path.basename(os.readlink(driver_link))
        return ""

    def _get_chipset(self, iface: str) -> str:
        try:
            out = subprocess.check_output(
                ["iw", "phy", f"phy{iface[-1]}", "info"], text=True, timeout=3,
                stderr=subprocess.DEVNULL
            )
            m = re.search(r"Wiphy\s+(\S+)", out)
            return m.group(1) if m else ""
        except Exception:
            return ""

    # ── Monitor Mode ───────────────────────────────────────────────────────

    def enable_monitor(self, iface: str) -> Optional[str]:
        """
        Enable monitor mode on the given interface.

        Tries airmon-ng first, then falls back to iw + ip link.
        Returns the monitor interface name (may differ, e.g. wlan0mon).
        """
        console.print(f"  [*] Enabling monitor mode on [cyan]{iface}[/cyan]...")

        if shutil.which("airmon-ng"):
            return self._enable_monitor_airmon(iface)
        elif shutil.which("iw"):
            return self._enable_monitor_iw(iface)
        else:
            console.print("  [red]Neither airmon-ng nor iw found. Cannot enable monitor mode.[/red]")
            return None

    def _enable_monitor_airmon(self, iface: str) -> Optional[str]:
        """Enable monitor mode via airmon-ng, killing interfering processes first."""
        try:
            subprocess.run(["airmon-ng", "check", "kill"], capture_output=True, timeout=10)
            out = subprocess.check_output(
                ["airmon-ng", "start", iface], text=True, timeout=15, stderr=subprocess.DEVNULL
            )
            m = re.search(r"monitor mode (?:vif )?enabled.*?([\w]+mon|mon\d+|\w+mon)", out, re.I)
            if m:
                mon = m.group(1)
            else:
                mon = iface + "mon"
            self._monitor_ifaces.append(mon)
            console.print(f"  [green]✓ Monitor mode: [bold]{mon}[/bold][/green]")
            return mon
        except Exception as e:
            console.print(f"  [yellow]airmon-ng failed: {e}. Trying iw...[/yellow]")
            return self._enable_monitor_iw(iface)

    def _enable_monitor_iw(self, iface: str) -> Optional[str]:
        """Enable monitor mode via iw and ip link."""
        try:
            subprocess.run(["ip", "link", "set", iface, "down"], check=True, timeout=5)
            subprocess.run(["iw", "dev", iface, "set", "type", "monitor"], check=True, timeout=5)
            subprocess.run(["ip", "link", "set", iface, "up"], check=True, timeout=5)
            self._monitor_ifaces.append(iface)
            console.print(f"  [green]✓ Monitor mode: [bold]{iface}[/bold][/green]")
            return iface
        except Exception as e:
            console.print(f"  [red]Failed to enable monitor mode: {e}[/red]")
            return None

    def disable_monitor(self, iface: str) -> None:
        """Restore managed mode on the given monitor interface."""
        if not iface:
            return
        console.print(f"  [*] Restoring managed mode on [cyan]{iface}[/cyan]...")
        if shutil.which("airmon-ng") and iface.endswith("mon"):
            base = iface.replace("mon", "")
            try:
                subprocess.run(["airmon-ng", "stop", iface], capture_output=True, timeout=10)
                console.print(f"  [green]✓ Restored: {base}[/green]")
                return
            except Exception:
                pass
        try:
            subprocess.run(["ip", "link", "set", iface, "down"], timeout=5)
            subprocess.run(["iw", "dev", iface, "set", "type", "managed"], timeout=5)
            subprocess.run(["ip", "link", "set", iface, "up"], timeout=5)
            console.print(f"  [green]✓ Restored: {iface}[/green]")
        except Exception as e:
            console.print(f"  [yellow]Could not restore {iface}: {e}[/yellow]")

    def disable_all_monitor(self) -> None:
        """Restore managed mode on all interfaces we set to monitor."""
        for iface in self._monitor_ifaces:
            self.disable_monitor(iface)
        self._monitor_ifaces.clear()

    # ── Channel Hopping ────────────────────────────────────────────────────

    async def channel_hop(
        self,
        iface: str,
        channels: Optional[List[int]] = None,
        interval: float = 0.5,
    ) -> None:
        """
        Async channel hopper — cycles through channels at the given interval.

        Ctrl+C or task cancellation stops the loop.
        """
        if channels is None:
            channels = list(range(1, 15))

        if not shutil.which("iw"):
            console.print("  [red]iw not found — cannot hop channels[/red]")
            return

        console.print(f"  [cyan]Channel hopping on {iface}: {channels} (interval={interval}s)[/cyan]")
        console.print("  [dim]Press Ctrl+C to stop[/dim]")

        try:
            while True:
                for ch in channels:
                    await asyncio.create_subprocess_exec(
                        "iw", "dev", iface, "set", "channel", str(ch),
                        stdout=asyncio.subprocess.DEVNULL,
                        stderr=asyncio.subprocess.DEVNULL,
                    )
                    await asyncio.sleep(interval)
        except asyncio.CancelledError:
            console.print("  [yellow]Channel hopping stopped[/yellow]")

    # ── Interface Selection ────────────────────────────────────────────────

    def get_best_interface(self) -> str:
        """
        Return the best available interface for attacking.

        Preference: monitor-mode wireless > managed wireless > first wired.
        """
        for adapter in self.adapters:
            if adapter.is_monitor():
                return adapter.name

        if self.adapters:
            return self.adapters[0].name

        # Fall back to first non-loopback scapy interface
        try:
            from scapy.all import get_if_list
            for iface in get_if_list():
                if iface != "lo":
                    return iface
        except Exception:
            pass

        return "eth0"

    # ── Reporting ──────────────────────────────────────────────────────────

    def report(self) -> None:
        """Print a rich table of all detected adapters."""
        if not self.adapters:
            console.print("  [yellow]No wireless adapters detected[/yellow]")
            return

        table = Table(
            title="Wireless Adapters",
            box=box.ROUNDED,
            show_header=True,
            header_style="bold cyan",
        )
        table.add_column("Interface", style="bold white")
        table.add_column("MAC Address", style="dim")
        table.add_column("Mode")
        table.add_column("Driver", style="dim")
        table.add_column("Chipset", style="dim")

        for a in self.adapters:
            mode_color = "green" if a.is_monitor() else "yellow"
            table.add_row(
                a.name,
                a.mac or "unknown",
                f"[{mode_color}]{a.mode}[/{mode_color}]",
                a.driver or "unknown",
                a.chipset or "unknown",
            )

        console.print(table)


if __name__ == "__main__":
    wm = WirelessManager()
    wm.auto_detect()
    wm.report()
