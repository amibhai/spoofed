"""PRISM — live 3-panel TUI dashboard using rich.Live."""

from __future__ import annotations

import asyncio
import time
from typing import TYPE_CHECKING

from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich import box

if TYPE_CHECKING:
    from core.session import Session

console = Console()

REFRESH_RATE = 0.5  # seconds between dashboard refreshes


class PRISMDashboard:
    """
    Live 3-panel TUI dashboard.

    Layout:
    ┌──────────────────────┬─────────────┬───────────────────┐
    │  ATTACK LOG          │ PACKET STATS│ CAPTURED CREDS    │
    │  [timestamped events]│ ARP: 142    │ http://...        │
    │  [poison confirms]   │ DNS: 37     │ user: admin       │
    │  [DNS intercepts]    │ Creds: 3    │ pass: secret      │
    │                      │ Uptime: 4m  │                   │
    └──────────────────────┴─────────────┴───────────────────┘

    Updated every 0.5s via asyncio. Launch via menu option 7 or --prism flag.
    """

    def __init__(self, session: "Session") -> None:
        self.session = session
        self._stop_event = asyncio.Event()

    async def start(self) -> None:
        """Run the live dashboard until stop() is called."""
        layout = self._make_layout()

        with Live(
            layout,
            console=console,
            refresh_per_second=int(1 / REFRESH_RATE),
            screen=True,
        ) as live:
            while not self._stop_event.is_set():
                self._update_layout(layout)
                await asyncio.sleep(REFRESH_RATE)

    async def stop(self) -> None:
        """Stop the dashboard rendering loop."""
        self._stop_event.set()

    # ── Layout Building ────────────────────────────────────────────────────

    def _make_layout(self) -> Layout:
        """Build the initial 3-column layout."""
        layout = Layout(name="root")
        layout.split_row(
            Layout(name="attack_log", ratio=3),
            Layout(name="packet_stats", ratio=2),
            Layout(name="captured_creds", ratio=2),
        )
        return layout

    def _update_layout(self, layout: Layout) -> None:
        """Refresh all three panels with current session state."""
        layout["attack_log"].update(self._render_attack_log())
        layout["packet_stats"].update(self._render_packet_stats())
        layout["captured_creds"].update(self._render_captured_creds())

    # ── Panel Renderers ────────────────────────────────────────────────────

    def _render_attack_log(self) -> Panel:
        """Render the scrolling attack event log (last 40 events)."""
        s = self.session
        events = s.event_log[-40:]
        text = Text()
        for event in events:
            if "[CRED]" in event or "CRED" in event:
                text.append(event + "\n", style="bold red")
            elif "ARP" in event:
                text.append(event + "\n", style="cyan")
            elif "DNS" in event:
                text.append(event + "\n", style="yellow")
            elif "storm" in event.lower():
                text.append(event + "\n", style="bold yellow")
            else:
                text.append(event + "\n", style="dim")

        if not events:
            text.append("Waiting for attack events...", style="dim")

        return Panel(
            text,
            title="[bold cyan]ATTACK LOG[/bold cyan]",
            border_style="cyan",
            box=box.ROUNDED,
        )

    def _render_packet_stats(self) -> Panel:
        """Render the packet statistics panel."""
        s = self.session
        st = s.stats
        uptime_s = int(s.duration_seconds)
        uptime = f"{uptime_s // 60:02d}:{uptime_s % 60:02d}"

        table = Table.grid(padding=(0, 1))
        table.add_column(style="dim", width=18)
        table.add_column(style="bold white", justify="right")

        rows = [
            ("ARP sent",        str(st.arp_sent)),
            ("ARP received",    str(st.arp_received)),
            ("DNS intercepted", str(st.dns_intercepted)),
            ("DNS forged",      str(st.dns_forged)),
            ("HTTP captured",   str(st.http_captured)),
            ("FTP captured",    str(st.ftp_captured)),
            ("DHCP offers",     str(st.dhcp_offers_sent)),
            ("SSL stripped",    str(st.ssl_stripped)),
            ("Total pkts",      str(st.total_captured)),
            ("─" * 18,          ""),
            ("Uptime",          uptime),
            ("Target",          s.target_ip or "─"),
            ("Gateway",         s.gateway_ip or "─"),
            ("Interface",       s.iface or "─"),
            ("Credentials",     str(len(s.captured_creds))),
        ]

        for label, value in rows:
            if label.startswith("─"):
                table.add_row("[dim]" + label + "[/dim]", "")
            else:
                table.add_row(label, value)

        return Panel(
            table,
            title="[bold green]PACKET STATS[/bold green]",
            border_style="green",
            box=box.ROUNDED,
        )

    def _render_captured_creds(self) -> Panel:
        """Render the captured credentials panel (last 20)."""
        s = self.session
        creds = s.captured_creds[-20:]

        text = Text()
        if not creds:
            text.append("No credentials captured yet.\n\n", style="dim")
            text.append("Capturing from:\n", style="dim")
            text.append("  HTTP Basic Auth\n  HTTP POST forms\n", style="dim")
            text.append("  FTP USER/PASS\n  SMTP AUTH\n", style="dim")
            text.append("  IMAP LOGIN\n  POP3 USER/PASS\n", style="dim")
        else:
            for cred in reversed(creds):
                ts = time.strftime("%H:%M:%S", time.localtime(cred.timestamp))
                text.append(f"[{ts}] ", style="dim")
                text.append(f"{cred.protocol} ", style="bold yellow")
                text.append(f"{cred.url}\n", style="dim")
                text.append(f"  user: ", style="dim")
                text.append(f"{cred.username}\n", style="bold white")
                text.append(f"  pass: ", style="dim")
                text.append(f"{cred.password}\n", style="bold red")
                text.append("  ─\n", style="dim")

        return Panel(
            text,
            title=f"[bold red]CAPTURED CREDS ({len(s.captured_creds)})[/bold red]",
            border_style="red",
            box=box.ROUNDED,
        )


async def run_dashboard_standalone(session: "Session") -> None:
    """Run the PRISM dashboard without any attack (monitoring mode)."""
    dash = PRISMDashboard(session)
    try:
        await dash.start()
    except KeyboardInterrupt:
        await dash.stop()


if __name__ == "__main__":
    from core.session import new_session
    s = new_session()
    s.iface = "eth0"

    try:
        asyncio.run(run_dashboard_standalone(s))
    except KeyboardInterrupt:
        print("\nDashboard stopped.")
