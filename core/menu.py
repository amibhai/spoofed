"""Reusable numbered menu engine with breadcrumbs and submenus."""

from __future__ import annotations

import sys
from typing import Callable, Dict, List, Optional, Tuple, Any
from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from rich import box

console = Console()

MenuEntry = Tuple[str, str, Callable]  # (key, label, callback)


class Menu:
    """
    Interactive numbered menu with optional submenus and breadcrumb trail.

    Usage:
        menu = Menu("Main Menu", breadcrumbs=[])
        menu.add("1", "ARP Spoofing — MitM", handler_fn)
        menu.add("0", "Exit", lambda: sys.exit(0))
        menu.run()
    """

    def __init__(
        self,
        title: str,
        breadcrumbs: Optional[List[str]] = None,
        subtitle: str = "",
        width: int = 72,
    ) -> None:
        self.title = title
        self.subtitle = subtitle
        self.breadcrumbs = breadcrumbs or []
        self.width = width
        self._entries: List[MenuEntry] = []
        self._running = True

    def add(self, key: str, label: str, callback: Callable) -> "Menu":
        """Add a menu entry."""
        self._entries.append((key, label, callback))
        return self

    def stop(self) -> None:
        """Exit this menu's run loop (return to parent)."""
        self._running = False

    def _render(self) -> None:
        """Print the menu box using rich."""
        crumb = " › ".join(self.breadcrumbs + [self.title]) if self.breadcrumbs else self.title
        lines: List[str] = []

        if self.subtitle:
            lines.append(f"  {self.subtitle}")
            lines.append("")

        for key, label, _ in self._entries:
            if key == "─":
                lines.append("  " + "─" * (self.width - 6))
            else:
                lines.append(f"  [bold cyan]{key:>2}[/bold cyan].  {label}")

        body = "\n".join(lines)
        panel = Panel(
            body,
            title=f"[bold white]{crumb}[/bold white]",
            border_style="cyan",
            box=box.ROUNDED,
            width=self.width,
        )
        console.print()
        console.print(panel)

    def _prompt(self) -> str:
        """Read user input."""
        try:
            console.print("  [dim]Enter option:[/dim] ", end="")
            return input().strip().upper()
        except (EOFError, KeyboardInterrupt):
            return "0"

    def run(self) -> None:
        """Display menu and loop until stopped."""
        self._running = True
        while self._running:
            self._render()
            choice = self._prompt()
            matched = False
            for key, label, callback in self._entries:
                if key == "─":
                    continue
                if choice == key.upper():
                    matched = True
                    try:
                        callback()
                    except KeyboardInterrupt:
                        console.print("\n  [yellow]Interrupted — returning to menu[/yellow]")
                    break
            if not matched and choice:
                console.print(f"  [red]Invalid option: {choice!r}[/red]")


class PromptHelper:
    """Helper for common input prompts used across attack submenus."""

    @staticmethod
    def ip(label: str, default: str = "") -> str:
        """Prompt for an IP address."""
        hint = f" [{default}]" if default else ""
        console.print(f"  [cyan]{label}{hint}:[/cyan] ", end="")
        val = input().strip()
        return val if val else default

    @staticmethod
    def iface(label: str = "Interface", default: str = "eth0") -> str:
        """Prompt for a network interface name."""
        console.print(f"  [cyan]{label} [{default}]:[/cyan] ", end="")
        val = input().strip()
        return val if val else default

    @staticmethod
    def choice(label: str, options: List[str], default: str = "") -> str:
        """Prompt for a selection from a list."""
        opts = "/".join(options)
        console.print(f"  [cyan]{label} ({opts})[/cyan]", end="")
        if default:
            console.print(f" [{default}]", end="")
        console.print(": ", end="")
        val = input().strip().lower()
        return val if val in options else default

    @staticmethod
    def integer(label: str, default: int = 0) -> int:
        """Prompt for an integer value."""
        console.print(f"  [cyan]{label} [{default}]:[/cyan] ", end="")
        try:
            val = input().strip()
            return int(val) if val else default
        except ValueError:
            return default

    @staticmethod
    def confirm(label: str) -> bool:
        """Prompt for yes/no confirmation."""
        console.print(f"  [yellow]{label} (y/N):[/yellow] ", end="")
        return input().strip().lower() in ("y", "yes")

    @staticmethod
    def text(label: str, default: str = "") -> str:
        """Prompt for arbitrary text."""
        hint = f" [{default}]" if default else ""
        console.print(f"  [cyan]{label}{hint}:[/cyan] ", end="")
        val = input().strip()
        return val if val else default
