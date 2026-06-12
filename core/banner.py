"""Animated 256-color ASCII art banner + status bar for spoof-toolkit."""

from __future__ import annotations

import os
import sys
import shutil
import platform
import time
from typing import Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from core.session import Session

# SPOOF in block letters (figlet font: Banner3-D)
SPOOF_ART = [
    r" ███████╗██████╗  ██████╗  ██████╗ ███████╗",
    r" ██╔════╝██╔══██╗██╔═══██╗██╔═══██╗██╔════╝",
    r" ███████╗██████╔╝██║   ██║██║   ██║█████╗  ",
    r" ╚════██║██╔═══╝ ██║   ██║██║   ██║██╔══╝  ",
    r" ███████║██║     ╚██████╔╝╚██████╔╝██║     ",
    r" ╚══════╝╚═╝      ╚═════╝  ╚═════╝ ╚═╝     ",
]

COMPACT_ART = " [SPOOF TOOLKIT v2.0] by amibhai"

# ANSI 256-color palette — warm-to-cool gradient for wave animation
WAVE_COLORS = [196, 202, 208, 214, 220, 226, 190, 154, 118, 82, 46, 47, 48, 49, 50, 51]


def _supports_256color() -> bool:
    """Check if terminal reports 256-color support."""
    term = os.environ.get("TERM", "")
    colorterm = os.environ.get("COLORTERM", "")
    if "256color" in term or colorterm in ("truecolor", "24bit"):
        return True
    if sys.stdout.isatty() and platform.system() != "Windows":
        return True
    if platform.system() == "Windows":
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
            return True
        except Exception:
            return False
    return False


def _supports_utf8() -> bool:
    """Check if the terminal/locale supports UTF-8."""
    encoding = sys.stdout.encoding or ""
    return "utf" in encoding.lower() or "utf" in os.environ.get("LANG", "").lower()


def _color256(code: int, text: str) -> str:
    """Wrap text in ANSI 256-color escape."""
    return f"\033[38;5;{code}m{text}\033[0m"


def _bold(text: str) -> str:
    return f"\033[1m{text}\033[0m"


def _render_wave_frame(frame: int, use_color: bool) -> list[str]:
    """Render one animation frame with color wave shifting across the art."""
    lines = []
    for row_idx, row in enumerate(SPOOF_ART):
        if not use_color:
            lines.append(row)
            continue
        colored_chars = []
        for col_idx, ch in enumerate(row):
            if ch == " ":
                colored_chars.append(ch)
            else:
                wave_pos = (col_idx + row_idx * 3 + frame * 4) % len(WAVE_COLORS)
                colored_chars.append(_color256(WAVE_COLORS[wave_pos], ch))
        lines.append("".join(colored_chars))
    return lines


def _status_bar(session: "Session", use_color: bool) -> str:
    """Build the two-line status bar shown below the banner."""
    is_root = os.geteuid() == 0 if hasattr(os, "geteuid") else False
    root_s = ("✓" if is_root else "✗")
    root_c = 82 if is_root else 196

    iface = session.iface or "none"
    mon = session.monitor_iface
    mon_s = f"{mon} [monitor] ✓" if mon else "no monitor ✗"
    mon_c = 82 if mon else 214

    os_info = session.os_info
    version = session.version
    sid = session.session_id

    if use_color:
        root_disp  = f"root {_color256(root_c, root_s)}"
        iface_disp = f"{_color256(51, iface)}"
        mon_disp   = f"{_color256(mon_c, mon_s)}"
        os_disp    = f"{_color256(245, os_info)}"
        ver_disp   = f"v{_color256(220, version)}"
        sid_disp   = f"session: {_color256(93, sid)}"
        dep_ok     = _color256(82, "✓")
        deps       = f"scapy {dep_ok}  rich {dep_ok}"
    else:
        root_disp  = f"root {root_s}"
        iface_disp = iface
        mon_disp   = mon_s
        os_disp    = os_info
        ver_disp   = f"v{version}"
        sid_disp   = f"session: {sid}"
        deps       = "scapy ✓  rich ✓"

    line1 = f"  │  {root_disp}  │  {iface_disp}  │  {mon_disp}  │  {os_disp}  "
    line2 = f"  │  {deps}  │  {sid_disp}  │  {ver_disp}  "

    width = shutil.get_terminal_size().columns
    bar_top    = "  ┌" + "─" * (width - 4) + "┐"
    bar_bottom = "  └" + "─" * (width - 4) + "┘"

    return "\n".join([bar_top, line1, line2, bar_bottom])


def _credit_line(use_utf8: bool) -> str:
    """Show 'by amibhai' with Unicode variant if supported."""
    if use_utf8:
        return "         by amibhai (by अमी)  |  authorized security testing only"
    return "         by amibhai  |  authorized security testing only"


def show_banner(session: "Session", animate: bool = True, frames: int = 3) -> None:
    """
    Display the animated SPOOF banner + status bar.

    Falls back to compact mode if terminal is too narrow or lacks 256-color support.
    """
    width = shutil.get_terminal_size().columns
    use_color = _supports_256color()
    use_utf8 = _supports_utf8()
    compact = width < 50

    os.system("cls" if platform.system() == "Windows" else "clear")

    if compact:
        print(_bold(COMPACT_ART) if use_color else COMPACT_ART)
        print()
        print(_status_bar(session, use_color))
        print(_credit_line(use_utf8))
        return

    # Animate: redraw the art N times with different color offsets
    num_frames = frames if (animate and use_color) else 1
    for frame in range(num_frames):
        if frame > 0:
            # Move cursor up to overwrite previous frame
            print(f"\033[{len(SPOOF_ART)}A", end="")
        lines = _render_wave_frame(frame, use_color)
        print("\n".join(lines))
        if animate and use_color and frame < num_frames - 1:
            time.sleep(0.12)

    print()
    print(_status_bar(session, use_color))
    print()
    print(_color256(245, _credit_line(use_utf8)) if use_color else _credit_line(use_utf8))
    print()


def clear_screen() -> None:
    """Clear the terminal screen."""
    os.system("cls" if platform.system() == "Windows" else "clear")
