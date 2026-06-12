"""HMAC-chained structlog audit logger for tamper-evident session logs."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import time
import structlog
import aiofiles
from pathlib import Path
from typing import Any, Optional

OUTPUT_DIR = Path(__file__).parent.parent / "output"
HMAC_KEY = b"spoof-toolkit-audit-key-2024"


class HMACChainedLogger:
    """
    Structlog-based audit logger that HMAC-chains each entry to the previous,
    creating a tamper-evident evidence chain.

    Each log entry includes:
        - The structured data
        - A SHA-256 HMAC of (previous_hmac + entry_json)

    If any entry is modified, the chain breaks from that point forward.
    """

    def __init__(self, session_id: str) -> None:
        self.session_id = session_id
        self._prev_hmac = "genesis"
        self._log_path: Optional[Path] = None
        self._file_handle = None
        self._lock = asyncio.Lock()
        self._structlog = structlog.get_logger()

    async def setup(self) -> None:
        """Create output directory and open the log file."""
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        ts = time.strftime("%Y%m%d_%H%M%S")
        self._log_path = OUTPUT_DIR / f"session_{ts}_{self.session_id}.jsonl"
        self._file_handle = await aiofiles.open(self._log_path, "a", encoding="utf-8")
        await self.write("logger_init", session_id=self.session_id)

    async def write(self, event: str, **kwargs: Any) -> None:
        """Write a single HMAC-chained log entry."""
        entry: dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "event": event,
            **kwargs,
        }
        entry_json = json.dumps(entry, default=str, sort_keys=True)
        mac = hmac.new(
            HMAC_KEY,
            (self._prev_hmac + entry_json).encode(),
            hashlib.sha256,
        ).hexdigest()
        entry["_hmac"] = mac
        line = json.dumps(entry, default=str) + "\n"

        async with self._lock:
            self._prev_hmac = mac
            if self._file_handle:
                await self._file_handle.write(line)
                await self._file_handle.flush()

    def write_sync(self, event: str, **kwargs: Any) -> None:
        """Synchronous write for use in non-async contexts (e.g. signal handlers)."""
        if self._log_path:
            entry: dict[str, Any] = {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "event": event,
                **kwargs,
            }
            entry_json = json.dumps(entry, default=str, sort_keys=True)
            mac = hmac.new(
                HMAC_KEY,
                (self._prev_hmac + entry_json).encode(),
                hashlib.sha256,
            ).hexdigest()
            entry["_hmac"] = mac
            self._prev_hmac = mac
            with open(self._log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, default=str) + "\n")

    async def close(self) -> None:
        """Flush and close the log file."""
        if self._file_handle:
            await self._file_handle.flush()
            await self._file_handle.close()
            self._file_handle = None

    @property
    def log_path(self) -> Optional[Path]:
        """Path to the active log file."""
        return self._log_path

    @property
    def chain_tip(self) -> str:
        """The HMAC of the most recently written entry (chain tip)."""
        return self._prev_hmac

    @staticmethod
    def verify_chain(log_path: Path) -> tuple[bool, int, str]:
        """
        Verify the HMAC chain of a log file.

        Returns:
            (is_valid, entries_verified, error_message)
        """
        prev = "genesis"
        count = 0
        try:
            with open(log_path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    entry = json.loads(line)
                    stored_mac = entry.pop("_hmac", None)
                    if stored_mac is None:
                        return False, count, f"Entry {count} missing _hmac field"
                    entry_json = json.dumps(entry, default=str, sort_keys=True)
                    expected = hmac.new(
                        HMAC_KEY,
                        (prev + entry_json).encode(),
                        hashlib.sha256,
                    ).hexdigest()
                    if not hmac.compare_digest(stored_mac, expected):
                        return False, count, f"Chain broken at entry {count}"
                    prev = stored_mac
                    count += 1
        except Exception as e:
            return False, count, str(e)
        return True, count, ""


def configure_structlog() -> None:
    """Configure structlog with JSON renderer for consistent structured output."""
    structlog.configure(
        processors=[
            structlog.stdlib.add_log_level,
            structlog.stdlib.add_logger_name,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.BoundLogger,
        context_class=dict,
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=True,
    )
