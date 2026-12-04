"""Automatic OS, architecture, and Termux environment detector."""

from __future__ import annotations

import os
import platform
import sys

from backend.app.platform.base import PlatformAdapter
from backend.app.platform.linux import LinuxPlatformAdapter
from backend.app.platform.termux import TermuxPlatformAdapter
from backend.app.platform.windows import WindowsPlatformAdapter


def is_termux_or_android() -> bool:
    if os.getenv("TERMUX_VERSION"):
        return True
    if sys.platform == "android":
        return True
    if "android" in platform.platform().lower():
        return True
    if os.path.exists("/system/build.prop") or "antigem" in os.getenv("PREFIX", ""):
        return True
    return False


def detect_platform_adapter() -> PlatformAdapter:
    """Select the appropriate platform adapter for the current host."""
    if is_termux_or_android():
        return TermuxPlatformAdapter()
    if sys.platform.startswith("win"):
        return WindowsPlatformAdapter()
    return LinuxPlatformAdapter()
