"""Autostart (Windows registry / Linux systemd user service)"""

import sys
from typing import List


def manage_autostart(action: str, arguments: List[str]) -> None:
    """Install or uninstall autostart for the current platform.

    ``action`` is "install" or "uninstall", ``arguments`` are the options to start
    the proxy with. Other platforms are ignored.
    """

    if sys.platform == "win32":
        from nodpi.autostart.windows import WindowsAutostartManager  # pylint: disable=import-outside-toplevel

        WindowsAutostartManager.manage_autostart(action, arguments)
    elif sys.platform == "linux":
        from nodpi.autostart.linux import LinuxAutostartManager  # pylint: disable=import-outside-toplevel

        LinuxAutostartManager.manage_autostart(action, arguments)
