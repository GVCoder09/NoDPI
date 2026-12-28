"""Hiding the server reply from a DPI that filters TLS by the server IP

Such a DPI recognizes TLS by the first three bytes of the server reply (16 03 03). With a receive
window of two bytes the server has to split them between segments. Once the reply has started, the
window is opened again.
"""

import contextlib
import ipaddress
import socket
import sys
from typing import Set

from nodpi.net import subnet

# Google video servers
FILTERED_NETWORKS = [
    ipaddress.ip_network("74.125.0.0/16"),
    ipaddress.ip_network("173.194.0.0/16"),
]

SMALL_WINDOW = 2
# Window scaling is off after a small SO_RCVBUF, and Windows silently ignores anything above 65535
FULL_WINDOW = 65535


def is_supported() -> bool:
    """Linux does not go below 1152 bytes, which is useless here"""

    return sys.platform == "win32"


class FilteredServers:
    """Servers known or found to be filtered by IP"""

    def __init__(self) -> None:

        self._learned: Set[str] = set()

    def __contains__(self, ip: str) -> bool:
        if not is_supported():
            return False
        address = ipaddress.ip_address(ip.split("%")[0])
        return subnet(ip) in self._learned or any(
            address in network for network in FILTERED_NETWORKS
        )

    def learn(self, ip: str) -> None:
        """Remember the network of a server that replied only to a small window"""

        self._learned.add(subnet(ip))

    def forget(self, ip: str) -> None:
        """The small window does not help anymore"""

        self._learned.discard(subnet(ip))


def shrink_window(sock: socket.socket) -> None:
    """Ask for a tiny receive window; call before connecting"""

    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SMALL_WINDOW)


def restore_window(sock: socket.socket) -> None:
    """Open the window shrunk by shrink_window; call after the first bytes from the server"""

    with contextlib.suppress(OSError):
        if sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) < FULL_WINDOW:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, FULL_WINDOW)
