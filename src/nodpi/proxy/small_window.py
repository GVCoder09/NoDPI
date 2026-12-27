"""Hiding the server reply from a DPI that filters TLS by the server IP

Such a DPI recognizes TLS by the first three bytes of the server reply (16 03 03). With a receive
window of two bytes the server has to split them between segments. Once the reply has started, the
window is opened again.
"""

import contextlib
import ipaddress
import socket
import sys

# Google video servers
FILTERED_NETWORKS = [
    ipaddress.ip_network("74.125.0.0/16"),
    ipaddress.ip_network("173.194.0.0/16"),
]

SMALL_WINDOW = 2
# Window scaling is off after a small SO_RCVBUF, and Windows silently ignores anything above 65535
FULL_WINDOW = 65535

# Linux does not go below 1152 bytes, which is useless here
SUPPORTED = sys.platform == "win32"


def needs_small_window(ip: str) -> bool:
    """True if the DPI is known to filter this server by IP"""

    if not SUPPORTED:
        return False
    address = ipaddress.ip_address(ip.split("%")[0])
    return any(address in network for network in FILTERED_NETWORKS)


def shrink_window(sock: socket.socket, ip: str) -> None:
    """Ask for a tiny receive window if the server needs it; call before connecting"""

    if needs_small_window(ip):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SMALL_WINDOW)


def restore_window(sock: socket.socket) -> None:
    """Open the window shrunk by shrink_window; call after the first bytes from the server"""

    with contextlib.suppress(OSError):
        if needs_small_window(sock.getpeername()[0]):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, FULL_WINDOW)
