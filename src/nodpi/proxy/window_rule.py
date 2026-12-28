"""nftables rule that makes the small window possible on Linux

Linux does not advertise a window below 1152 bytes, so the rule lowers it on the way out. It only
affects sockets marked by NoDPI with a priority, which does not require root.
"""

import contextlib
import os
import socket
import struct
import subprocess
import time
from typing import Iterator, Tuple

MARK = 5
RULE = (
    "table inet nodpi { chain out { type filter hook output priority mangle; policy accept; "
    f"meta priority 0:{MARK} tcp window 1152 tcp window set 2; }}; }}"
)
NFT_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}
NFT_TIMEOUT = 5

CHECK_INTERVAL = 60
CHECK_TIMEOUT = 1
TCP_INFO_SIZE = 256
SND_WND_OFFSET = 228

_last_check: Tuple[float, bool] = (float("-inf"), False)


def mark_socket(sock: socket.socket, marked: bool) -> None:
    """Put the socket under the rule or release it"""

    sock.setsockopt(socket.SOL_SOCKET, socket.SO_PRIORITY, MARK if marked else 0)


def _advertised_window() -> int:
    """Window of a marked socket as seen by the other end of a local connection"""

    with socket.socket() as listener, socket.socket() as client:
        for sock in (listener, client):
            sock.settimeout(CHECK_TIMEOUT)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1)
        mark_socket(client, True)
        client.connect(listener.getsockname())
        server, _ = listener.accept()
        with server:
            server.settimeout(CHECK_TIMEOUT)
            client.sendall(b"\0")
            server.recv(1)
            info = server.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, TCP_INFO_SIZE)
    return struct.unpack_from("I", info, SND_WND_OFFSET)[0]


def is_active() -> bool:
    """True if the rule works; checked at most once a minute"""

    global _last_check
    checked_at, active = _last_check
    if time.monotonic() - checked_at < CHECK_INTERVAL:
        return active
    try:
        active = _advertised_window() == 2
    except (OSError, struct.error):
        active = False
    _last_check = (time.monotonic(), active)
    return active


def _nft(command: str) -> bool:
    try:
        result = subprocess.run(
            ["nft", command], env=NFT_ENV, capture_output=True, timeout=NFT_TIMEOUT
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


@contextlib.contextmanager
def temporary_rule() -> Iterator[None]:
    """Keep the rule while NoDPI is running as root, unless it is already there"""

    global _last_check
    added = os.geteuid() == 0 and not is_active() and _nft(RULE)
    if added:
        _last_check = (float("-inf"), False)
    try:
        yield
    finally:
        if added:
            _nft("delete table inet nodpi")
