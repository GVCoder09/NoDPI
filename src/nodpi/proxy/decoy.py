"""Hiding a connection from a DPI that freezes servers of foreign hosting providers

Such a DPI lets about 20 packets through, unless the first SNI of the connection is whitelisted.
It remembers the verdict by addresses and ports, so a connection opened from the same local port
right after a whitelisted one is not frozen either.
"""

import asyncio
import contextlib
import socket
import ssl
import struct
from typing import Awaitable, Callable, Optional

from nodpi.net import NetworkSet
from nodpi.proxy.limited_networks import LIMITED_NETWORKS

DECOY_NAMES = (
    "nodejs.org",
    "gitlab.com",
    "pypi.org",
    "www.debian.org",
    "kernel.org",
    "www.python.org",
    "www.wikipedia.org",
    "www.nvidia.com",
    "habr.com",
)
DECOY_TIMEOUT = 2
RESET_DELAY = 0.05
RESET_ON_CLOSE = struct.pack("ii", 1, 0)

CHECK_HOST = "example.com"
CHECK_PACKETS = 25
CHECK_TIMEOUT = 5
CHECK_INTERVAL = 1800
RETRY_INTERVAL = 30
ATTEMPTS_PER_NAME = 2

_limited = NetworkSet(LIMITED_NETWORKS)


def is_limited(ip: str) -> bool:
    """True if the server belongs to a hosting provider limited by DPI"""

    return ip in _limited


def _client_hello(name: str) -> bytes:
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).wrap_bio(incoming, outgoing, server_hostname=name)
    with contextlib.suppress(ssl.SSLWantReadError):
        tls.do_handshake()
    return outgoing.read()


async def reopen_behind_decoy(sock: socket.socket, name: str) -> socket.socket:
    """Use a connected socket as the decoy and return a new one with the same local port"""

    loop = asyncio.get_running_loop()
    local, peer = sock.getsockname(), sock.getpeername()
    try:
        await asyncio.wait_for(loop.sock_sendall(sock, _client_hello(name)), DECOY_TIMEOUT)
        await asyncio.wait_for(loop.sock_recv(sock, 1), DECOY_TIMEOUT)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, RESET_ON_CLOSE)
    finally:
        sock.close()
    await asyncio.sleep(RESET_DELAY)

    new = socket.socket(sock.family, sock.type, sock.proto)
    try:
        new.setblocking(False)
        new.bind(local)
        await asyncio.wait_for(loop.sock_connect(new, peer), DECOY_TIMEOUT)
        return new
    except BaseException:
        new.close()
        raise


async def _survives(sock: socket.socket) -> bool:
    """True if the server still answers after more packets than a frozen connection gets"""

    reader, writer = await asyncio.open_connection(
        sock=sock, ssl=ssl.create_default_context(), server_hostname=CHECK_HOST
    )
    try:
        writer.write(f"HEAD / HTTP/1.1\r\nHost: {CHECK_HOST}\r\nX-Check: ".encode())
        for _ in range(CHECK_PACKETS):
            writer.write(b"0")
            await asyncio.sleep(0.005)
        writer.write(b"\r\n\r\n")
        return bool(await reader.read(1))
    finally:
        writer.transport.abort()


class DecoyName:
    """Keeps a site name that DPI currently has on its whitelist"""

    def __init__(self, connect: Callable[[], Awaitable[socket.socket]]):

        self.current = DECOY_NAMES[0]
        self._connect = connect

    async def _works(self, name: str) -> Optional[bool]:
        """None if the check server is unreachable"""

        try:
            sock = await self._connect()
        except (OSError, asyncio.TimeoutError):
            return None
        try:
            sock = await reopen_behind_decoy(sock, name)
            return await asyncio.wait_for(_survives(sock), CHECK_TIMEOUT)
        except (OSError, asyncio.TimeoutError):
            return False

    async def choose(self) -> bool:
        """Switch to the first working name starting from the current one; False if none is found"""

        start = DECOY_NAMES.index(self.current)
        for name in DECOY_NAMES[start:] + DECOY_NAMES[:start]:
            for _ in range(ATTEMPTS_PER_NAME):
                works = await self._works(name)
                if works is None:
                    return False
                if works:
                    self.current = name
                    return True
        return False

    async def keep_working(self) -> None:
        """Check the name from time to time"""

        while True:
            await asyncio.sleep(CHECK_INTERVAL if await self.choose() else RETRY_INTERVAL)
