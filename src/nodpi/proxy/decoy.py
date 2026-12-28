"""Hiding a connection from a DPI that freezes servers of foreign hosting providers

Such a DPI lets about 20 packets through, unless the first SNI of the connection is whitelisted.
It remembers the verdict by addresses and ports, so a connection opened from the same local port
right after a whitelisted one is not frozen either.
"""

import asyncio
import contextlib
import ipaddress
import socket
import ssl
import struct
from bisect import bisect_right

from nodpi.proxy.limited_networks import LIMITED_NETWORKS

DECOY_NAME = "nodejs.org"
DECOY_TIMEOUT = 2
RESET_DELAY = 0.05
RESET_ON_CLOSE = struct.pack("ii", 1, 0)

_networks = list(ipaddress.collapse_addresses(map(ipaddress.IPv4Network, LIMITED_NETWORKS)))
_starts = [int(network.network_address) for network in _networks]


def is_limited(ip: str) -> bool:
    """True if the server belongs to a hosting provider limited by DPI"""

    if ":" in ip:
        return False
    address = ipaddress.IPv4Address(ip)
    i = bisect_right(_starts, int(address)) - 1
    return i >= 0 and address in _networks[i]


def _client_hello(name: str) -> bytes:
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).wrap_bio(incoming, outgoing, server_hostname=name)
    with contextlib.suppress(ssl.SSLWantReadError):
        tls.do_handshake()
    return outgoing.read()


async def reopen_behind_decoy(sock: socket.socket) -> socket.socket:
    """Use a connected socket as the decoy and return a new one with the same local port"""

    loop = asyncio.get_running_loop()
    local, peer = sock.getsockname(), sock.getpeername()
    try:
        await asyncio.wait_for(loop.sock_sendall(sock, _client_hello(DECOY_NAME)), DECOY_TIMEOUT)
        await asyncio.wait_for(loop.sock_recv(sock, 1), DECOY_TIMEOUT)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, RESET_ON_CLOSE)
    finally:
        sock.close()
    await asyncio.sleep(RESET_DELAY)

    new = socket.socket(sock.family, socket.SOCK_STREAM)
    try:
        new.setblocking(False)
        new.bind(local)
        await asyncio.wait_for(loop.sock_connect(new, peer), DECOY_TIMEOUT)
        return new
    except BaseException:
        new.close()
        raise
