"""SOCKS5 server side: greeting, authorization and the CONNECT request (RFC 1928, RFC 1929)"""

import asyncio
import socket
from typing import Optional, Tuple

from nodpi.proxy.http import BadRequestError, Replies

VERSION = b"\x05"
NO_AUTH = 0
PASSWORD_AUTH = 2
NO_ACCEPTABLE_METHODS = b"\x05\xff"
ACCESS_GRANTED = b"\x01\x00"
ACCESS_DENIED = b"\x01\x01"

CONNECT = 1
IPV4 = 1
DOMAIN = 3
IPV6 = 4

HANDSHAKE_TIMEOUT = 10


def _reply(code: int) -> bytes:
    return bytes([5, code, 0, IPV4]) + bytes(6)


REPLIES = Replies(established=_reply(0), unavailable=_reply(4), failed=_reply(1))
COMMAND_NOT_SUPPORTED = _reply(7)
ADDRESS_NOT_SUPPORTED = _reply(8)


async def _read_string(reader: asyncio.StreamReader) -> bytes:
    length = await reader.readexactly(1)
    return await reader.readexactly(length[0])


async def _authorize(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    username: Optional[str],
    password: Optional[str],
) -> None:
    methods = await _read_string(reader)
    required = NO_AUTH if username is None or password is None else PASSWORD_AUTH
    if required not in methods:
        raise BadRequestError(
            "SOCKS5 client does not support the required authorization", NO_ACCEPTABLE_METHODS
        )
    writer.write(bytes([5, required]))
    if required == NO_AUTH:
        return

    await reader.readexactly(1)
    given = (await _read_string(reader), await _read_string(reader))
    if given != (username.encode(), password.encode()):
        raise BadRequestError("wrong SOCKS5 username or password", ACCESS_DENIED)
    writer.write(ACCESS_GRANTED)


async def _read_target(reader: asyncio.StreamReader) -> Tuple[bytes, int]:
    command, _, address_type = await reader.readexactly(3)
    if address_type == IPV4:
        host = socket.inet_ntop(socket.AF_INET, await reader.readexactly(4)).encode()
    elif address_type == IPV6:
        host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16)).encode()
    elif address_type == DOMAIN:
        host = await _read_string(reader)
    else:
        raise BadRequestError("unknown address type in SOCKS5 request", ADDRESS_NOT_SUPPORTED)
    port = int.from_bytes(await reader.readexactly(2), "big")
    if command != CONNECT:
        raise BadRequestError(
            "only TCP connections are supported over SOCKS5, not UDP", COMMAND_NOT_SUPPORTED
        )
    return host, port


async def accept(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    username: Optional[str],
    password: Optional[str],
) -> Tuple[bytes, int]:
    """Serve the handshake after the version byte, return the requested host and port"""

    async def handshake() -> Tuple[bytes, int]:
        await _authorize(reader, writer, username, password)
        if await reader.readexactly(1) != VERSION:
            raise BadRequestError("invalid SOCKS5 request")
        return await _read_target(reader)

    try:
        return await asyncio.wait_for(handshake(), HANDSHAKE_TIMEOUT)
    except (asyncio.TimeoutError, asyncio.IncompleteReadError):
        raise BadRequestError("incomplete SOCKS5 request") from None
