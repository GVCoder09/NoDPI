"""HTTP proxy protocol helpers: request parsing, authorization, fixed responses"""

import asyncio
import base64
from typing import NamedTuple, Optional, Tuple

CONNECTION_ESTABLISHED = b"HTTP/1.1 200 Connection Established\r\n\r\n"
INTERNAL_SERVER_ERROR = b"HTTP/1.1 500 Internal Server Error\r\n\r\n"
BAD_GATEWAY = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
PROXY_AUTH_REQUIRED = (
    b"HTTP/1.1 407 Proxy Authentication Required\r\n"
    b'Proxy-Authenticate: Basic realm="NoDPI Proxy"\r\n'
    b"Content-Length: 0\r\n"
    b"Connection: close\r\n\r\n"
)


class Replies(NamedTuple):
    """What a proxy protocol answers to the client"""

    established: bytes
    unavailable: bytes
    failed: bytes


REPLIES = Replies(CONNECTION_ESTABLISHED, BAD_GATEWAY, INTERNAL_SERVER_ERROR)

READ_CHUNK = 1500
MAX_HEADERS_SIZE = 65536
HEADERS_TIMEOUT = 10
SOCKS4_VERSION = b"\x04"


class BadRequestError(Exception):
    """The client sent something that is not a valid proxy request"""

    def __init__(self, message: str, reply: Optional[bytes] = None):

        super().__init__(message)
        self.reply = reply


async def read_request(reader: asyncio.StreamReader, data: bytes) -> bytes:
    """Read a request that begins with ``data`` up to the end of its headers"""

    if data == SOCKS4_VERSION:
        raise BadRequestError("SOCKS4 is not supported, use SOCKS5 or HTTP")

    while b"\r\n\r\n" not in data:
        if len(data) > MAX_HEADERS_SIZE:
            raise BadRequestError("request headers are too long")
        first_line = data.lstrip(b"\r\n")
        if first_line and not first_line[:1].isalpha():
            raise BadRequestError("not an HTTP request")
        try:
            chunk = await asyncio.wait_for(reader.read(READ_CHUNK), HEADERS_TIMEOUT)
        except asyncio.TimeoutError:
            chunk = b""
        if not chunk:
            raise BadRequestError("incomplete HTTP request")
        data += chunk
    return data.lstrip(b"\r\n")


def _split_host_port(value: bytes, default_port: int) -> Tuple[bytes, int]:
    if value.startswith(b"["):
        host, _, port = value[1:].partition(b"]")
        port = port[1:]
    else:
        host, _, port = value.partition(b":")
    try:
        return host, int(port) if port else default_port
    except ValueError:
        raise BadRequestError("invalid port in HTTP request") from None


def parse_http_request(http_data: bytes) -> Tuple[bytes, bytes, int]:
    """Parse HTTP request to extract method, host and port"""

    headers = http_data.split(b"\r\n")
    first_line = headers[0].split(b" ")
    if len(first_line) < 2:
        raise BadRequestError("not an HTTP request")
    method, url = first_line[:2]

    if method == b"CONNECT":
        host, port = _split_host_port(url, 443)
    else:
        host_header = next((h for h in headers if h.startswith(b"Host: ")), None)
        if not host_header:
            raise BadRequestError("missing Host header")
        host, port = _split_host_port(host_header[6:], 80)

    return method, host, port


def check_basic_auth(http_data: bytes, username: Optional[str], password: Optional[str]) -> bool:
    """Check the Proxy-Authorization header against the expected credentials"""

    auth_header = None
    for line in http_data.split(b"\r\n"):
        if line.lower().startswith(b"proxy-authorization:"):
            auth_header = line
            break

    if auth_header is None:
        return False

    parts = auth_header.split(b" ", 2)
    if len(parts) != 3 or parts[1].lower() != b"basic":
        return False

    try:
        decoded = base64.b64decode(parts[2].strip()).decode("utf-8")
        given_username, given_password = decoded.split(":", 1)
    except Exception:
        return False

    return given_username == username and given_password == password


def strip_credentials(http_data: bytes) -> bytes:
    """Remove the proxy credentials from a request before it goes to the website

    Later requests on the same connection are piped without parsing, so the website
    is also asked to close the connection after its response.
    """

    head, separator, body = http_data.partition(b"\r\n\r\n")
    request_line, *headers = head.split(b"\r\n")
    fields = [(h.partition(b":")[0].strip().lower(), h) for h in headers]
    if not any(name == b"proxy-authorization" for name, _ in fields):
        return http_data

    dropped = {b"proxy-authorization", b"proxy-connection"}
    # A WebSocket needs its Connection header and carries no more HTTP requests
    websocket = any(name == b"upgrade" and b"websocket" in h.lower() for name, h in fields)
    if not websocket:
        dropped.add(b"connection")
    kept = [h for name, h in fields if name not in dropped]
    if not websocket:
        kept.append(b"Connection: close")
    return b"\r\n".join([request_line, *kept]) + separator + body
