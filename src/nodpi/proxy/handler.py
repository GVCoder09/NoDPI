"""Handling of a single client connection: routing, ClientHello, piping"""

import asyncio
import socket
import sys
import traceback
from typing import Dict, List, Optional, Tuple, Union

from nodpi.config import ProxyConfig
from nodpi.dns import Resolver
from nodpi.interfaces import (
    IBlacklistManager,
    IConnectionHandler,
    ILogger,
    IStatistics,
)
from nodpi.net import Address, connect_any, is_ip, subnet
from nodpi.proxy import http, socks
from nodpi.proxy.connection import ConnectionInfo
from nodpi.proxy.dead_hosts import DeadHosts
from nodpi.proxy.decoy import CHECK_HOST, DecoyName, is_limited, reopen_behind_decoy
from nodpi.proxy.desync import send_fragments
from nodpi.proxy.race import DECOY, DIRECT, SMALL_WINDOW, Attempt, race_client_hello
from nodpi.proxy.small_window import (
    FilteredServers,
    is_supported,
    restore_window,
    shrink_window,
)
from nodpi.proxy.tls import (
    TLS_HANDSHAKE,
    TLS_RECORD_HEADER_LEN,
    extract_sni,
    fragment_client_hello,
)
from nodpi.ui.formatting import format_size

HTTPS_PORT = 443
READ_CHUNK = 1500
CONNECT_TIMEOUT = 5
CLIENT_HELLO_TIMEOUT = 30
VIDEO_SERVER_SUFFIX = ".googlevideo.com"
FIRST_RESPONSE_TIMEOUT = 5
RACE = (
    Attempt(0, "primary"),
    Attempt(0.1, "oob"),
    Attempt(0.2, "primary"),
    Attempt(0.6, "primary", SMALL_WINDOW),
    Attempt(1.5, "primary"),
    Attempt(1.6, "oob"),
    Attempt(1.7, "primary"),
    Attempt(2.5, "oob", SMALL_WINDOW),
)
DECOY_RACE = (
    Attempt(0, "primary", DECOY),
    Attempt(0.5, "oob", DECOY),
    Attempt(1, "primary", DECOY),
    Attempt(1.5, "primary", SMALL_WINDOW),
    Attempt(2, "primary"),
    Attempt(2.1, "oob"),
    Attempt(2.2, "primary", DECOY),
    Attempt(3, "oob", SMALL_WINDOW),
)
# The reply takes longer to start with a small window, but almost every attempt succeeds
SMALL_WINDOW_RACE = (Attempt(0, "primary"), Attempt(2, "oob"), Attempt(4, "primary"))

ConnKey = Tuple[str, int]


class ConnectionHandler(IConnectionHandler):
    """Handles individual client connections"""

    def __init__(
        self,
        config: ProxyConfig,
        blacklist_manager: IBlacklistManager,
        statistics: IStatistics,
        logger: ILogger,
        resolver: Resolver,
    ):

        self.config = config
        self.resolver = resolver
        self.blacklist_manager = blacklist_manager
        self.statistics = statistics
        self.logger = logger
        self.out_host = self.config.out_host
        self.auth_enabled = config.username is not None and config.password is not None
        self.active_connections: Dict[ConnKey, ConnectionInfo] = {}
        self.connections_lock = asyncio.Lock()
        self.tasks: List[asyncio.Task] = []
        self.tasks_lock = asyncio.Lock()
        self.dead_hosts = DeadHosts()
        self.filtered_servers = FilteredServers()
        self.decoy_name = DecoyName(
            lambda: self._connect(CHECK_HOST, CHECK_HOST, HTTPS_PORT, DIRECT)
        )
        self.decoy_refusals = DeadHosts(
            ttl=600, failures_to_mark=2, network_alive_window=float("inf")
        )

    # ------------------------------------------------------------------ entry

    async def handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """Handle incoming client connection"""

        conn_key: Optional[ConnKey] = None
        replies = http.REPLIES
        try:
            client_ip, client_port = writer.get_extra_info("peername")[:2]
            # Browsers open connections in advance, so the first byte may come at any time
            first = await reader.read(1)
            if not first:
                writer.close()
                return

            http_data = b""
            if first == socks.VERSION:
                replies = socks.REPLIES
                method = b"SOCKS5"
                host, port = await socks.accept(
                    reader, writer, self.config.username, self.config.password
                )
            else:
                http_data = await http.read_request(reader, first)
                method, host, port = http.parse_http_request(http_data)
            self.statistics.update_traffic(0, len(http_data))

            if http_data and not await self._check_proxy_authorization(http_data, writer):
                return

            tunnel = method in (b"CONNECT", b"SOCKS5")
            conn_key = (client_ip, client_port)
            conn_info = ConnectionInfo(client_ip, host.decode(), method.decode(), replies)

            if tunnel:
                await self.blacklist_manager.check_domain(host)

            async with self.connections_lock:
                self.active_connections[conn_key] = conn_info

            conn_info.traffic_out += len(http_data)

            if tunnel:
                await self._handle_https_connection(reader, writer, host, port, conn_key, conn_info)
            else:
                await self._handle_http_connection(reader, writer, http_data, host, port, conn_key)

        except asyncio.CancelledError:
            writer.transport.abort()
            raise
        except Exception:
            await self._handle_connection_error(writer, conn_key, replies)

    async def _check_proxy_authorization(
        self, http_data: bytes, writer: asyncio.StreamWriter
    ) -> bool:
        """Check proxy authorization, answer 407 and close on failure"""

        if not self.auth_enabled:
            return True

        if http.check_basic_auth(http_data, self.config.username, self.config.password):
            return True

        writer.write(http.PROXY_AUTH_REQUIRED)
        await writer.drain()
        writer.close()
        await writer.wait_closed()
        return False

    # ------------------------------------------------------------- upstream

    def _may_skip(self, domain: str) -> bool:
        """True for video servers: the player switches to another one when refused"""

        return (
            self.config.retries
            and self.config.skip_dead_hosts
            and domain.endswith(VIDEO_SERVER_SUFFIX)
        )

    def _uses_small_window(self, domain: str, port: int, ip: str) -> bool:
        return (
            self.config.small_window
            and is_supported()
            and port == HTTPS_PORT
            and self.blacklist_manager.is_blocked(domain, ip)
        )

    def _uses_decoy(self, domain: str, port: int, ip: str) -> bool:
        if (
            not self.config.decoy
            or port != HTTPS_PORT
            or domain.endswith(VIDEO_SERVER_SUFFIX)
            or (self.config.small_window and ip in self.filtered_servers)
            or self.decoy_refusals.is_dead(subnet(ip))
        ):
            return False
        return is_limited(ip) or self.blacklist_manager.is_blocked(domain, ip)

    def _is_own_address(self, sock: socket.socket) -> bool:
        """True if NoDPI has connected to itself, which would repeat endlessly"""

        ip, port = sock.getpeername()[:2]
        return port == self.config.port and (ip.startswith("127.") or ip == sock.getsockname()[0])

    async def _connect(self, host: str, domain: str, port: int, route: str) -> socket.socket:
        addresses = await self.resolver.resolve(host)

        def setup(sock: socket.socket, ip: str) -> None:
            filtered = route == SMALL_WINDOW or ip in self.filtered_servers
            if filtered and self._uses_small_window(domain, port, ip):
                shrink_window(sock)

        async def connect(candidates: List[Address]) -> socket.socket:
            sock = await asyncio.wait_for(
                connect_any(candidates, port, self.out_host, setup=setup), CONNECT_TIMEOUT
            )
            if self._is_own_address(sock):
                sock.close()
                raise http.BadRequestError("request to the address of the proxy itself")
            return sock

        try:
            return await connect(addresses)
        except (OSError, asyncio.TimeoutError) as e:
            spare = await self.resolver.resolve_spare(host, addresses)
            if not spare and not isinstance(e, asyncio.TimeoutError):
                raise
        sock = await connect(spare or addresses)
        if spare:
            self.resolver.remember(host, spare)
        return sock

    async def _open_upstream(
        self, host: bytes, domain: str, port: int, route: str = DECOY
    ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        sock = await self._connect(host.decode(), domain, port, route)
        ip = sock.getpeername()[0]
        if route == DECOY and self._uses_decoy(domain, port, ip):
            for next_route in (DECOY, DIRECT):
                try:
                    sock = await reopen_behind_decoy(sock, self.decoy_name.current)
                    self.decoy_refusals.record_success(subnet(ip))
                    break
                except (OSError, asyncio.TimeoutError):
                    sock = await self._connect(host.decode(), domain, port, next_route)
            else:
                self.decoy_refusals.record_failure(subnet(ip))
        try:
            return await asyncio.open_connection(sock=sock)
        except BaseException:
            sock.close()
            raise

    async def _handle_https_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        host: bytes,
        port: int,
        conn_key: ConnKey,
        conn_info: ConnectionInfo,
    ) -> None:
        """Handle a request for a tunnel: HTTP CONNECT or SOCKS5"""

        if self._may_skip(conn_info.dst_domain) and self.dead_hosts.is_dead(conn_info.dst_domain):
            writer.write(conn_info.replies.unavailable)
            await writer.drain()
            self.statistics.update_traffic(len(conn_info.replies.unavailable), 0)
            await self._close_unpiped(writer, None, conn_key)
            return

        remote_writer: Optional[asyncio.StreamWriter] = None
        if is_ip(host.decode()) and port == HTTPS_PORT:
            await self._confirm_tunnel(writer, conn_info)
            hello = await self._read_client_hello(reader)
            if hello:
                conn_info.dst_domain = extract_sni(hello) or conn_info.dst_domain
                await self.blacklist_manager.check_domain(conn_info.dst_domain.encode())
                remote_reader, remote_writer = await self._open_upstream(
                    host, conn_info.dst_domain, port
                )
        else:
            remote_reader, remote_writer = await self._open_upstream(
                host, conn_info.dst_domain, port
            )
            await self._confirm_tunnel(writer, conn_info)
            hello = await self._read_client_hello(reader)
        if not hello:
            await self._close_unpiped(writer, remote_writer, conn_key)
            return

        sent_hello = await self._send_client_hello(remote_writer, hello, conn_info)
        if isinstance(sent_hello, list):
            await self._race_and_pipe(
                reader,
                writer,
                host,
                port,
                conn_key,
                conn_info,
                (remote_reader, remote_writer),
                sent_hello,
            )
            return

        await self._setup_piping(
            reader,
            writer,
            remote_reader,
            remote_writer,
            conn_key,
            first_response_timeout=FIRST_RESPONSE_TIMEOUT if sent_hello else None,
            small_window=self._uses_small_window(
                conn_info.dst_domain, port, remote_writer.get_extra_info("peername")[0]
            ),
        )

    async def _confirm_tunnel(
        self, writer: asyncio.StreamWriter, conn_info: ConnectionInfo
    ) -> None:
        reply = conn_info.replies.established
        conn_info.tunnel_open = True
        writer.write(reply)
        await writer.drain()
        self.statistics.update_traffic(len(reply), 0)
        conn_info.traffic_in += len(reply)

    async def _race_and_pipe(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        host: bytes,
        port: int,
        conn_key: ConnKey,
        conn_info: ConnectionInfo,
        first_connection: Tuple[asyncio.StreamReader, asyncio.StreamWriter],
        parts: List[bytes],
    ) -> None:
        """Race ClientHello attempts and pipe the client to the first one that replies"""

        primary = "disorder" if self.config.disordering else "plain"
        server_ip = first_connection[1].get_extra_info("peername")[0]
        small_window = self._uses_small_window(conn_info.dst_domain, port, server_ip)
        if small_window and server_ip in self.filtered_servers:
            race = SMALL_WINDOW_RACE
        elif self._uses_decoy(conn_info.dst_domain, port, server_ip):
            race = DECOY_RACE
        else:
            race = RACE
        attempts = [
            a._replace(method=primary) if a.method == "primary" else a
            for a in race
            if small_window or a.route != SMALL_WINDOW
        ]

        def on_sent(n: int) -> None:
            self.statistics.update_traffic(0, n)
            conn_info.traffic_out += n

        winner, attempts_made = await race_client_hello(
            first_connection,
            lambda attempt: self._open_upstream(host, conn_info.dst_domain, port, attempt.route),
            parts,
            attempts,
            FIRST_RESPONSE_TIMEOUT,
            on_sent,
        )

        if winner is None:
            self.filtered_servers.forget(server_ip)
            self.logger.log_error(
                f"{conn_info.dst_domain} : no response from server after ClientHello, "
                f"{attempts_made} attempts in {FIRST_RESPONSE_TIMEOUT} s"
            )
            self.statistics.increment_error_connections()
            if self._may_skip(conn_info.dst_domain) and self.dead_hosts.record_failure(
                conn_info.dst_domain
            ):
                self.logger.log_error(
                    f"{conn_info.dst_domain} : no response "
                    f"{self.dead_hosts.failures_to_mark} times in a row, "
                    f"refusing connections to it for {self.dead_hosts.ttl} s"
                )
            await self._close_unpiped(writer, first_connection[1], conn_key)
            return

        self.dead_hosts.record_success(conn_info.dst_domain)

        remote_reader, remote_writer, first, attempt = winner
        remote_ip = remote_writer.get_extra_info("peername")[0]
        if attempt.route == SMALL_WINDOW and not is_limited(remote_ip):
            self.filtered_servers.learn(remote_ip)
        writer.write(first)
        await writer.drain()
        self.statistics.update_traffic(len(first), 0)
        conn_info.traffic_in += len(first)

        await self._setup_piping(reader, writer, remote_reader, remote_writer, conn_key)

    async def _close_unpiped(
        self,
        client_writer: asyncio.StreamWriter,
        remote_writer: Optional[asyncio.StreamWriter],
        conn_key: ConnKey,
    ) -> None:
        """Close both sides of a connection that never reached piping"""

        for w in (remote_writer, client_writer):
            if w is None:
                continue
            try:
                w.close()
                await w.wait_closed()
            except BaseException:
                pass

        async with self.connections_lock:
            conn_info = self.active_connections.pop(conn_key, None)
            if conn_info:
                self.logger.log_access(conn_info.access_log_line())

    async def _handle_http_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        http_data: bytes,
        host: bytes,
        port: int,
        conn_key: ConnKey,
    ) -> None:
        """Handle plain HTTP request"""

        remote_reader, remote_writer = await self._open_upstream(host, host.decode(), port)

        remote_writer.write(http.prepare_request(http_data))
        await remote_writer.drain()

        self.statistics.increment_total_connections()
        self.statistics.increment_allowed_connections()

        await self._setup_piping(reader, writer, remote_reader, remote_writer, conn_key)

    # ---------------------------------------------------------- ClientHello

    async def _read_client_hello(self, reader: asyncio.StreamReader) -> Optional[bytes]:
        """First TLS record, or only the first bytes of another protocol; None on failure"""

        try:
            head = await asyncio.wait_for(
                reader.readexactly(TLS_RECORD_HEADER_LEN), CLIENT_HELLO_TIMEOUT
            )
            if head[0] != TLS_HANDSHAKE:
                return head
            record_len = int.from_bytes(head[3:5], "big")
            return head + await asyncio.wait_for(
                reader.readexactly(record_len), CLIENT_HELLO_TIMEOUT
            )
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            return None

    async def _send_client_hello(
        self, writer: asyncio.StreamWriter, hello: bytes, conn_info: ConnectionInfo
    ) -> Union[bool, List[bytes]]:
        """Forward the ClientHello; True if sent, False if it is not TLS, parts to race"""

        if hello[0] != TLS_HANDSHAKE:
            writer.write(hello)
            await writer.drain()
            self.statistics.update_traffic(0, len(hello))
            conn_info.traffic_out += len(hello)
            return False

        self.statistics.increment_total_connections()

        server_ip = writer.get_extra_info("peername")[0]
        if not self.blacklist_manager.is_blocked(conn_info.dst_domain, server_ip):
            self.statistics.increment_allowed_connections()
            writer.write(hello)
            await writer.drain()

            self.statistics.update_traffic(0, len(hello))
            conn_info.traffic_out += len(hello)
            return True

        self.statistics.increment_blocked_connections()

        parts = fragment_client_hello(hello[:TLS_RECORD_HEADER_LEN], hello[TLS_RECORD_HEADER_LEN:])
        if self.config.retries:
            return parts

        await send_fragments(writer, parts, self.config.disordering)

        sent = sum(len(p) for p in parts)
        self.statistics.update_traffic(0, sent)
        conn_info.traffic_out += sent
        return True

    # --------------------------------------------------------------- piping

    async def _setup_piping(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        remote_reader: asyncio.StreamReader,
        remote_writer: asyncio.StreamWriter,
        conn_key: ConnKey,
        first_response_timeout: Optional[float] = None,
        small_window: bool = False,
    ) -> None:
        """Setup bidirectional piping between client and remote"""

        async with self.tasks_lock:
            self.tasks.extend(
                [
                    asyncio.create_task(
                        self._pipe_data(client_reader, remote_writer, "out", conn_key)
                    ),
                    asyncio.create_task(
                        self._pipe_data(
                            remote_reader,
                            client_writer,
                            "in",
                            conn_key,
                            first_read_timeout=first_response_timeout,
                            small_window_writer=remote_writer if small_window else None,
                        )
                    ),
                ]
            )

    async def _pipe_data(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        direction: str,
        conn_key: ConnKey,
        first_read_timeout: Optional[float] = None,
        small_window_writer: Optional[asyncio.StreamWriter] = None,
    ) -> None:
        """Pipe data between reader and writer, optionally limiting the first read"""

        try:
            while not reader.at_eof() and not writer.is_closing():
                if first_read_timeout is not None:
                    try:
                        data = await asyncio.wait_for(reader.read(READ_CHUNK), first_read_timeout)
                    except asyncio.TimeoutError:
                        self.logger.log_error(
                            f"{self._conn_label(conn_key)} : no response from server "
                            f"after ClientHello in {first_read_timeout} s"
                        )
                        self.statistics.increment_error_connections()
                        break
                    first_read_timeout = None
                else:
                    data = await reader.read(READ_CHUNK)
                if not data:
                    break
                if small_window_writer is not None:
                    restore_window(small_window_writer.get_extra_info("socket"))
                    small_window_writer = None

                if direction == "out":
                    self.statistics.update_traffic(0, len(data))
                else:
                    self.statistics.update_traffic(len(data), 0)

                async with self.connections_lock:
                    conn_info = self.active_connections.get(conn_key)
                    if conn_info:
                        if direction == "out":
                            conn_info.traffic_out += len(data)
                        else:
                            conn_info.traffic_in += len(data)

                writer.write(data)
                await writer.drain()
        except asyncio.CancelledError:
            pass
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError) as e:
            conn_info = self.active_connections.get(conn_key)
            received = f", {format_size(conn_info.traffic_in)} received" if conn_info else ""
            self.logger.log_error(
                f"{self._conn_label(conn_key)} : connection reset ({type(e).__name__}){received}"
            )
            self.statistics.increment_error_connections()
        except Exception:
            self.logger.log_error(f"{self._conn_label(conn_key)} : {traceback.format_exc()}")
            self.statistics.increment_error_connections()
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except BaseException:  # also swallow CancelledError while closing
                pass

            async with self.connections_lock:
                conn_info = self.active_connections.pop(conn_key, None)
                if conn_info:
                    self.logger.log_access(conn_info.access_log_line())

    def _conn_label(self, conn_key: ConnKey) -> str:
        """Domain of an active connection for log lines, or the client address"""

        conn_info = self.active_connections.get(conn_key)
        if conn_info:
            return conn_info.dst_domain
        return f"{conn_key[0]}:{conn_key[1]}"

    async def _handle_connection_error(
        self, writer: asyncio.StreamWriter, conn_key: Optional[ConnKey], replies: http.Replies
    ) -> None:
        """Answer with an error unless the tunnel is open, count it and close the connection"""

        label = self._conn_label(conn_key) if conn_key else "unknown"
        error = sys.exc_info()[1]
        reply = getattr(error, "reply", None) or replies.failed
        conn_info = self.active_connections.get(conn_key) if conn_key else None
        if conn_info and conn_info.tunnel_open:
            reply = b""
        try:
            writer.write(reply)
            await writer.drain()
            self.statistics.update_traffic(len(reply), 0)
        except Exception:
            pass
        finally:
            if conn_key:
                async with self.connections_lock:
                    self.active_connections.pop(conn_key, None)

            self.statistics.increment_total_connections()
            self.statistics.increment_error_connections()
            if isinstance(error, (asyncio.TimeoutError, TimeoutError)):
                self.logger.log_error(f"{label} : connection to server timed out")
            elif isinstance(error, http.BadRequestError):
                self.logger.log_error(f"{label} : {error}")
            elif isinstance(error, OSError):
                self.logger.log_error(f"{label} : {type(error).__name__}: {error}")
            else:
                self.logger.log_error(f"{label} : {traceback.format_exc()}")

            try:
                writer.close()
                await writer.wait_closed()
            except BaseException:  # also swallow CancelledError while closing
                pass

    async def cleanup_tasks(self) -> None:
        """Periodically drop finished piping tasks"""

        while True:
            await asyncio.sleep(60)
            async with self.tasks_lock:
                self.tasks = [t for t in self.tasks if not t.done()]
