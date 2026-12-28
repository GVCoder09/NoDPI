"""Racing several upstream connections for the first server reply to a ClientHello"""

import asyncio
from typing import Awaitable, Callable, List, NamedTuple, Optional, Sequence, Tuple

from nodpi.proxy.desync import send_with
from nodpi.proxy.small_window import restore_window
from nodpi.proxy.tls import TLS_ALERT

Connection = Tuple[asyncio.StreamReader, asyncio.StreamWriter]

READ_CHUNK = 65536

DIRECT = "direct"
DECOY = "decoy"
SMALL_WINDOW = "small window"


class Attempt(NamedTuple):
    """One ClientHello attempt

    ``start`` is in seconds since the start of the race, ``method`` tells how to send the
    ClientHello, ``route`` tells how to open the connection.
    """

    start: float
    method: str
    route: str = DIRECT


Winner = Tuple[asyncio.StreamReader, asyncio.StreamWriter, bytes, Attempt]


async def _close(writer: asyncio.StreamWriter) -> None:
    try:
        writer.close()
        await writer.wait_closed()
    except BaseException:
        pass


async def _attempt(
    connect: Callable[[Attempt], Awaitable[Connection]],
    parts: List[bytes],
    attempt: Attempt,
    on_sent: Callable[[int], None],
) -> Winner:
    reader, writer = await connect(attempt)
    try:
        await send_with(writer, parts, attempt.method)
        on_sent(sum(len(p) for p in parts))
        first = await reader.read(READ_CHUNK)
        if not first:
            raise ConnectionError("closed by server")
        # Some routes, e.g. a VPN, pass the urgent byte as data and break the ClientHello
        if attempt.method == "oob" and first[0] == TLS_ALERT:
            raise ConnectionError("OOB is not supported on this route")
        restore_window(writer.get_extra_info("socket"))
        return reader, writer, first, attempt
    except BaseException:
        await _close(writer)
        raise


def _succeeded(task: asyncio.Task) -> bool:
    return task.done() and not task.cancelled() and task.exception() is None


async def _first_success(tasks: List[asyncio.Task], timeout: float) -> Optional[Winner]:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + max(timeout, 0)
    for t in tasks:
        if _succeeded(t):
            return t.result()
    pending = {t for t in tasks if not t.done()}
    while pending:
        left = deadline - loop.time()
        if left <= 0:
            return None
        done, pending = await asyncio.wait(
            pending, timeout=left, return_when=asyncio.FIRST_COMPLETED
        )
        for t in done:
            if _succeeded(t):
                return t.result()
    return None


async def race_client_hello(
    first_connection: Connection,
    connect: Callable[[Attempt], Awaitable[Connection]],
    parts: List[bytes],
    attempts: Sequence[Attempt],
    timeout: float,
    on_sent: Callable[[int], None],
) -> Tuple[Optional[Winner], int]:
    """Start attempts one by one; return the first replying one and attempts count"""

    loop = asyncio.get_running_loop()
    start = loop.time()
    tasks: List[asyncio.Task] = []
    winner: Optional[Winner] = None

    async def reuse_first(_: Attempt) -> Connection:
        return first_connection

    try:
        for attempt in attempts:
            if attempt.start >= timeout:
                break
            if tasks:
                winner = await _first_success(tasks, start + attempt.start - loop.time())
                if winner:
                    return winner, len(tasks)
            tasks.append(
                asyncio.ensure_future(
                    _attempt(connect if tasks else reuse_first, parts, attempt, on_sent)
                )
            )

        winner = await _first_success(tasks, start + timeout - loop.time())
        return winner, len(tasks)
    finally:
        for t in tasks:
            if not t.done():
                t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        for t in tasks:
            if _succeeded(t) and t.result() is not winner:
                await _close(t.result()[1])
        if winner is None or winner[1] is not first_connection[1]:
            await _close(first_connection[1])
