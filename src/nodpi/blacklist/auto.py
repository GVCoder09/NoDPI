"""Blacklist that detects blocked domains automatically"""

import asyncio
import os
import ssl
from typing import Dict, List

from nodpi.blacklist.file import FileBlacklistManager
from nodpi.config import ProxyConfig
from nodpi.dns import Resolver
from nodpi.net import connect_any, is_ip

CHECK_TIMEOUT = 4
HTTPS_PORT = 443


class AutoBlacklistManager(FileBlacklistManager):
    """Blacklist manager that automatically detects blocked domains and adds them to the file"""

    def __init__(self, config: ProxyConfig, resolver: Resolver):

        super().__init__(config)
        self.out_host = config.out_host
        self.resolver = resolver
        self.whitelist: List[str] = []
        self._checks: Dict[str, asyncio.Future] = {}
        self._ssl = ssl.create_default_context()
        self._ssl.check_hostname = False
        self._ssl.verify_mode = ssl.CERT_NONE

    def load_blacklist(self) -> None:
        """Load domains saved earlier, if there are any"""

        if os.path.exists(self.blacklist_file):
            super().load_blacklist()

    def _save(self, name: str) -> None:
        self.blocked.append(name.replace("www.", ""))
        with open(self.blacklist_file, "a+b") as f:
            if f.tell():
                f.seek(-1, os.SEEK_END)
                if f.read() != b"\n":
                    f.write(b"\n")
            f.write(name.encode() + b"\n")

    async def check_domain(self, domain: bytes) -> None:
        """Mark the domain as blocked if TCP connects but the TLS handshake times out"""

        name = domain.decode().lower()
        # The name of the site becomes known later, from the ClientHello
        if is_ip(name):
            return
        if name in self.whitelist or self._is_domain_blocked(name):
            return

        check = self._checks.get(name)
        if check is None:
            check = asyncio.ensure_future(self._check(name))
            self._checks[name] = check
            check.add_done_callback(lambda _: self._checks.pop(name, None))
        await asyncio.shield(check)

    async def _check(self, name: str) -> None:
        try:
            addresses = await self.resolver.resolve(name)
            sock = await asyncio.wait_for(
                connect_any(addresses, HTTPS_PORT, self.out_host), CHECK_TIMEOUT
            )
        except Exception:
            return

        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(sock=sock, ssl=self._ssl, server_hostname=name),
                CHECK_TIMEOUT,
            )
        except asyncio.TimeoutError:
            sock.close()
            self._save(name)
            return
        except Exception:
            sock.close()
            return

        self.whitelist.append(name)
        writer.close()

    def describe(self) -> List[str]:
        return ["Auto-blacklist is enabled"]
