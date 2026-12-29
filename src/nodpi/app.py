"""Application wiring: parse arguments, build components, run the server"""

import asyncio
import contextlib
import logging
import os
import signal
import sys

from nodpi import __version__
from nodpi.autostart import manage_autostart
from nodpi.blacklist import create_blacklist_manager
from nodpi.cli import autostart_arguments, config_from_args, parse_args
from nodpi.dns import build_resolver
from nodpi.logger import ProxyLogger
from nodpi.proxy.server import ProxyServer
from nodpi.proxy.window_rule import temporary_rule
from nodpi.statistics import Statistics


def _handle_autostart(install: bool) -> None:
    """--install / --uninstall: only supported for the frozen executable"""

    if not getattr(sys, "frozen", False):
        print("\033[91m[ERROR]: Autostart works only in executable version\033[0m")
        sys.exit(1)

    manage_autostart("install" if install else "uninstall", autostart_arguments())
    sys.exit(0)


def _start_tray(start_hidden: bool) -> None:
    """Windows only: tray icon with minimize-to-tray"""

    from nodpi.ui.tray import WindowsTrayIcon  # pylint: disable=import-outside-toplevel

    tray = WindowsTrayIcon(tooltip=f"NoDPI v{__version__}")
    tray.start()
    if start_hidden:
        tray.hide_to_tray()


async def run() -> None:
    """Run the proxy application"""

    logging.getLogger("asyncio").setLevel(logging.CRITICAL)

    args = parse_args()

    if args.install or args.uninstall:
        _handle_autostart(args.install)

    config = config_from_args(args)

    logger = ProxyLogger(config.log_access_file, config.log_error_file, config.quiet)
    try:
        resolver = build_resolver(config.doh, config.doh_servers, config.out_host, logger.log_error)
    except ValueError as e:
        logger.fatal(str(e))
        sys.exit(1)
    blacklist_manager = create_blacklist_manager(config, logger, resolver)
    statistics = Statistics()

    logger.set_error_counter_callback(statistics.increment_error_connections)

    if sys.platform == "win32" and not config.quiet:
        _start_tray(config.start_in_tray)

    proxy = ProxyServer(config, blacklist_manager, statistics, logger, resolver)

    if sys.platform == "linux":
        asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, asyncio.current_task().cancel)

    use_rule = sys.platform == "linux" and config.small_window
    try:
        with temporary_rule() if use_rule else contextlib.nullcontext():
            await proxy.run()
    except asyncio.CancelledError:
        await proxy.shutdown()
        logger.info("\n" * 6 + "\033[92m[INFO]:\033[97m Shutting down proxy...")
        try:
            if sys.platform == "win32":
                os.system("mode con: lines=3000")
            sys.exit(0)
        except asyncio.CancelledError:
            pass


def _configure_console() -> None:
    """Make console output safe: UTF-8 where possible, never crash on encoding"""

    for stream in (sys.stdout, sys.stderr):
        # AttributeError/ValueError: not a regular text stream (e.g. a GUI wrapper)
        with contextlib.suppress(AttributeError, ValueError):
            stream.reconfigure(encoding="utf-8", errors="replace")


def main() -> None:
    """Console entry point"""

    if sys.platform == "win32":
        os.system("")  # enable ANSI escape sequences in the Windows console
        _configure_console()

    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(run())
