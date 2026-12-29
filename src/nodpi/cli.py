"""Command line arguments"""

import argparse
import os
import sys
from typing import List, Optional

from nodpi.config import ProxyConfig

BLACKLIST_MODES = {"blacklist", "no_blacklist", "autoblacklist"}
PATH_OPTIONS = {"blacklist", "log_access", "log_error"}


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser"""

    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1", help="Proxy host")
    parser.add_argument("--port", type=int, default=8881, help="Proxy port")
    parser.add_argument("--out-host", help="Outgoing proxy host")

    blacklist_group = parser.add_mutually_exclusive_group()
    blacklist_group.add_argument(
        "--blacklist", default="blacklist.txt", help="Path to blacklist file"
    )
    blacklist_group.add_argument(
        "--no-blacklist",
        action="store_true",
        help="Use fragmentation for all domains",
    )
    blacklist_group.add_argument(
        "--autoblacklist",
        action="store_true",
        help="Automatic detection of blocked domains",
    )

    parser.add_argument(
        "--no-disorder",
        dest="disordering",
        action="store_false",
        help="Disable disordering",
    )
    parser.add_argument(
        "--no-retry",
        dest="retries",
        action="store_false",
        help="Do not retry the ClientHello over new connections when the server is silent",
    )
    parser.add_argument(
        "--no-small-window",
        dest="small_window",
        action="store_false",
        help="Do not use a tiny TCP window for Google video servers",
    )
    parser.add_argument(
        "--no-decoy",
        dest="decoy",
        action="store_false",
        help="Do not open decoy connections to servers whose traffic DPI freezes",
    )
    parser.add_argument(
        "--no-skip-dead-hosts",
        dest="skip_dead_hosts",
        action="store_false",
        help="Do not refuse connections to video servers that failed several times in a row",
    )
    parser.add_argument(
        "--no-doh",
        dest="doh",
        action="store_false",
        help="Resolve names with the system DNS instead of DNS over HTTPS",
    )
    parser.add_argument(
        "--doh-server",
        dest="doh_servers",
        action="append",
        default=[],
        metavar="URL",
        help=(
            "Own DoH resolver tried first, must support HTTP/1.1, "
            "e.g. https://94.140.14.14/dns-query (can be repeated)"
        ),
    )
    parser.add_argument(
        "--domain-matching",
        default="strict",
        choices=["loose", "strict"],
        help="Domain matching mode (strict by default)",
    )

    parser.add_argument("--auth-username", required=False, help="Username for proxy authentication")
    parser.add_argument("--auth-password", required=False, help="Password for proxy authentication")

    parser.add_argument("--log-access", required=False, help="Path to the access control log")
    parser.add_argument("--log-error", required=False, help="Path to log file for errors")
    parser.add_argument("-q", "--quiet", action="store_true", help="Remove UI output")
    parser.add_argument(
        "--start-in-tray",
        action="store_true",
        help="Start minimized to tray (Windows only)",
    )

    autostart_group = parser.add_mutually_exclusive_group()
    autostart_group.add_argument(
        "--install",
        action="store_true",
        help="Add proxy to Windows/Linux autostart (only for executable version)",
    )
    autostart_group.add_argument(
        "--uninstall",
        action="store_true",
        help="Remove proxy from Windows/Linux autostart (only for executable version)",
    )

    return parser


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    """Parse command line arguments"""

    parser = build_parser()
    args = parser.parse_args(argv)
    if (args.auth_username is None) != (args.auth_password is None):
        parser.error("--auth-username and --auth-password must be used together")
    return args


def autostart_arguments(argv: Optional[List[str]] = None) -> List[str]:
    """Options given next to --install, with file paths that work from any directory"""

    parser = build_parser()
    actions = parser._actions  # pylint: disable=protected-access
    for action in actions:
        action.default = argparse.SUPPRESS
    given = vars(parser.parse_args(argv))

    if not BLACKLIST_MODES & given.keys():
        given["blacklist"] = os.path.join(os.path.dirname(sys.executable), "blacklist.txt")

    arguments = []
    for action in actions:
        if action.dest not in given or action.dest in ("install", "uninstall"):
            continue

        option = action.option_strings[-1]
        value = given[action.dest]
        if action.nargs == 0:
            arguments.append(option)
        elif action.dest in PATH_OPTIONS:
            arguments += [option, os.path.abspath(value)]
        else:
            values = value if isinstance(value, list) else [value]
            arguments += [f"{option}={item}" for item in values]

    return arguments


def config_from_args(args: argparse.Namespace) -> ProxyConfig:
    """Build ProxyConfig from parsed arguments"""

    config = ProxyConfig()
    config.host = args.host
    config.port = args.port
    config.out_host = args.out_host
    config.username = args.auth_username
    config.password = args.auth_password
    config.blacklist_file = args.blacklist
    config.disordering = args.disordering
    config.retries = args.retries
    config.small_window = args.small_window
    config.decoy = args.decoy
    config.skip_dead_hosts = args.skip_dead_hosts
    config.doh = args.doh
    config.doh_servers = args.doh_servers
    config.domain_matching = args.domain_matching
    config.log_access_file = args.log_access
    config.log_error_file = args.log_error
    config.no_blacklist = args.no_blacklist
    config.auto_blacklist = args.autoblacklist
    config.quiet = args.quiet
    config.start_in_tray = args.start_in_tray
    return config
