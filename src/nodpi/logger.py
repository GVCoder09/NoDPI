"""Access/error file logging and console output"""

import logging
import sys
from typing import Optional

from nodpi.interfaces import ILogger


class ProxyLogger(ILogger):
    """Logger implementation for proxy server"""

    def __init__(
        self,
        log_access_file: Optional[str],
        log_error_file: Optional[str],
        quiet: bool = False,
    ):

        self.quiet = quiet
        self.logger = logging.getLogger("nodpi")
        self.setup_logging(log_access_file, log_error_file)

    def setup_logging(self, log_access_file: Optional[str], log_error_file: Optional[str]) -> None:
        """Setup logging configuration"""

        if log_error_file:
            error_handler = logging.FileHandler(log_error_file, encoding="utf-8")
            error_handler.setFormatter(
                logging.Formatter("[%(asctime)s][%(levelname)s]: %(message)s", "%Y-%m-%d %H:%M:%S")
            )
            error_handler.setLevel(logging.ERROR)
            error_handler.addFilter(lambda record: record.levelno == logging.ERROR)
        else:
            error_handler = logging.NullHandler()

        if log_access_file:
            access_handler = logging.FileHandler(log_access_file, encoding="utf-8")
            access_handler.setFormatter(logging.Formatter("%(message)s"))
            access_handler.setLevel(logging.INFO)
            access_handler.addFilter(lambda record: record.levelno == logging.INFO)
        else:
            access_handler = logging.NullHandler()

        self.logger.propagate = False
        self.logger.handlers = []
        self.logger.setLevel(logging.INFO)
        self.logger.addHandler(error_handler)
        self.logger.addHandler(access_handler)

    def log_access(self, message: str) -> None:
        """Log access message"""
        self.logger.info(message)

    def log_error(self, message: str) -> None:
        """Log error message"""
        self.logger.error(message)

    def info(self, *args, **kwargs) -> None:
        """Print info message if not quiet"""

        if not self.quiet:
            print(*args, **kwargs)

    def error(self, *args, **kwargs) -> None:
        """Print error message if not quiet"""

        if not self.quiet:
            print(*args, **kwargs)

    def fatal(self, message: str) -> None:
        """Print an error to stderr even in quiet mode and write it to the error log"""

        if sys.stderr.isatty():
            print(f"\033[91m[ERROR]: {message}\033[0m", file=sys.stderr)
        else:
            print(f"[ERROR]: {message}", file=sys.stderr)
        self.log_error(message)
