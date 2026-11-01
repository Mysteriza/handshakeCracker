# ruff: noqa: E402
import logging
import os
import re
import sys
import tempfile
from datetime import datetime

from rich.console import Console
from rich.markup import escape


def _enable_vt():
    try:
        if sys.platform == "win32":
            import ctypes

            kernel32 = ctypes.windll.kernel32
            STD_OUTPUT_HANDLE = -11
            ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
            hStdout = kernel32.GetStdHandle(STD_OUTPUT_HANDLE)
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(hStdout, ctypes.byref(mode)):
                mode.value |= ENABLE_VIRTUAL_TERMINAL_PROCESSING
                kernel32.SetConsoleMode(hStdout, mode.value)
                return True
    except Exception:
        pass
    return False


_enable_vt()

# NOTE: colorama is intentionally NOT used. On Windows it wraps sys.stdout and
# only translates SGR colour codes — Rich's Live/Progress cursor sequences
# (ESC[1A, ESC[2K) pass through unconverted and Rich's chunked writes get split,
# which is what produced literal '←[2K' / '←[31m' garbage in the terminal.
# _enable_vt() plus Rich's own VT detection is sufficient on Win10+.

console = Console(highlight=False)

# C0/C1 control characters, including ESC. Capture files and wordlists can
# carry arbitrary bytes (an SSID is only bounded by 32 bytes of length), so
# anything printed from them must not reach the terminal verbatim.
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def safe_text(value: object) -> str:
    """Make an untrusted value safe to print.

    Escapes Rich markup so a capture or wordlist value cannot inject tags
    (an SSID of ``[/]`` used to raise MarkupError and kill the whole run) and
    drops control characters so it cannot inject terminal escape sequences.
    """
    return escape(_CONTROL_CHARS.sub("", str(value)))

_logger = logging.getLogger("handshakeCracker")
_logger.setLevel(logging.DEBUG)


def _get_log_dir() -> str:
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    base = os.path.join(project_root, "logs")
    try:
        os.makedirs(base, exist_ok=True)
        if os.access(base, os.W_OK):
            return base
    except (OSError, PermissionError):
        pass
    temp_dir = os.path.join(tempfile.gettempdir(), "handshakeCracker_logs")
    os.makedirs(temp_dir, exist_ok=True)
    return temp_dir


def _cleanup_old_logs(log_dir: str, max_logs: int = 10):
    """Keep only the latest `max_logs` debug_log files in `log_dir`."""
    try:
        import glob

        logs = glob.glob(os.path.join(log_dir, "debug_log_*.txt"))
        logs.sort(key=os.path.getmtime, reverse=True)
        # Delete logs that exceed the maximum minus one (since we are about to create a new one)
        for old_log in logs[max_logs - 1 :]:
            try:
                os.remove(old_log)
            except OSError:
                pass
    except Exception:
        pass


_log_dir = _get_log_dir()
_cleanup_old_logs(_log_dir, max_logs=3)
_log_file = os.path.join(
    _log_dir, f"debug_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
)

_handler = logging.FileHandler(_log_file, encoding="utf-8")
_formatter = logging.Formatter(
    "[%(asctime)s] %(levelname)s: %(message)s", "%Y-%m-%d %H:%M:%S"
)
_handler.setFormatter(_formatter)
_logger.addHandler(_handler)


def colored_log(level: str, message: str):
    markers = {"info": " *", "success": " +", "warning": " !", "error": " -"}
    prefix = markers.get(level, "  ")
    console.print(f"{prefix} {message}")

    # Also write to debug log
    if level == "error":
        _logger.error(message)
    elif level == "warning":
        _logger.warning(message)
    else:
        _logger.info(message)


def log_debug(message: str, data=None):
    if data is not None:
        _logger.debug(f"{message} - {data}")
    else:
        _logger.debug(message)


def log_error(message: str, error: Exception | None = None):
    if error:
        _logger.error(f"{message} - Exception: {type(error).__name__}: {error}")
        colored_log("error", f"An error occurred. Details logged to {_log_file}")
    else:
        _logger.error(message)
