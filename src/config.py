import os
import tempfile

_FALLBACK_ROOT: str | None = None


def _fallback_root() -> str:
    """Return a private per-user directory when the project is not writable.

    A shared ``/tmp/handshakeCracker`` would let another local user pre-create
    the directory and plant an executable that this process later runs. Prefer
    XDG_RUNTIME_DIR, then a uid-suffixed temp path; if a safe directory cannot
    be verified, use a fresh mkdtemp root.
    """
    global _FALLBACK_ROOT
    if _FALLBACK_ROOT:
        return _FALLBACK_ROOT

    xdg_runtime = os.environ.get("XDG_RUNTIME_DIR")
    if xdg_runtime and os.path.isdir(xdg_runtime) and os.access(xdg_runtime, os.W_OK):
        candidate = os.path.join(xdg_runtime, "handshakeCracker")
    else:
        getuid = getattr(os, "getuid", None)
        suffix = f"-{getuid()}" if getuid else ""
        candidate = os.path.join(
            tempfile.gettempdir(), f"handshakeCracker{suffix}"
        )

    safe = False
    try:
        os.makedirs(candidate, mode=0o700, exist_ok=True)
        if not os.path.islink(candidate):
            st = os.stat(candidate)
            if hasattr(os, "getuid"):
                safe = st.st_uid == os.geteuid() and (st.st_mode & 0o077) == 0
            else:
                safe = True
    except OSError:
        safe = False

    if safe:
        _FALLBACK_ROOT = candidate
    else:
        _FALLBACK_ROOT = tempfile.mkdtemp(prefix="handshakeCracker-")
    return _FALLBACK_ROOT


def _find_writable_dir(preferred: str) -> str:
    if os.path.isabs(preferred):
        base = preferred
    else:
        base = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), preferred
        )

    parent = os.path.dirname(base) or "."
    if os.access(parent, os.W_OK):
        return base

    return os.path.join(_fallback_root(), preferred.lstrip("./\\"))


_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

WORDLIST_URL = "https://raw.githubusercontent.com/Mysteriza/WiFi-Password-Wordlist/main/wifi-wordlist.txt"
# GitHub asks clients to identify themselves. This is also used for release
# downloads; it is a plain header, not an embedded token.
HTTP_USER_AGENT = "handshakeCracker/1.0 (+https://github.com/Mysteriza/handshakeCracker)"
# One HEAD request per run is already cheap; this keeps rapid restarts from
# hammering GitHub while still picking up wordlist changes within six hours.
WORDLIST_CHECK_INTERVAL_SECONDS = 6 * 60 * 60
AIRCRACK_WIN_URL = "https://download.aircrack-ng.org/aircrack-ng-1.7-win.zip"
HANDSHAKES_DIR = os.path.join(_PROJECT_ROOT, "handshakes")
RESULTS_DIR = _find_writable_dir("cracked_results")
WORDLIST_NAME = "wifi-wordlist.txt"
WORDLIST_ETAG_FILE = "wifi-wordlist.txt.etag"
BIN_DIR = _find_writable_dir("bin")

HASHCAT_VERSION = "7.1.2"
HASHCAT_URL = f"https://github.com/hashcat/hashcat/releases/download/v{HASHCAT_VERSION}/hashcat-{HASHCAT_VERSION}.7z"
HCOV_DIR = _find_writable_dir("hc22000_cache")

DEPS_DIR = "dependencies"
AIRCRACK_ZIP_NAME = "aircrack-ng-1.7-win.zip"
HASHCAT_ARCHIVE_NAME = f"hashcat-{HASHCAT_VERSION}.7z"

AIRCRACK_WIN_SHA256 = "767A456BF0675032D37D3C8CAF05E2E5DCB105C218614B2E4E42B51370D05205"
HASHCAT_SHA256 = "80DB0316387794CE9D14ED376DA75B8A7742972485B45DB790F5F8260307FF98"
