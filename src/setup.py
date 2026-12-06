import os
import platform
import subprocess
import threading
import time
import urllib.error
import urllib.request

from rich.panel import Panel
from rich.text import Text

from src.bootstrap import pip_install_requirements
from src.config import (
    AIRCRACK_WIN_SHA256,
    AIRCRACK_WIN_URL,
    AIRCRACK_ZIP_NAME,
    BIN_DIR,
    DEPS_DIR,
    HANDSHAKES_DIR,
    HCOV_DIR,
    HTTP_USER_AGENT,
    RESULTS_DIR,
    WORDLIST_CHECK_INTERVAL_SECONDS,
    WORDLIST_ETAG_FILE,
    WORDLIST_NAME,
    WORDLIST_URL,
)
from src.console import colored_log, console, log_debug, log_error
from src.io import download_and_extract_zip, download_wordlist, extract_local_zip
from src.utils import (
    find_7z,
    is_windows,
)
from src.utils import (
    find_exe_in_path as _find_exe_in_path,
)

_aircrack_path_cache = None

# aircrack-ng, 7-Zip, and OpenCL setup can run in parallel; package managers
# such as dnf take an exclusive lock, so installs must be serialized.
_package_install_lock = threading.Lock()

# Linux package managers and their non-interactive install command. The first
# one present wins, so a Fedora host (dnf) no longer falls through to the
# "unsupported package manager" branch meant for exotic distros.
_PACKAGE_MANAGERS: tuple[tuple[str, list[str]], ...] = (
    ("dnf", ["dnf", "install", "-y"]),
    ("apt-get", ["apt-get", "install", "-y"]),
    ("pacman", ["pacman", "-S", "--noconfirm"]),
    ("zypper", ["zypper", "install", "-y"]),
    ("apk", ["apk", "add"]),
)

_SEVEN_ZIP_PACKAGES = {
    "dnf": ["7zip", "p7zip"],
    "apt-get": ["p7zip-full"],
    "pacman": ["p7zip"],
    "zypper": ["p7zip"],
    "apk": ["p7zip"],
}

_OPENCL_PACKAGES = {
    "dnf": ["mesa-libOpenCL", "pocl"],
    "apt-get": ["mesa-opencl-icd", "pocl-opencl-icd"],
    "pacman": ["opencl-mesa", "pocl"],
    "zypper": ["Mesa-libOpenCL", "pocl"],
    "apk": ["mesa-opencl", "pocl"],
}


def _detect_package_manager() -> tuple[str, list[str]] | None:
    if platform.system() != "Linux":
        return None
    for name, command in _PACKAGE_MANAGERS:
        if _find_exe_in_path(name):
            return name, command
    return None


def _install_packages(packages: list[str], label: str, timeout: int = 300) -> bool:
    manager = _detect_package_manager()
    if not manager:
        colored_log(
            "error",
            f"No supported package manager found. Install {label} manually.",
        )
        return False
    name, base_cmd = manager
    cmd = [*base_cmd, *packages]
    if os.geteuid() != 0 and _find_exe_in_path("sudo"):
        cmd.insert(0, "sudo")
    colored_log("info", f"Installing {label}: {' '.join(cmd)}")
    try:
        with _package_install_lock:
            result = subprocess.run(
                cmd, check=True, capture_output=True, text=True, timeout=timeout
            )
        log_debug(f"_install_packages: {name} exit code={result.returncode}")
        return True
    except subprocess.TimeoutExpired:
        colored_log(
            "error",
            f"Installation needs a sudo password. Run it manually: {' '.join(cmd)}",
        )
        return False
    except (subprocess.CalledProcessError, FileNotFoundError) as e:
        stderr = getattr(e, "stderr", "") or ""
        log_debug(f"_install_packages: {name} failed", stderr[:500])
        colored_log(
            "warning",
            f"Could not install {label} automatically. Run manually: {' '.join(cmd)}",
        )
        return False


def _install_first_available(
    candidates: list[str], label: str
) -> bool:
    for package in candidates:
        if _install_packages([package], f"{label} ({package})"):
            return True
    return False


def _find_aircrack_anywhere() -> str | None:
    global _aircrack_path_cache
    if _aircrack_path_cache:
        return _aircrack_path_cache

    system = platform.system()
    exe = "aircrack-ng.exe" if system == "Windows" else "aircrack-ng"
    found = _find_exe_in_path(exe)
    if found:
        _aircrack_path_cache = found
        return found

    root = os.path.dirname(os.path.abspath(__file__))
    local_paths = [
        os.path.join(root, "..", exe),
        os.path.join(root, "..", BIN_DIR, exe),
    ]

    if system == "Windows":
        local_paths += [
            os.path.join(
                os.environ.get("PROGRAMFILES", "C:\\Program Files"),
                "aircrack-ng",
                "bin",
                exe,
            ),
            os.path.join(
                os.environ.get("PROGRAMFILES(X86)", "C:\\Program Files (x86)"),
                "aircrack-ng",
                "bin",
                exe,
            ),
            os.path.join(os.environ.get("LOCALAPPDATA", ""), "aircrack-ng", "bin", exe),
        ]

    for p in local_paths:
        resolved = os.path.abspath(p)
        if os.path.isfile(resolved):
            _aircrack_path_cache = resolved
            return resolved
    return None


def _add_parent_to_path(found_path: str):
    parent = os.path.dirname(os.path.abspath(found_path))
    if parent not in os.environ.get("PATH", ""):
        os.environ["PATH"] = parent + os.pathsep + os.environ.get("PATH", "")


def ensure_aircrack() -> bool:
    try:
        found = _find_aircrack_anywhere()
        if found:
            _add_parent_to_path(found)
            return True

        system = platform.system()
        if system == "Windows":
            root = os.path.dirname(os.path.abspath(__file__))
            bin_path = os.path.abspath(os.path.join(root, "..", BIN_DIR))

            local_zip = os.path.abspath(
                os.path.join(root, "..", DEPS_DIR, AIRCRACK_ZIP_NAME)
            )
            if os.path.isfile(local_zip):
                colored_log("info", "Found local aircrack-ng ZIP.")
                if extract_local_zip(local_zip, bin_path, "aircrack-ng-1.7-win/bin"):
                    found = _find_aircrack_anywhere()
                    if found:
                        _add_parent_to_path(found)
                        return True
                colored_log("warning", "Local ZIP extraction failed — trying download.")

            if download_and_extract_zip(
                AIRCRACK_WIN_URL,
                bin_path,
                "aircrack-ng-1.7-win/bin",
                AIRCRACK_WIN_SHA256,
            ):
                found = _find_aircrack_anywhere()
                if found:
                    _add_parent_to_path(found)
                    return True
            colored_log("error", "Could not download aircrack-ng.")
            return False

        elif system == "Linux":
            if _install_first_available(["aircrack-ng"], "aircrack-ng"):
                found = _find_aircrack_anywhere()
                if found:
                    colored_log("success", "aircrack-ng installed.")
                    _add_parent_to_path(found)
                    return True
            colored_log(
                "error",
                "Could not install aircrack-ng automatically. "
                "Install it with your distribution's package manager.",
            )
            return False

        else:
            colored_log(
                "error", f"Unsupported OS: {system}. Install aircrack-ng manually."
            )
            return False

    except Exception as e:
        log_error("Error during aircrack-ng setup", e)
        colored_log("error", "Could not set up aircrack-ng.")
        return False


def show_banner():
    console.print(
        Panel(
            Text("Wi-Fi Handshake Cracker", justify="center"),
            subtitle="Audit your WPA/WPA2 handshakes",
            border_style="blue",
            padding=(1, 4),
        )
    )
    console.print("\n[cyan]Initializing...[/cyan]")


def ensure_directories() -> bool:

    for directory in [RESULTS_DIR, HANDSHAKES_DIR, BIN_DIR, HCOV_DIR]:
        try:
            os.makedirs(directory, exist_ok=True)
        except (OSError, PermissionError):
            if directory == RESULTS_DIR:
                colored_log("error", f"Cannot create results directory: {RESULTS_DIR}")
                return False
            else:
                colored_log("warning", f"Cannot create directory: {directory}")

    try:
        has_cap = any(
            f.lower().endswith((".cap", ".pcap")) for f in os.listdir(HANDSHAKES_DIR)
        )
    except OSError:
        has_cap = False
    if not has_cap:
        colored_log("warning", f"No .cap/.pcap files found in '{HANDSHAKES_DIR}'.")

    return True


def _wordlist_check_due(etag_path: str, now: float | None = None) -> bool:
    """Return True when the last successful check is older than the interval."""
    if not os.path.exists(etag_path):
        return True
    current = time.time() if now is None else now
    try:
        return (current - os.path.getmtime(etag_path)) >= WORDLIST_CHECK_INTERVAL_SECONDS
    except OSError:
        return True


def _mark_wordlist_checked(etag_path: str, etag: str | None) -> None:
    """Persist the ETag (when present) and refresh the check timestamp."""
    try:
        if etag is not None:
            with open(etag_path, "w", encoding="utf-8") as f:
                f.write(etag)
        elif not os.path.exists(etag_path):
            with open(etag_path, "w", encoding="utf-8"):
                pass
        os.utime(etag_path, None)
    except OSError as e:
        log_debug(f"ensure_wordlist: could not update etag file: {e}")


def ensure_wordlist() -> bool:
    wordlist_path = os.path.normpath(
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", WORDLIST_NAME)
    )
    etag_path = os.path.normpath(
        os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "..", WORDLIST_ETAG_FILE
        )
    )

    colored_log("info", "Checking for wordlist updates...")
    if not WORDLIST_URL.startswith("https://"):
        colored_log("error", "Wordlist URL must use HTTPS; skipping update check.")
        return os.path.exists(wordlist_path)

    if os.path.exists(wordlist_path) and not _wordlist_check_due(etag_path):
        colored_log("info", "Wordlist was checked recently; skipping network check.")
        return True

    try:
        req = urllib.request.Request(
            WORDLIST_URL,
            method="HEAD",
            headers={"User-Agent": HTTP_USER_AGENT, "Accept": "text/plain"},
        )
        with urllib.request.urlopen(req, timeout=10) as response:
            final_url = response.geturl()
            if not final_url.startswith("https://"):
                raise ValueError(f"wordlist HEAD redirected to {final_url}")
            remote_etag = response.headers.get("ETag")
            content_length = response.headers.get("Content-Length")

        local_etag = None
        if os.path.exists(etag_path):
            with open(etag_path, encoding="utf-8") as f:
                local_etag = f.read().strip() or None

        local_size = (
            os.path.getsize(wordlist_path) if os.path.exists(wordlist_path) else -1
        )
        remote_size = (
            int(content_length)
            if content_length and content_length.isdigit()
            else None
        )
        etag_matches = remote_etag is not None and local_etag == remote_etag
        size_matches = remote_size is not None and local_size == remote_size

        if os.path.exists(wordlist_path) and (
            etag_matches or (remote_etag is None and size_matches)
        ):
            colored_log("success", "Wordlist is up to date.")
            _mark_wordlist_checked(etag_path, remote_etag)
            return True

        colored_log("info", "New wordlist version found or missing, downloading...")
        if download_wordlist(WORDLIST_URL, wordlist_path):
            _mark_wordlist_checked(etag_path, remote_etag)
            return True
        if os.path.exists(wordlist_path):
            colored_log(
                "info", "Update failed; continuing with the existing local wordlist."
            )
            return True

    except urllib.error.HTTPError as e:
        if e.code in (403, 429):
            # Back off for the normal interval instead of retrying on every
            # restart, which is what turns a rate limit into a hammering loop.
            _mark_wordlist_checked(etag_path, None)
            colored_log(
                "warning",
                "GitHub rate limit reached; skipping the wordlist update for now.",
            )
        else:
            colored_log(
                "warning",
                f"Wordlist update check failed: HTTP {e.code} from the remote server.",
            )
        log_debug(f"ensure_wordlist HTTP error: {e}")
        if os.path.exists(wordlist_path):
            colored_log("info", "Continuing with the existing local wordlist.")
            return True
    except urllib.error.URLError as e:
        colored_log(
            "warning", "No internet connection detected (or GitHub is unreachable)."
        )
        log_debug(f"ensure_wordlist network error: {e}")
        if os.path.exists(wordlist_path):
            colored_log("info", "Continuing in offline mode with existing wordlist.")
            return True
    except Exception as e:
        colored_log("warning", f"Failed to check for wordlist updates: {e}")
        # Fallback to checking if file exists
        if os.path.exists(wordlist_path):
            return True

    return False


def ensure_python_dependencies() -> bool:
    """Install required Python packages from requirements.txt if missing."""
    req_path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "requirements.txt"
    )
    if not os.path.isfile(req_path):
        colored_log(
            "warning", "requirements.txt not found, skipping Python dependency check."
        )
        return True

    try:
        import prompt_toolkit  # noqa: F401
        import rich  # noqa: F401
        import scapy  # noqa: F401

        return True
    except ImportError:
        pass

    colored_log("info", "Installing Python dependencies from requirements.txt...")

    if pip_install_requirements(req_path):
        colored_log("success", "Python dependencies installed.")
        return True

    log_error("Failed to install Python dependencies")
    colored_log("error", "Install manually: pip install --user -r requirements.txt")
    colored_log(
        "info",
        "Or if blocked by PEP 668: pip install --break-system-packages -r requirements.txt",
    )
    return False


def ensure_p7zip() -> bool:
    """Ensure a 7-Zip CLI exists so hashcat .7z archives can be extracted."""
    if find_7z():
        return True
    if is_windows():
        # _extract_archive downloads the standalone 7zr.exe on demand.
        return True
    if platform.system() != "Linux":
        colored_log(
            "error",
            "No 7-Zip extractor found. Install 7-Zip or p7zip to extract hashcat.",
        )
        return False

    manager = _detect_package_manager()
    if not manager:
        colored_log(
            "error",
            "No supported package manager found. Install 7-Zip or p7zip manually.",
        )
        return False
    name, _ = manager
    for package in _SEVEN_ZIP_PACKAGES.get(name, ["p7zip"]):
        if _install_packages([package], f"7-Zip ({package})"):
            if find_7z():
                colored_log("success", "7-Zip installed.")
                return True
    colored_log(
        "warning",
        "Could not install a 7-Zip extractor. Hashcat extraction may fail.",
    )
    return False


def ensure_opencl_runtime() -> bool:
    """Validate that hashcat can actually see a compute device.

    A downloaded hashcat binary without an OpenCL/CUDA runtime installs fine
    but fails on the first crack. Detect that here so the caller can fall back
    to aircrack-ng instead of reporting a misleading "hashcat ready".
    """
    try:
        from src.hashcat import hashcat_runtime_available, opencl_install_hint
    except Exception as e:
        log_debug(f"ensure_opencl_runtime: import failed ({e})")
        return False

    if hashcat_runtime_available():
        return True

    manager = _detect_package_manager()
    if manager:
        name, _ = manager
        for package in _OPENCL_PACKAGES.get(name, []):
            if _install_packages([package], f"OpenCL runtime ({package})"):
                if hashcat_runtime_available():
                    colored_log("success", "OpenCL runtime ready.")
                    return True

    colored_log(
        "warning",
        "Hashcat is installed but no OpenCL/CUDA device is available. "
        "Falling back to aircrack-ng.",
    )
    colored_log("info", opencl_install_hint())
    return False


def _gpu_cache_path() -> str:
    return os.path.join(BIN_DIR, ".gpu_cache")


def _read_gpu_cache() -> tuple[str | None, bool] | None:
    try:
        path = _gpu_cache_path()
        if not os.path.exists(path):
            return None
        with open(path, encoding="utf-8") as f:
            parts = f.read().strip().split("|")
        if len(parts) != 2:
            return None
        return (parts[0] or None, parts[1] == "1")
    except OSError:
        return None


def _write_gpu_cache(name: str | None, is_discrete: bool):
    try:
        os.makedirs(BIN_DIR, exist_ok=True)
        with open(_gpu_cache_path(), "w", encoding="utf-8") as f:
            f.write(f"{name or ''}|{1 if is_discrete else 0}")
    except OSError:
        pass


def _detect_gpu_cached() -> tuple[str | None, bool]:
    cached = _read_gpu_cache()
    if cached is not None:
        log_debug(f"auto_setup: using cached GPU info: {cached[0]}")
        return cached
    try:
        from src.gpu import detect_gpu

        result = detect_gpu()
        _write_gpu_cache(result[0], result[1])
        return result
    except Exception as e:
        log_debug(f"auto_setup: GPU detection skipped ({e})")
        return None, False


def auto_setup() -> dict:
    """Run full auto-setup. Returns dict with availability flags."""
    from concurrent.futures import ThreadPoolExecutor

    show_banner()

    ensure_python_dependencies()
    dirs_ok = ensure_directories()

    with ThreadPoolExecutor(max_workers=3) as pool:
        fut_aircrack = pool.submit(ensure_aircrack)
        fut_p7zip_hashcat = pool.submit(_ensure_p7zip_then_hashcat)
        fut_wordlist = pool.submit(ensure_wordlist)
        aircrack_ok = fut_aircrack.result()
        hashcat_ok = fut_p7zip_hashcat.result()
        wordlist_ok = fut_wordlist.result()

    # GPU detection (cached; only when hashcat is actually usable)
    gpu_name: str | None = None
    gpu_is_discrete = False
    if hashcat_ok:
        hashcat_ok = ensure_opencl_runtime()
    if hashcat_ok:
        gpu_name, gpu_is_discrete = _detect_gpu_cached()

    if not aircrack_ok and not hashcat_ok:
        colored_log("error", "No cracking tool available (aircrack-ng or hashcat).")
        return {"aircrack_available": False, "hashcat_available": False}

    return {
        "aircrack_available": aircrack_ok,
        "hashcat_available": hashcat_ok,
        "gpu_name": gpu_name,
        "gpu_is_discrete": gpu_is_discrete,
        "directories_ready": dirs_ok,
        "wordlist_ready": wordlist_ok,
    }


def _ensure_p7zip_then_hashcat() -> bool:
    try:
        from src.hashcat import ensure_hashcat, get_hashcat_path

        if get_hashcat_path():
            return True
        if not ensure_p7zip():
            log_debug("auto_setup: no 7-Zip extractor, skipping hashcat download")
            return False
        return bool(ensure_hashcat())
    except Exception as e:
        log_debug(f"auto_setup: hashcat setup skipped ({e})")
        return False
