import os
import platform
import subprocess
import tempfile
import time

from src.config import BIN_DIR, DEPS_DIR, HASHCAT_ARCHIVE_NAME, HASHCAT_SHA256, HASHCAT_URL, HASHCAT_VERSION, HCOV_DIR
from src.console import colored_log, console, log_debug, log_error
from src.io import download_with_progress
from src.utils import find_7z, is_windows
from src.utils import find_exe_in_path as _find_in_path

_SYSTEM = platform.system()

_hashcat_path_cache = None


def _get_root() -> str:
    # __file__ is src/hashcat/setup.py; walk up three levels to the project root.
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _hashcat_binary_names(system: str | None = None) -> list[str]:
    """Names used inside the official Hashcat release archive.

    Linux/macOS builds ship ``hashcat.bin``; Windows ships ``hashcat.exe``.
    A system-installed binary may simply be called ``hashcat``, so keep it
    as the last fallback on POSIX.
    """
    if (system or _SYSTEM) == "Windows":
        return ["hashcat.exe"]
    return ["hashcat.bin", "hashcat"]


def _make_executable(path: str) -> None:
    if is_windows():
        return
    try:
        mode = os.stat(path).st_mode
        if not mode & 0o111:
            os.chmod(path, mode | 0o111)
    except OSError as e:
        log_debug(f"_make_executable: could not chmod {path}: {e}")


def hashcat_env() -> dict[str, str]:
    """Environment for hashcat child processes.

    Mesa exposes AMD GPUs through rusticl only when the driver is explicitly
    enabled. Setting this is harmless on systems that do not use rusticl.
    """
    env = os.environ.copy()
    if not is_windows() and not env.get("RUSTICL_ENABLE"):
        env["RUSTICL_ENABLE"] = "radeonsi"
    return env


def get_hashcat_path() -> str | None:
    global _hashcat_path_cache
    if _hashcat_path_cache:
        return _hashcat_path_cache
    root = _get_root()
    checked: list[str] = []
    # Prefer the copy this program extracted and checksum-verified over an
    # arbitrary same-named file earlier in PATH.
    for exe in _hashcat_binary_names():
        local = os.path.join(root, BIN_DIR, f"hashcat-{HASHCAT_VERSION}", exe)
        checked.append(local)
        if os.path.isfile(local):
            log_debug(f"get_hashcat_path: found locally: {local}")
            _make_executable(local)
            _hashcat_path_cache = local
            return local
    for exe in _hashcat_binary_names():
        found = _find_in_path(exe)
        if found:
            log_debug(f"get_hashcat_path: found in PATH: {found}")
            _hashcat_path_cache = found
            return found
    log_debug(f"get_hashcat_path: not found (checked PATH and {', '.join(checked)})")
    return None


def _extract_archive(archive: str, dest: str) -> bool:
    if not os.path.isfile(archive):
        log_error(f"_extract_archive: archive not found: {archive}")
        return False
    log_debug(f"_extract_archive: archive={archive} dest={dest}")
    extractor_name = "7z"
    try:
        if is_windows():
            sz = os.path.join(dest, "7zr.exe")
            if not os.path.isfile(sz):
                colored_log("info", "Downloading 7-Zip standalone extractor...")
                log_debug("_extract_archive: downloading 7zr.exe")

                if not download_with_progress(
                    "https://www.7-zip.org/a/7zr.exe", sz, "Downloading 7zr"
                ) or not os.path.isfile(sz):
                    colored_log("error", "Could not download the 7-Zip extractor.")
                    return False
            extractor = [sz, "x", archive, f"-o{dest}", "-y"]
            extractor_name = "7zr"
        else:
            seven_zip = find_7z()
            if not seven_zip:
                log_error(
                    "No 7-Zip extractor found. Install one: "
                    "dnf install 7zip | apt-get install p7zip-full | pacman -S p7zip"
                )
                return False
            extractor = [seven_zip, "x", archive, f"-o{dest}", "-y"]
            extractor_name = os.path.basename(seven_zip)
        log_debug(f"_extract_archive: extracting with {extractor[0]} from {archive}")
        r = subprocess.run(extractor, capture_output=True, text=True, timeout=120)
        ok = r.returncode == 0
        log_debug(f"_extract_archive: {extractor[0]} exit code={r.returncode} ok={ok}")
        if not ok:
            log_debug(f"_extract_archive: {extractor[0]} stderr", r.stderr[:500])
        return ok
    except Exception as e:
        log_debug(f"_extract_archive: {extractor_name} exception", str(e))
        return False


def ensure_hashcat() -> bool:
    found = get_hashcat_path()
    log_debug(f"ensure_hashcat: get_hashcat_path() returned {found!r}")
    if found:
        log_debug("ensure_hashcat: hashcat already available")
        return True
    root = _get_root()
    dest_dir = os.path.join(root, BIN_DIR)
    os.makedirs(dest_dir, exist_ok=True)
    tmp_path = None
    try:
        local_archive = os.path.join(root, DEPS_DIR, HASHCAT_ARCHIVE_NAME)
        log_debug(
            f"ensure_hashcat: checking local archive: {local_archive} exists={os.path.isfile(local_archive)}"
        )
        if os.path.isfile(local_archive):
            colored_log("info", "Found local hashcat archive, extracting...")
            ok = _extract_archive(local_archive, dest_dir)
            log_debug(f"ensure_hashcat: local extraction result={ok}")
            if ok and get_hashcat_path():
                colored_log("success", f"hashcat {HASHCAT_VERSION} ready.")
                return True
            colored_log("warning", "Local hashcat extraction failed — trying download.")
        log_debug(f"ensure_hashcat: downloading from {HASHCAT_URL}")
        tmp = tempfile.NamedTemporaryFile(suffix=".7z", delete=False)
        tmp_path = tmp.name
        tmp.close()
        log_debug(f"ensure_hashcat: temp download path: {tmp_path}")
        if not download_with_progress(HASHCAT_URL, tmp_path, "hashcat", HASHCAT_SHA256):
            log_error("ensure_hashcat: download failed")
            return False
        log_debug("ensure_hashcat: download OK, extracting")
        colored_log("info", "Extracting hashcat...")
        if _extract_archive(tmp_path, dest_dir):
            if get_hashcat_path():
                colored_log("success", f"hashcat {HASHCAT_VERSION} ready.")
                return True
        colored_log("error", "hashcat extraction failed.")
        return False
    except KeyboardInterrupt:
        colored_log("warning", "Hashcat setup interrupted by user.")
        return False
    except Exception as e:
        log_error("Failed to download/extract hashcat", e)
        return False
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
                log_debug("ensure_hashcat: cleaned up temp file")
            except OSError:
                pass


def hashcat_runtime_available(hc_exe: str | None = None) -> bool:
    """Return True when Hashcat can see at least one OpenCL/HIP/CUDA device."""
    exe = hc_exe or get_hashcat_path()
    if not exe:
        return False
    try:
        r = subprocess.run(
            [exe, "-I"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            env=hashcat_env(),
        )
    except Exception as e:
        log_debug(f"hashcat_runtime_available: failed to query devices: {e}")
        return False
    output = f"{r.stdout or ''}\n{r.stderr or ''}"
    if (
        "No OpenCL, HIP or CUDA compatible platform found" in output
        or "CL_PLATFORM_NOT_FOUND_KHR" in output
    ):
        log_debug("hashcat_runtime_available: no OpenCL/HIP/CUDA platform found")
        return False
    return True


def opencl_install_hint() -> str:
    if is_windows():
        return "Install or update your GPU driver (it must provide OpenCL/CUDA)."
    if _SYSTEM == "Darwin":
        return "Hashcat on macOS needs a working OpenCL runtime from the OS/driver."
    return (
        "Install an OpenCL runtime, e.g. Fedora: sudo dnf install mesa-libOpenCL pocl; "
        "Debian/Ubuntu: sudo apt-get install mesa-opencl-icd pocl-opencl-icd; "
        "Arch: sudo pacman -S opencl-mesa pocl. NVIDIA users need the CUDA driver."
    )


def _kernel_cache_exists(hc_dir: str) -> bool:
    """Check if Hashcat has compiled kernel binaries for mode 22000 already."""
    kernels_dir = os.path.join(hc_dir, "kernels")
    if not os.path.isdir(kernels_dir):
        return False
    for fname in os.listdir(kernels_dir):
        if fname.endswith(".kernel") or fname.endswith(".bin"):
            return True
    return False


def warmup_hashcat_kernel(hc22000_path: str | None = None) -> bool:
    """Pre-compile GPU kernel for mode 22000 using the real handshake hash.

    Requires a valid *hc22000_path* to a converted .hc22000 file — no
    synthetic/dummy hashes are used (see Testing Policy in AGENTS.md).
    """
    hc_exe = get_hashcat_path()
    if not hc_exe:
        return False
    hc_dir = os.path.dirname(hc_exe)
    if _kernel_cache_exists(hc_dir):
        log_debug("warmup_hashcat_kernel: kernel cache found, skipping compilation")
        colored_log("info", "GPU kernel cache found — compilation not required.")
        return True
    if not hc22000_path or not os.path.isfile(hc22000_path):
        log_debug("warmup_hashcat_kernel: no real hash file available, skipping warmup")
        return False
    os.makedirs(HCOV_DIR, exist_ok=True)
    warmup_hash = os.path.abspath(hc22000_path)
    dummy_wordlist = os.path.abspath(os.path.join(HCOV_DIR, "_warmup_wl.txt"))
    cleanup_files: list[str] = [dummy_wordlist]
    log_debug(f"warmup_hashcat_kernel: using real hash: {hc22000_path}")
    with open(dummy_wordlist, "w") as f:
        f.write("testpassword\n")
    potfile = os.path.abspath(os.path.join(HCOV_DIR, "_warmup.potfile"))
    cmd = [
        hc_exe,
        "-m",
        "22000",
        "-a",
        "0",
        "-w",
        "1",
        "--potfile-path",
        potfile,
        warmup_hash,
        dummy_wordlist,
    ]
    cleanup_files.append(potfile)
    try:
        log_debug(
            "warmup_hashcat_kernel: no kernel cache found, running first-time compilation"
        )
        console.rule(
            "[bold yellow]GPU Kernel Compilation (First Run)[/bold yellow]",
            style="yellow",
        )
        colored_log("info", "Compiling GPU kernel for WPA/WPA2 cracking...")
        console.print(
            "  [dim]This one-time step prepares your GPU for faster cracking.[/dim]"
        )
        console.print("  [dim]Time: ~30–90 seconds depending on GPU and driver.[/dim]")
        console.print("")
        start = time.time()
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=hc_dir,
            env=hashcat_env(),
        )
        if proc.stdout is None:
            raise RuntimeError("stdout pipe not created")
        device_name = ""
        from rich.progress import (
            Progress,
            SpinnerColumn,
            TextColumn,
            TimeElapsedColumn,
        )

        progress = Progress(
            SpinnerColumn(spinner_name="dots12", style="cyan"),
            TextColumn("[progress.description]{task.description}"),
            TimeElapsedColumn(),
            console=console,
            transient=True,
        )
        timed_out = False
        with progress:
            task = progress.add_task("[cyan]Compiling GPU kernel...", total=None)
            for line in proc.stdout:
                line_str = line.rstrip("\n\r")
                if line_str.startswith("* Device #"):
                    device_name = (
                        line_str.split(",")[0].replace("* Device #1: ", "").strip()
                    )
            try:
                proc.wait(timeout=300)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                timed_out = True
                log_debug(
                    "warmup_hashcat_kernel: timed out after 300s, process killed"
                )
                progress.update(
                    task, description="[red]GPU kernel compilation timed out"
                )
            if not timed_out:
                progress.update(
                    task, description="[green]GPU kernel compilation finished"
                )
        if timed_out:
            colored_log(
                "warning",
                "GPU kernel compilation timed out (>5 min). Skipping warmup.",
            )
            return False
        elapsed = time.time() - start
        log_debug(
            f"warmup_hashcat_kernel: finished in {elapsed:.2f}s (rc={proc.returncode})"
        )
        console.print("")
        kernel_cached = _kernel_cache_exists(hc_dir)
        if kernel_cached:
            colored_log(
                "success",
                f"GPU kernel ready{(' on ' + device_name if device_name else '')} ({int(elapsed)}s). Cached for next run.",
            )
        else:
            colored_log(
                "warning",
                "GPU kernel compilation skipped — will use hashcat with default kernels.",
            )
        console.rule(style="yellow")
        return kernel_cached
    except Exception as e:
        log_debug(f"warmup_hashcat_kernel: failed ({e})")
        return False
    finally:
        for f in cleanup_files:
            if os.path.exists(f):
                try:
                    os.remove(f)
                except OSError:
                    pass


def add_bin_to_path():
    hc = get_hashcat_path()
    if hc:
        parent = os.path.dirname(hc)
        if parent not in os.environ.get("PATH", ""):
            old = os.environ.get("PATH", "")
            os.environ["PATH"] = parent + os.pathsep + old
            log_debug(f"add_bin_to_path: prepended {parent} to PATH")
        else:
            log_debug(f"add_bin_to_path: {parent} already in PATH")
    else:
        log_debug("add_bin_to_path: hashcat not found, nothing to add")
