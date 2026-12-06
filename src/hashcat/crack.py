import os
import platform
import re
import subprocess
import time

from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

from src.config import HCOV_DIR
from src.console import colored_log, console, log_debug, log_error, safe_text
from src.results import save_cracked_result
from src.utils import lower_process_priority, sanitize_ssid, strip_capture_extension

from .convert import REASON_UNSUPPORTED_AKM, convert_cap_to_hc22000
from .setup import get_hashcat_path, hashcat_env, warmup_hashcat_kernel

_SYSTEM = platform.system()
HASHCAT_EXHAUSTED = "__HASHCAT_EXHAUSTED__"
HASHCAT_UNSUPPORTED = "__HASHCAT_UNSUPPORTED__"

_SPEED_RE = re.compile(r"Speed\.#[0-9]+.*:\s+(\d+)\s+H/s")
_SHOW_CACHE: dict[str, tuple[float, float, str | None]] = {}

_HEX32_RE = re.compile(r"\A[0-9a-fA-F]{32}\Z")
_HEX12_RE = re.compile(r"\A[0-9a-fA-F]{12}\Z")
_ERROR_HINT_RE = re.compile(
    r"exception|error|warning|failed|invalid|no hashes loaded", re.IGNORECASE
)


def _looks_like_error_text(candidate: str) -> bool:
    return bool(_ERROR_HINT_RE.search(candidate))


def _extract_password_from_lines(lines: set[str]) -> str | None:
    for pot_line in lines:
        if ":" in pot_line and (not pot_line.startswith("#")):
            pw_candidate = pot_line[pot_line.rfind(":") + 1 :].strip()
            if (
                8 <= len(pw_candidate) <= 63
                and not _looks_like_error_text(pw_candidate)
            ):
                return pw_candidate
    return None


def _parse_show_output(output: str) -> str | None:
    """Parse `hashcat --show` output (mic:ap:sta:essid:password per line).

    The password is after the LAST colon (ESSID itself may contain colons).
    Lines that are not real crack lines (status messages, hash-load errors
    such as "Hashfile ... : Salt-value exception") are rejected via strict
    structural checks: at least mic:ap:sta:essid:password (5+ fields) with
    hex MIC/AP/STA prefixes.
    Returns None when nothing is cracked yet.
    """
    for line in output.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        parts = line.split(":")
        if len(parts) < 5:
            continue
        if not (
            _HEX32_RE.match(parts[0])
            and _HEX12_RE.match(parts[1])
            and _HEX12_RE.match(parts[2])
        ):
            continue
        pw_candidate = line[line.rfind(":") + 1 :].strip()
        if (
            8 <= len(pw_candidate) <= 63
            and not _looks_like_error_text(pw_candidate)
        ):
            return pw_candidate
    return None


def _read_potfile(path: str) -> set[str]:
    if not os.path.exists(path):
        return set()
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return set(f.read().splitlines())
    except Exception:
        return set()


def _log_hashcat_output(heading: str, lines: list[str]):
    log_debug(f"=== {heading} ===")
    for line in lines:
        if line.strip():
            log_debug(f"  {line}")


def _hashcat_process_name() -> str:
    """Match the actual executable name (Linux releases use hashcat.bin)."""
    exe = get_hashcat_path()
    if exe:
        return os.path.basename(exe)
    return "hashcat.exe" if _SYSTEM == "Windows" else "hashcat.bin"


def _hashcat_running() -> bool:
    try:
        if _SYSTEM == "Windows":
            r = subprocess.run(
                ["tasklist", "/FI", "IMAGENAME eq hashcat.exe", "/FO", "CSV"],
                capture_output=True, text=True, timeout=10,
            )
            return "hashcat.exe" in (r.stdout or "").lower()
        r = subprocess.run(
            ["pgrep", "-x", _hashcat_process_name()], capture_output=True, timeout=10
        )
        return r.returncode == 0
    except Exception:
        return False


def _kill_lingering_hashcat():
    if not _hashcat_running():
        return
    log_debug("crack_with_hashcat: killing lingering hashcat process")
    try:
        if _SYSTEM == "Windows":
            subprocess.run(
                ["taskkill", "/f", "/im", "hashcat.exe"],
                capture_output=True,
                timeout=10,
            )
        else:
            pkill_cmd = ["pkill", "-9", "-x", _hashcat_process_name()]
            if hasattr(os, "getuid"):
                pkill_cmd[1:1] = ["-u", str(os.getuid())]
            subprocess.run(pkill_cmd, capture_output=True, timeout=10)
    except Exception:
        pass


def _terminate_proc(proc: "subprocess.Popen | None"):
    """Stop a hashcat child process and make sure it is really gone."""
    if proc is None:
        return
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
    except Exception as e:
        log_debug(f"crack_with_hashcat: failed to terminate child: {e}")


def _show_cached(
    hc_exe: str, hc_dir: str, potfile: str, hc22000_path: str
) -> str | None:
    try:
        pot_mtime = os.path.getmtime(potfile) if os.path.exists(potfile) else -1.0
        hc_mtime = os.path.getmtime(hc22000_path)
    except OSError:
        pot_mtime, hc_mtime = -1.0, -1.0
    cached = _SHOW_CACHE.get(hc22000_path)
    if cached and cached[0] == pot_mtime and cached[1] == hc_mtime:
        log_debug("crack_with_hashcat: --show served from cache")
        return cached[2]
    try:
        show = subprocess.run(
            [hc_exe, "-m", "22000", "--show",
             "--potfile-path", potfile, hc22000_path],
            capture_output=True, text=True, timeout=60, cwd=hc_dir,
            env=hashcat_env(),
        )
        pre_password = _parse_show_output(show.stdout or "")
        log_debug(
            f"crack_with_hashcat: --show rc={show.returncode} hit={bool(pre_password)}"
        )
    except Exception as e:
        log_debug(f"crack_with_hashcat: --show pre-check failed: {e}")
        pre_password = None
    _SHOW_CACHE[hc22000_path] = (pot_mtime, hc_mtime, pre_password)
    return pre_password


def crack_with_hashcat(
    hc22000_path: str,
    wordlist_path: str,
    display_essid: str,
    gpu_is_discrete: bool = False,
) -> str | None:
    start_time = time.time()
    hc22000_path = os.path.abspath(hc22000_path)
    wordlist_path = os.path.abspath(wordlist_path)
    hc_exe = get_hashcat_path()
    log_debug(
        f"crack_with_hashcat: start hc_exe={hc_exe!r} hc22000={hc22000_path} wordlist={wordlist_path}"
    )
    if not hc_exe:
        log_error("crack_with_hashcat: hashcat binary not found")
        return None
    hc_dir = os.path.dirname(hc_exe)
    os.makedirs(HCOV_DIR, exist_ok=True)
    potfile = os.path.join(HCOV_DIR, "hashcat.potfile")
    log_debug(f"crack_with_hashcat: potfile={potfile} hc_dir={hc_dir}")
    _log_hashcat_output(
        "DIAG",
        [
            f"Hashcat EXE: {hc_exe}",
            f"hc22000: {hc22000_path}",
            f"wordlist: {wordlist_path}",
            f"CWD: {hc_dir}",
        ],
    )
    try:
        with open(hc22000_path) as _f:
            content = _f.read().strip()
        _log_hashcat_output("HC22000 content", [content[:300]])
        log_debug(
            f"crack_with_hashcat: hc22000 file length={len(content)} starts_with={content[:80]}"
        )
    except Exception as e:
        log_error("Failed to read hc22000 file", e)
        return None

    _kill_lingering_hashcat()
    workload = "4" if gpu_is_discrete else "2"
    cmd = [hc_exe, "-m", "22000", "-a", "0", "-w", workload]
    if gpu_is_discrete:
        cmd.append("-O")
    cmd.extend(
        [
            "--session",
            sanitize_ssid(display_essid),
            "--potfile-path",
            potfile,
            hc22000_path,
            wordlist_path,
        ]
    )
    cmd_str = " ".join(cmd)
    _log_hashcat_output("COMMAND", [cmd_str])
    log_debug(f"crack_with_hashcat: running command: {cmd_str}")
    potfile_before = _read_potfile(potfile)
    log_debug(
        f"crack_with_hashcat: potfile had {len(potfile_before)} entries before cracking"
    )
    # Pre-check via `hashcat --show` (authoritative: no potfile-format guessing).
    # Skipped when neither the potfile nor the hash file changed since the
    # last check for this exact hash file.
    pre_password = _show_cached(hc_exe, hc_dir, potfile, hc22000_path)
    if pre_password:
        log_debug("crack_with_hashcat: ALREADY-CRACKED (potfile hit before run)")
        colored_log(
            "warning",
            "Already cracked before (found in potfile) — restoring result, skipping hashcat.",
        )
        result_file = save_cracked_result(
            display_essid, wordlist_path, pre_password, "00:00", avg_speed_str="0"
        )
        console.print(f"  Password: [bold green]{safe_text(pre_password)}[/bold green]")
        console.print(f"  Saved to: {safe_text(result_file)}")
        return pre_password
    messages = [
        f"Cracking {safe_text(display_essid)}... Initializing kernels",
        f"Cracking {safe_text(display_essid)}... Running",
        f"Cracking {safe_text(display_essid)}... Testing candidates",
        f"Cracking {safe_text(display_essid)}... Almost there",
    ]
    progress = Progress(
        SpinnerColumn(spinner_name="dots12", style="cyan"),
        TextColumn("[progress.description]{task.description}"),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    )
    proc = None
    try:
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
        log_debug(f"crack_with_hashcat: subprocess started pid={proc.pid}")
        hashcat_output: list[str] = []
        speeds: list[int] = []
        line_count = 0
        kernel_init_done = False
        with progress:
            task = progress.add_task(f"[cyan]{messages[0]}", total=None)
            msg_idx = 0
            last_msg_switch = time.time()
            for raw_line in proc.stdout:
                line = raw_line.rstrip()
                line_count += 1
                hashcat_output.append(line)

                speed_match = _SPEED_RE.search(line)
                if speed_match:
                    speeds.append(int(speed_match.group(1)))

                now = time.time()
                if now - last_msg_switch >= 8:
                    msg_idx = (msg_idx + 1) % len(messages)
                    last_msg_switch = now
                    progress.update(task, description=f"[cyan]{messages[msg_idx]}")
                if not kernel_init_done and line and (not line.startswith("WPA*02*")):
                    kernel_init_done = True
                    progress.update(task, description=f"[cyan]{messages[1]}")
                    try:
                        lower_process_priority(proc.pid)
                        log_debug(
                            "crack_with_hashcat: kernel init done, lowered process priority"
                        )
                    except Exception as e:
                        log_debug("crack_with_hashcat: failed to set priority", str(e))
        proc.wait()
        hashcat_output.append(f"[PROCESS EXIT CODE: {proc.returncode}]")
        _log_hashcat_output("HASHCAT OUTPUT", hashcat_output)
        log_debug(
            f"crack_with_hashcat: process exited rc={proc.returncode} total_lines={line_count}"
        )
        password = None
        potfile_after = _read_potfile(potfile)
        if potfile_after:
            _log_hashcat_output("POTFILE", [f"{len(potfile_after)} entries total"])
            log_debug(
                f"crack_with_hashcat: potfile entries: {len(potfile_after)} total, {len(potfile_before)} before"
            )
            new_entries = potfile_after - potfile_before
            log_debug(f"crack_with_hashcat: new potfile entries: {len(new_entries)}")
            # New entries can only come from this run (single-hash file),
            # so an unkeyed read here is correct. Pre-existing entries are
            # handled by the --show pre-check above, never here.
            password = _extract_password_from_lines(new_entries)
            if password:
                log_debug(
                    f"crack_with_hashcat: password from new potfile entry: {password!r}"
                )
            else:
                log_debug(
                    "crack_with_hashcat: no new potfile entries — genuinely not found"
                )
        else:
            log_debug("crack_with_hashcat: potfile is empty or does not exist")
        elapsed = time.time() - start_time
        hours, rem = divmod(elapsed, 3600)
        minutes, rem = divmod(rem, 60)
        secs = int(rem)

        hours = int(hours)
        minutes = int(minutes)
        if hours > 0:
            duration_str = f"{hours} Hour{'s' if hours > 1 else ''}, {minutes} Minute{'s' if minutes > 1 else ''}, {secs} Second{'s' if secs != 1 else ''}"
        else:
            duration_str = f"{minutes:02d}:{secs:02d}"

        avg_speed = sum(speeds) // len(speeds) if speeds else 0
        avg_speed_str = f"{avg_speed:,}".replace(",", ".")

        stats_text = (
            f"\n[bold cyan]--- Cracking Statistics ---[/bold cyan]\n"
            f"Total Duration : {duration_str}\n"
            f"Avg Speed      : {avg_speed_str} passwords/s\n"
        )
        console.print(stats_text)

        if password:
            log_debug(
                f"crack_with_hashcat: FOUND password={password!r} time={duration_str}"
            )
            console.print(f"  Password: [bold green]{safe_text(password)}[/bold green]")
            result_file = save_cracked_result(
                display_essid,
                wordlist_path,
                password,
                duration_str,
                avg_speed_str=avg_speed_str,
            )
            console.print(f"  Saved to: {safe_text(result_file)}")
            return password
        if proc.returncode not in (0, 1):
            log_debug(
                f"crack_with_hashcat: hashcat exited with unexpected rc={proc.returncode}"
            )
            _log_hashcat_output("RESULT", ["Hashcat FAILED (crash/error)"])
            log_debug("crack_with_hashcat: returning None (hashcat crashed/failed)")
            return None
        _log_hashcat_output("RESULT", ["No password found"])
        log_debug(
            "crack_with_hashcat: returning HASHCAT_EXHAUSTED (password not found)"
        )
        return HASHCAT_EXHAUSTED
    except FileNotFoundError as e:
        _log_hashcat_output("CRASH", [f"FileNotFoundError: {e}"])
        log_error("hashcat binary not found at path", e)
        return None
    except KeyboardInterrupt:
        # Never swallow Ctrl+C. Returning HASHCAT_EXHAUSTED here made the caller
        # report "Password not found" for a run the user had actually aborted,
        # and on Windows the pending CTRL_C_EVENT re-fired on the next blocking
        # stdout read, so every following handshake aborted instantly too.
        _terminate_proc(proc)
        log_debug("crack_with_hashcat: interrupted by user (Ctrl+C)")
        raise
    except Exception as e:
        _terminate_proc(proc)
        log_error("Hashcat execution failed", e)
        return None


def _hc22000_meta_path(hc22000_path: str) -> str:
    return hc22000_path + ".meta"


def _hc22000_cache_valid(handshake_path: str, hc22000_path: str) -> bool:
    try:
        if not os.path.exists(hc22000_path) or os.path.getsize(hc22000_path) == 0:
            return False
        src_stat = os.stat(handshake_path)
        meta_path = _hc22000_meta_path(hc22000_path)
        if not os.path.exists(meta_path):
            return False
        with open(meta_path, encoding="utf-8") as f:
            saved = f.read().strip().split()
        if len(saved) != 2:
            return False
        return float(saved[0]) == src_stat.st_mtime and int(saved[1]) == src_stat.st_size
    except (OSError, ValueError):
        return False


def _write_hc22000_meta(handshake_path: str, hc22000_path: str):
    try:
        src_stat = os.stat(handshake_path)
        with open(_hc22000_meta_path(hc22000_path), "w", encoding="utf-8") as f:
            f.write(f"{src_stat.st_mtime} {src_stat.st_size}")
    except OSError as e:
        log_debug(f"hashcat_crack_handshake: failed to write cache meta: {e}")


def hashcat_crack_handshake(
    handshake_path: str,
    wordlist_path: str,
    display_essid: str,
    gpu_is_discrete: bool = False,
    packets: list | None = None,
) -> str | None:
    log_debug(
        f"hashcat_crack_handshake: start handshake={handshake_path} wordlist={wordlist_path} essid={display_essid!r}"
    )
    hc_exe = get_hashcat_path()
    if not hc_exe:
        log_debug("hashcat_crack_handshake: hashcat path not cached, aborting")
        return None
    if handshake_path.lower().endswith(".hc22000"):
        colored_log("info", "File is already .hc22000 format, skipping conversion.")
        hc22000_path = handshake_path
    else:
        hc22000_path = os.path.join(
            HCOV_DIR, strip_capture_extension(handshake_path) + ".hc22000"
        )
        if _hc22000_cache_valid(handshake_path, hc22000_path):
            colored_log("info", "Found cached .hc22000 format, skipping conversion.")
            log_debug(f"hashcat_crack_handshake: using cached hc22000: {hc22000_path}")
        else:
            colored_log("info", "Converting .cap to hashcat format (hc22000)...")
            log_debug(f"hashcat_crack_handshake: hc22000 output path: {hc22000_path}")
            ok, reason = convert_cap_to_hc22000(
                handshake_path, hc22000_path, packets
            )
            if not ok:
                log_debug(
                    f"hashcat_crack_handshake: conversion failed reason={reason!r}"
                )
                if reason == REASON_UNSUPPORTED_AKM:
                    colored_log(
                        "warning",
                        "This capture uses a non-PSK AKM (key descriptor version "
                        "0, typically WPA3-SAE/OWE), so its PMK is not derived "
                        "from the passphrase. A wordlist attack cannot recover "
                        "it — skipping this network.",
                    )
                    return HASHCAT_UNSUPPORTED
                colored_log("error", "Failed to convert .cap to hc22000 format.")
                return None
            _write_hc22000_meta(handshake_path, hc22000_path)

    if not warmup_hashcat_kernel(hc22000_path):
        log_debug("hashcat_crack_handshake: warmup failed, continuing anyway")
    log_debug("hashcat_crack_handshake: conversion OK, calling crack_with_hashcat")
    result = crack_with_hashcat(
        hc22000_path, wordlist_path, display_essid, gpu_is_discrete
    )
    log_debug(f"hashcat_crack_handshake: crack_with_hashcat returned {result!r}")

    # Note: We intentionally do NOT delete the hc22000_path anymore.
    # It is kept in the cache permanently to speed up future cracks.
    return result


class HashcatBackend:
    def __init__(self, gpu_is_discrete: bool = False, packets_map: dict | None = None):
        self.gpu_is_discrete = gpu_is_discrete
        self.packets_map = packets_map or {}

    def crack(
        self, handshake_path: str, wordlist_path: str, display_essid: str
    ) -> str | None:
        packets = self.packets_map.get(handshake_path)
        return hashcat_crack_handshake(
            handshake_path, wordlist_path, display_essid, self.gpu_is_discrete, packets
        )
