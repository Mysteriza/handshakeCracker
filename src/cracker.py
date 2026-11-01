import atexit
import os
import re
import subprocess
import threading
import time

from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

from src.backend import CrackerBackend
from src.config import RESULTS_DIR
from src.console import console, log_error, safe_text
from src.results import save_cracked_result
from src.utils import lower_process_priority, strip_capture_extension


def get_already_cracked_essids() -> set[str]:
    cracked_essids = set()
    if not os.path.exists(RESULTS_DIR):
        return cracked_essids

    try:
        for filename in os.listdir(RESULTS_DIR):
            if not filename.endswith("_cracked_password.txt"):
                continue
            essid_part = filename.replace("_cracked_password.txt", "")
            cracked_essids.add(essid_part)
            cracked_essids.add(f"file:{essid_part.lower()}")
            result_path = os.path.join(RESULTS_DIR, filename)
            try:
                with open(result_path, encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        if line.startswith("Network (ESSID):"):
                            real = line.split(":", 1)[1].strip().lower()
                            if real:
                                cracked_essids.add(f"essid:{real}")
                            break
            except OSError:
                pass
    except Exception as e:
        log_error(
            f"Error scanning results directory {RESULTS_DIR} for cracked ESSIDs.", e
        )

    return cracked_essids


_active_procs: list[subprocess.Popen] = []
_active_procs_lock = threading.Lock()


def _terminate_all():
    with _active_procs_lock:
        for proc in _active_procs[:]:
            try:
                if proc.poll() is None:
                    proc.kill()
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        pass
            except Exception:
                pass
        _active_procs.clear()


atexit.register(_terminate_all)


def _crack_worker(
    wordlist_path: str,
    handshake_path: str,
    results: list,
    failures: list,
):
    try:
        proc = subprocess.Popen(
            ["aircrack-ng", "-w", wordlist_path, handshake_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except OSError as e:
        if getattr(e, "winerror", None) == 225:
            failures.append(
                "Windows Defender blocked aircrack-ng.exe. Add an exclusion in "
                "Windows Security, then re-run."
            )
        else:
            failures.append(f"could not launch aircrack-ng: {e}")
        return
    with _active_procs_lock:
        _active_procs.append(proc)

    lower_process_priority(proc.pid)

    try:
        stdout, stderr = proc.communicate()
        if "KEY FOUND!" in stdout:
            results.append(stdout)
            return
        if proc.returncode != 0:
            # aircrack-ng 1.7-win aborts with a cygwin exception on captures it
            # cannot parse. Previously stderr was discarded, so the user only
            # saw a cryptic stack-dump line and no explanation.
            detail = next(
                (
                    ln.strip()
                    for ln in reversed((stderr or "").splitlines())
                    if ln.strip()
                ),
                "",
            )
            failures.append(
                f"aircrack-ng exited with code {proc.returncode}"
                + (f" — {detail}" if detail else "")
            )
    finally:
        with _active_procs_lock:
            if proc in _active_procs:
                _active_procs.remove(proc)


class AircrackBackend(CrackerBackend):
    def crack(
        self, handshake_path: str, wordlist_path: str, display_essid: str
    ) -> str | None:
        try:
            messages = [
                f"Cracking {safe_text(display_essid)}... Initializing packet analyzer...",
                f"Cracking {safe_text(display_essid)}... Extracting handshake from capture...",
                f"Cracking {safe_text(display_essid)}... Loading wordlist into memory...",
                f"Cracking {safe_text(display_essid)}... Brute-forcing PMK computation...",
                f"Cracking {safe_text(display_essid)}... Testing key combinations...",
                f"Cracking {safe_text(display_essid)}... Almost there, checking matches...",
            ]
            msg_idx = 0
            start_time = time.time()

            found_results: list[str] = []
            failures: list[str] = []

            # aircrack-ng streams the wordlist natively, so it is handed the
            # original path instead of a RAM-preloaded copy.
            worker = threading.Thread(
                target=_crack_worker,
                args=(wordlist_path, handshake_path, found_results, failures),
                daemon=True,
            )
            progress = Progress(
                SpinnerColumn(spinner_name="dots12", style="cyan"),
                TextColumn("[progress.description]{task.description}"),
                TimeElapsedColumn(),
                console=console,
                transient=True,
            )
            with progress:
                task = progress.add_task(f"[cyan]{messages[0]}", total=None)
                worker.start()
                last_switch = time.time()
                while worker.is_alive() and not found_results:
                    now = time.time()
                    if now - last_switch >= 6:
                        msg_idx = (msg_idx + 1) % len(messages)
                        last_switch = now
                        progress.update(
                            task, description=f"[cyan]{messages[msg_idx]}"
                        )
                    time.sleep(0.1)
            worker.join(timeout=2)

            if not found_results:
                if failures:
                    for detail in failures:
                        log_error("aircrack-ng fallback failed", Exception(detail))
                        console.print(f"  [red]aircrack-ng error:[/red] {safe_text(detail)}")
                    console.print(
                        "  aircrack-ng could not process this capture, so no "
                        "password was tested."
                    )
                else:
                    console.print(
                        "  Password not found in wordlist. Try a larger wordlist."
                    )
                return None

            result_stdout = found_results[0]
            match = re.search(r"KEY FOUND!\s*\[\s*(.*?)\s*\]", result_stdout)
            if not match:
                console.print(
                    "  Password not found in wordlist. Try a larger wordlist."
                )
                return None

            password = match.group(1)
            elapsed = time.time() - start_time
            m, s = divmod(int(elapsed), 60)
            time_str = f"{m:02d}:{s:02d}"

            essid_match = re.search(r"SSID:\s*(.*)", result_stdout)
            final_essid = display_essid
            if essid_match and essid_match.group(1).strip() not in ("", "<hidden>"):
                final_essid = essid_match.group(1).strip()
            elif final_essid in ("<hidden>",) or final_essid.endswith("_from_filename"):
                final_essid = (
                    strip_capture_extension(handshake_path) + "_determined_final"
                )

            console.print(f"  Password: {safe_text(password)}")
            console.print(f"  Time: {time_str}")

            result_file = save_cracked_result(
                final_essid, wordlist_path, password, time_str,
                handshake_path=handshake_path,
            )

            console.print(f"  Saved to: {safe_text(result_file)}")
            return password

        except Exception as e:
            log_error(f"Critical error during cracking process for {handshake_path}", e)
            console.print("  Cracking terminated due to an unexpected error.")
            return None
        finally:
            _terminate_all()
