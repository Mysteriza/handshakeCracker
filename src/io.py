"""File download / extraction helpers (streaming, low-RAM)."""

from __future__ import annotations

import hashlib
import os
import shutil
import sys
import tempfile
import urllib.parse
import urllib.request
import zipfile

from src.config import HTTP_USER_AGENT
from src.console import colored_log, log_error, safe_text

_IO_CHUNK = 1 << 20

# Archives come from the network, so bound what a hostile or corrupted file
# can write to disk before extraction starts.
_MAX_EXTRACT_BYTES = 2 * 1024 * 1024 * 1024
_MAX_WORDLIST_BYTES = 512 * 1024 * 1024


def download_with_progress(
    url: str,
    dest: str,
    label: str = "Downloading",
    expected_sha256: str | None = None,
    headers: dict[str, str] | None = None,
    max_bytes: int | None = None,
) -> bool:
    if urllib.parse.urlsplit(url).scheme != "https":
        colored_log(
            "error",
            f"Refusing to download over a non-HTTPS URL: {safe_text(url)}",
        )
        return False
    try:
        request = urllib.request.Request(
            url,
            headers={"User-Agent": HTTP_USER_AGENT, **(headers or {})},
        )
        with urllib.request.urlopen(request, timeout=60) as response:
            final_url = response.geturl()
            if urllib.parse.urlsplit(final_url).scheme != "https":
                raise ValueError(f"redirected to a non-HTTPS URL: {final_url}")

            raw_total = response.headers.get("Content-Length")
            total_bytes = int(raw_total) if raw_total and raw_total.isdigit() else -1
            if max_bytes is not None and total_bytes > max_bytes:
                raise ValueError(
                    f"{label} is larger than the {max_bytes} byte limit"
                )

            downloaded = 0
            with open(dest, "wb") as out:
                while True:
                    chunk = response.read(_IO_CHUNK)
                    if not chunk:
                        break
                    downloaded += len(chunk)
                    if max_bytes is not None and downloaded > max_bytes:
                        raise ValueError(
                            f"{label} exceeded the {max_bytes} byte limit"
                        )
                    out.write(chunk)
                    mb = downloaded / (1024 * 1024)
                    if total_bytes > 0:
                        total_mb = total_bytes / (1024 * 1024)
                        sys.stdout.write(f"\r{label}: {mb:.1f}MB / {total_mb:.1f}MB")
                    else:
                        sys.stdout.write(f"\r{label}: {mb:.1f}MB")
                    sys.stdout.flush()
        sys.stdout.write("\n")

        if expected_sha256:
            sys.stdout.write(f"Verifying checksum for {label}...\n")
            hasher = hashlib.sha256()
            with open(dest, "rb") as f:
                for chunk in iter(lambda: f.read(_IO_CHUNK), b""):
                    hasher.update(chunk)
            actual_sha256 = hasher.hexdigest().upper()
            if actual_sha256 != expected_sha256.upper():
                colored_log(
                    "error",
                    f"Checksum verification failed for {label}! Expected {expected_sha256}, got {actual_sha256}.",
                )
                os.unlink(dest)
                return False
            colored_log("success", "Checksum verified successfully.")

        return True
    except KeyboardInterrupt:
        sys.stdout.write("\n")
        colored_log("warning", f"{label} interrupted by user.")
        return False
    except Exception as e:
        log_error(f"Failed to download {url}", e)
        return False


def extract_local_zip(
    zip_path: str, extract_to: str, subdir: str | None = None
) -> bool:
    try:
        colored_log("info", f"Extracting {os.path.basename(zip_path)}...")
        os.makedirs(extract_to, exist_ok=True)

        with zipfile.ZipFile(zip_path, "r") as zf:
            total_bytes = sum(zi.file_size for zi in zf.infolist())
            if total_bytes > _MAX_EXTRACT_BYTES:
                colored_log(
                    "error",
                    "Refusing to extract an archive that expands beyond 2 GB.",
                )
                return False
            for member in zf.namelist():
                if subdir and not member.startswith(subdir):
                    continue
                rel_path = member[len(subdir):].lstrip("/") if subdir else member
                if not rel_path:
                    continue
                target = os.path.join(extract_to, rel_path)
                root_path = os.path.realpath(extract_to)
                target_path = os.path.realpath(target)
                try:
                    inside_root = (
                        os.path.commonpath([root_path, target_path]) == root_path
                    )
                except ValueError:
                    inside_root = False
                if not inside_root:
                    colored_log(
                        "error",
                        f"Refusing unsafe archive path: {safe_text(member)}",
                    )
                    return False
                if member.endswith("/"):
                    os.makedirs(target, exist_ok=True)
                else:
                    parent = os.path.dirname(target)
                    if parent:
                        os.makedirs(parent, exist_ok=True)
                    with zf.open(member) as src, open(target, "wb") as dst:
                        shutil.copyfileobj(src, dst, _IO_CHUNK)

        colored_log("success", f"Extracted '{os.path.basename(zip_path)}'.")
        return True
    except KeyboardInterrupt:
        colored_log("warning", "Extraction interrupted by user.")
        return False
    except Exception as e:
        log_error(f"Failed to extract {zip_path}", e)
        return False


def download_wordlist(url: str, dest: str) -> bool:
    """Download to a sibling temp file, then replace the old list atomically.

    A dropped connection must never truncate or delete the wordlist that is
    already on disk; the next run can simply retry the update. The temp name
    is random so a predictable ``.part`` path cannot be pre-created as a
    symlink by another local user.
    """
    tmp_path = None
    try:
        tmp_dir = os.path.dirname(os.path.abspath(dest)) or "."
        fd, tmp_path = tempfile.mkstemp(
            prefix=f".{os.path.basename(dest)}.", suffix=".part", dir=tmp_dir
        )
        os.close(fd)
        if not download_with_progress(
            url,
            tmp_path,
            "Downloading wordlist",
            headers={"Accept": "text/plain"},
            max_bytes=_MAX_WORDLIST_BYTES,
        ):
            return False
        if not os.path.exists(tmp_path) or os.path.getsize(tmp_path) == 0:
            colored_log("error", "Downloaded wordlist is empty; keeping the old one.")
            return False
        os.replace(tmp_path, dest)
        colored_log("success", f"Wordlist ready: {dest}")
        return True
    except OSError as e:
        log_error(f"Failed to save wordlist to {dest}", e)
        return False
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def download_and_extract_zip(
    url: str,
    extract_to: str,
    subdir: str | None = None,
    expected_sha256: str | None = None,
) -> bool:
    tmp_path = None
    try:
        colored_log("info", "Downloading aircrack-ng for Windows...")
        colored_log(
            "info", "The aircrack-ng server can be slow; this may take a few minutes."
        )
        with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
            tmp_path = tmp.name

        if not download_with_progress(
            url, tmp_path, "Downloading aircrack-ng", expected_sha256
        ):
            return False

        colored_log("info", "Extracting...")
        return extract_local_zip(tmp_path, extract_to, subdir)

    except Exception as e:
        log_error("Failed to download/extract aircrack-ng", e)
        colored_log(
            "error", "Failed to set up aircrack-ng. Check your internet connection."
        )
        return False
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def format_file_size(size_bytes: int) -> str:
    mb = size_bytes / (1024 * 1024)
    if mb >= 1024:
        gb = mb / 1024
        return f"{gb:,.1f} GB"
    return f"{mb:,.1f} MB"
