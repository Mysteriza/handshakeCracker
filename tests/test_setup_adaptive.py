import os
import platform

import pytest

import src.hashcat.setup as hc_setup
from src.hashcat.setup import _hashcat_binary_names
from src.utils import find_7z


def test_hashcat_binary_names_per_os():
    assert _hashcat_binary_names("Windows") == ["hashcat.exe"]
    assert _hashcat_binary_names("Linux") == ["hashcat.bin", "hashcat"]


@pytest.mark.skipif(platform.system() == "Windows", reason="POSIX executable permissions")
def test_get_hashcat_path_finds_linux_release_binary(tmp_path, monkeypatch):
    version_dir = tmp_path / "bin" / f"hashcat-{hc_setup.HASHCAT_VERSION}"
    version_dir.mkdir(parents=True)
    binary = version_dir / "hashcat.bin"
    binary.write_text("#!/bin/sh\n")
    binary.chmod(0o644)

    monkeypatch.setattr(hc_setup, "BIN_DIR", str(tmp_path / "bin"))
    monkeypatch.setattr(hc_setup, "_hashcat_path_cache", None)
    monkeypatch.setattr(hc_setup, "_find_in_path", lambda _name: None)

    assert hc_setup.get_hashcat_path() == str(binary)
    assert os.access(binary, os.X_OK)


@pytest.mark.skipif(
    platform.system() == "Windows", reason="POSIX executable permissions"
)
def test_get_hashcat_path_prefers_local_copy_over_path(tmp_path, monkeypatch):
    version_dir = tmp_path / "bin" / f"hashcat-{hc_setup.HASHCAT_VERSION}"
    version_dir.mkdir(parents=True)
    local = version_dir / "hashcat.bin"
    local.write_text("#!/bin/sh\n")
    local.chmod(0o644)

    path_hit = tmp_path / "path-hashcat.bin"
    path_hit.write_text("#!/bin/sh\n")
    path_hit.chmod(0o755)

    monkeypatch.setattr(hc_setup, "BIN_DIR", str(tmp_path / "bin"))
    monkeypatch.setattr(hc_setup, "_hashcat_path_cache", None)
    monkeypatch.setattr(hc_setup, "_find_in_path", lambda _name: str(path_hit))

    assert hc_setup.get_hashcat_path() == str(local)
    assert os.access(path_hit, os.X_OK)


def test_find_7z_accepts_distro_specific_names(tmp_path, monkeypatch):
    for name in ("7z", "7za", "7zr", "7zz"):
        candidate = tmp_path / name
        candidate.write_text("")
        candidate.chmod(0o755)

    monkeypatch.setenv("PATH", str(tmp_path))
    assert find_7z() == str(tmp_path / "7z")

    (tmp_path / "7z").unlink()
    assert find_7z() == str(tmp_path / "7za")
