import os
import stat

import pytest

import src.config as config

pytestmark = pytest.mark.skipif(
    not hasattr(os, "getuid"), reason="POSIX ownership check"
)


def _reset_fallback_root(monkeypatch, tmp_path):
    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    monkeypatch.setattr(config.tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.setattr(config, "_FALLBACK_ROOT", None)
    return tmp_path / f"handshakeCracker-{os.getuid()}"


def test_fallback_root_is_private_and_stable(tmp_path, monkeypatch):
    expected = _reset_fallback_root(monkeypatch, tmp_path)

    root = config._fallback_root()

    assert root == str(expected)
    assert stat.S_IMODE(os.stat(root).st_mode) == 0o700
    assert config._fallback_root() == root


def test_fallback_root_rejects_unsafe_existing_dir(tmp_path, monkeypatch):
    candidate = _reset_fallback_root(monkeypatch, tmp_path)
    candidate.mkdir()
    os.chmod(candidate, 0o755)

    root = config._fallback_root()

    assert root != str(candidate)
    assert stat.S_IMODE(os.stat(root).st_mode) == 0o700
