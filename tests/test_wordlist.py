import os
from pathlib import Path

import src.io as io
from src.config import WORDLIST_CHECK_INTERVAL_SECONDS
from src.setup import _mark_wordlist_checked, _wordlist_check_due


def test_wordlist_check_is_throttled(tmp_path):
    etag = tmp_path / "wordlist.etag"
    assert _wordlist_check_due(str(etag))

    etag.write_text("etag")
    os.utime(etag, (1000, 1000))
    assert not _wordlist_check_due(str(etag), now=1000 + 60)
    assert _wordlist_check_due(str(etag), now=1000 + WORDLIST_CHECK_INTERVAL_SECONDS + 1)


def test_mark_wordlist_checked_updates_timestamp(tmp_path):
    etag = tmp_path / "wordlist.etag"
    etag.write_text("old")
    os.utime(etag, (1000, 1000))

    _mark_wordlist_checked(str(etag), "new")
    assert etag.read_text() == "new"
    assert os.path.getmtime(etag) > 1000


def test_download_wordlist_keeps_old_file_when_download_fails(tmp_path, monkeypatch):
    dest = tmp_path / "wifi-wordlist.txt"
    dest.write_text("old wordlist")

    monkeypatch.setattr(io, "download_with_progress", lambda *a, **k: False)

    assert io.download_wordlist("https://example.com/wl", str(dest)) is False
    assert dest.read_text() == "old wordlist"
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".part")]


def test_download_wordlist_replaces_file_atomically(tmp_path, monkeypatch):
    dest = tmp_path / "wifi-wordlist.txt"
    dest.write_text("old wordlist")

    def fake_download(url, tmp_path, *args, **kwargs):
        Path(tmp_path).write_text("new wordlist")
        return True

    monkeypatch.setattr(io, "download_with_progress", fake_download)

    assert io.download_wordlist("https://example.com/wl", str(dest)) is True
    assert dest.read_text() == "new wordlist"
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".part")]


def test_download_sets_user_agent(tmp_path, monkeypatch):
    captured = {}

    def fake_urlopen(request, timeout):
        captured["user_agent"] = request.get_header("User-agent")
        return _FakeResponse(b"payload", "https://example.com/file")

    monkeypatch.setattr(io.urllib.request, "urlopen", fake_urlopen)

    assert io.download_with_progress("https://example.com/file", str(tmp_path / "f"))
    assert "handshakeCracker" in captured["user_agent"]


class _FakeResponse:
    def __init__(self, data: bytes, final_url: str):
        self.headers = {"Content-Length": str(len(data))}
        self._data = data
        self._final_url = final_url

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def geturl(self):
        return self._final_url

    def read(self, _size):
        data, self._data = self._data, b""
        return data


def test_download_rejects_http_redirect_without_touching_dest(tmp_path, monkeypatch):
    dest = tmp_path / "file"

    def fake_urlopen(_request, timeout):
        return _FakeResponse(b"payload", "http://example.com/file")

    monkeypatch.setattr(io.urllib.request, "urlopen", fake_urlopen)

    assert io.download_with_progress("https://example.com/file", str(dest)) is False
    assert not dest.exists()


def test_download_rejects_file_above_size_limit(tmp_path, monkeypatch):
    dest = tmp_path / "file"

    def fake_urlopen(_request, timeout):
        return _FakeResponse(b"x" * 2048, "https://example.com/file")

    monkeypatch.setattr(io.urllib.request, "urlopen", fake_urlopen)

    assert io.download_with_progress("https://example.com/file", str(dest), max_bytes=1024) is False
    assert not dest.exists()
