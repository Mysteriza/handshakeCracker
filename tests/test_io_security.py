import zipfile

from src.io import extract_local_zip


def test_extract_local_zip_rejects_path_traversal(tmp_path):
    archive = tmp_path / "evil.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("../escaped.txt", "owned")

    dest = tmp_path / "bin"
    assert extract_local_zip(str(archive), str(dest)) is False
    assert not (tmp_path / "escaped.txt").exists()


def test_extract_local_zip_allows_subdir_files(tmp_path):
    archive = tmp_path / "safe.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("tool/bin/aircrack-ng.exe", "binary")

    dest = tmp_path / "bin"
    assert extract_local_zip(str(archive), str(dest), "tool/bin") is True
    assert (dest / "aircrack-ng.exe").read_text() == "binary"
