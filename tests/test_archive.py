from __future__ import annotations

import io
import stat
import zipfile

import pytest

from conftest import make_zip
from uploadguard.archive import ArchiveError, ZipLimits, check_entries, safe_extract


def info(name: str, file_size: int = 10, compress_size: int = 10, mode: int = 0, flags: int = 0):
    zi = zipfile.ZipInfo(name)
    zi.file_size = file_size
    zi.compress_size = compress_size
    zi.external_attr = mode << 16
    zi.flag_bits = flags
    return zi


def raw_zip(name: str, data: bytes = b"x", mode: int | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zi = zipfile.ZipInfo(name)
        if mode is not None:
            zi.external_attr = mode << 16
        zf.writestr(zi, data)
    return buf.getvalue()


def test_extracts_plain_archive(tmp_path):
    data = make_zip({"a.txt": b"one", "docs/b.txt": b"two", "docs/deep/c.txt": b"three"})
    out = safe_extract(io.BytesIO(data), tmp_path / "out")
    assert sorted(out) == ["a.txt", "docs/b.txt", "docs/deep/c.txt"]
    assert (tmp_path / "out" / "docs" / "deep" / "c.txt").read_bytes() == b"three"


def test_extracts_from_path(tmp_path):
    zpath = tmp_path / "in.zip"
    zpath.write_bytes(make_zip({"a.txt": b"1"}))
    assert safe_extract(zpath, tmp_path / "out") == ["a.txt"]


def test_directory_entries(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("emptydir/", b"")
        zf.writestr("emptydir/a.txt", b"a")
    assert safe_extract(io.BytesIO(buf.getvalue()), tmp_path / "o") == ["emptydir/a.txt"]


@pytest.mark.parametrize(
    "name", ["../evil.txt", "a/../../evil.txt", "/abs.txt", "..\\evil.txt", "C:/evil.txt"]
)
def test_rejects_traversal(tmp_path, name):
    data = raw_zip(name)
    with pytest.raises(ArchiveError) as exc:
        safe_extract(io.BytesIO(data), tmp_path / "out")
    assert exc.value.code == "unsafe-path"
    assert not (tmp_path / "evil.txt").exists()


def test_rejects_symlink(tmp_path):
    data = raw_zip("link", b"/etc/passwd", mode=stat.S_IFLNK | 0o777)
    with pytest.raises(ArchiveError) as exc:
        safe_extract(io.BytesIO(data), tmp_path / "out")
    assert exc.value.code == "symlink-entry"


def test_rejects_special_file():
    with pytest.raises(ArchiveError) as exc:
        check_entries([info("fifo", mode=stat.S_IFIFO | 0o644)], ZipLimits())
    assert exc.value.code == "special-file"


def test_rejects_encrypted_entry():
    with pytest.raises(ArchiveError) as exc:
        check_entries([info("a.txt", flags=0x1)], ZipLimits())
    assert exc.value.code == "encrypted-entry"


def test_rejects_too_many_entries(tmp_path):
    data = make_zip({f"f{i}.txt": b"x" for i in range(11)})
    with pytest.raises(ArchiveError) as exc:
        safe_extract(io.BytesIO(data), tmp_path / "out", ZipLimits(max_entries=10))
    assert exc.value.code == "too-many-entries"


def test_rejects_high_ratio(tmp_path):
    data = make_zip({"zeros.bin": b"\x00" * 2_000_000})
    with pytest.raises(ArchiveError) as exc:
        safe_extract(io.BytesIO(data), tmp_path / "out")
    assert exc.value.code == "ratio-exceeded"
    assert list((tmp_path / "out").iterdir()) == []


def test_ratio_limit_is_configurable(tmp_path):
    data = make_zip({"zeros.bin": b"\x00" * 200_000})
    out = safe_extract(io.BytesIO(data), tmp_path / "out", ZipLimits(max_ratio=10_000))
    assert out == ["zeros.bin"]


def test_rejects_zero_compressed_size_with_content():
    with pytest.raises(ArchiveError) as exc:
        check_entries([info("a.bin", file_size=100, compress_size=0)], ZipLimits())
    assert exc.value.code == "ratio-exceeded"


def test_rejects_large_entry(tmp_path):
    data = make_zip({"big.bin": b"x" * 5000}, compression=zipfile.ZIP_STORED)
    with pytest.raises(ArchiveError) as exc:
        safe_extract(io.BytesIO(data), tmp_path / "out", ZipLimits(max_entry_size=4096))
    assert exc.value.code == "entry-too-large"


def test_rejects_large_total(tmp_path):
    data = make_zip({f"f{i}.bin": b"y" * 1000 for i in range(5)}, compression=zipfile.ZIP_STORED)
    with pytest.raises(ArchiveError) as exc:
        safe_extract(io.BytesIO(data), tmp_path / "out", ZipLimits(max_total_size=3000))
    assert exc.value.code == "total-too-large"


def test_streaming_size_check_catches_lying_header(tmp_path, monkeypatch):
    import uploadguard.archive as archive

    data = make_zip({"a.bin": b"z" * 3000}, compression=zipfile.ZIP_STORED)
    monkeypatch.setattr(archive, "check_entries", lambda infos, limits: None)
    with pytest.raises(ArchiveError) as exc:
        safe_extract(io.BytesIO(data), tmp_path / "out", ZipLimits(max_entry_size=1000))
    assert exc.value.code == "entry-too-large"
    assert not (tmp_path / "out" / "a.bin").exists()


@pytest.mark.parametrize("name", ["inner.zip", "x.tar", "x.TGZ", "lib.jar"])
def test_rejects_nested_archive_by_extension(tmp_path, name):
    data = make_zip({name: b"not really an archive"})
    with pytest.raises(ArchiveError) as exc:
        safe_extract(io.BytesIO(data), tmp_path / "out")
    assert exc.value.code == "nested-archive"


def test_rejects_nested_archive_by_magic(tmp_path):
    inner = make_zip({"a.txt": b"a"})
    data = make_zip({"innocent.dat": inner}, compression=zipfile.ZIP_STORED)
    with pytest.raises(ArchiveError) as exc:
        safe_extract(io.BytesIO(data), tmp_path / "out")
    assert exc.value.code == "nested-archive"
    assert not (tmp_path / "out" / "innocent.dat").exists()


def test_nested_allowed_when_configured(tmp_path):
    inner = make_zip({"a.txt": b"a"})
    data = make_zip({"inner.zip": inner}, compression=zipfile.ZIP_STORED)
    limits = ZipLimits(allow_nested_archives=True)
    assert safe_extract(io.BytesIO(data), tmp_path / "out", limits) == ["inner.zip"]


def test_rejects_duplicate_names_case_insensitive(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("Readme.txt", b"1")
        zf.writestr("README.TXT", b"2")
    with pytest.raises(ArchiveError) as exc:
        safe_extract(io.BytesIO(buf.getvalue()), tmp_path / "out")
    assert exc.value.code == "duplicate-entry"


def test_extension_allowlist(tmp_path):
    data = make_zip({"a.csv": b"1", "b.exe": b"MZ"})
    limits = ZipLimits(allowed_extensions=frozenset({".csv"}))
    with pytest.raises(ArchiveError) as exc:
        safe_extract(io.BytesIO(data), tmp_path / "out", limits)
    assert exc.value.code == "extension-not-allowed"


def test_never_overwrites_existing_file(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "a.txt").write_bytes(b"original")
    data = make_zip({"a.txt": b"replaced"})
    with pytest.raises(ArchiveError) as exc:
        safe_extract(io.BytesIO(data), out)
    assert exc.value.code == "target-exists"
    assert (out / "a.txt").read_bytes() == b"original"


def test_cleanup_removes_partial_output(tmp_path):
    data = make_zip(
        {"ok/one.txt": b"1", "ok/two.txt": b"2", "bad.bin": b"x" * 5000},
        compression=zipfile.ZIP_STORED,
    )
    out = tmp_path / "out"
    with pytest.raises(ArchiveError):
        safe_extract(io.BytesIO(data), out, ZipLimits(max_entry_size=4096))
    assert list(out.iterdir()) == []


def test_symlinked_parent_inside_dest_is_caught(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (out / "escape").symlink_to(outside, target_is_directory=True)
    data = make_zip({"escape/pwned.txt": b"x"})
    with pytest.raises(ArchiveError) as exc:
        safe_extract(io.BytesIO(data), out)
    assert exc.value.code == "unsafe-path"
    assert not (outside / "pwned.txt").exists()


def test_not_a_zip(tmp_path):
    with pytest.raises(ArchiveError) as exc:
        safe_extract(io.BytesIO(b"this is not a zip"), tmp_path / "out")
    assert exc.value.code == "not-a-zip"


def test_corrupt_crc(tmp_path):
    data = bytearray(make_zip({"a.txt": b"hello world"}, compression=zipfile.ZIP_STORED))
    idx = data.find(b"hello world")
    data[idx] = ord("j")
    with pytest.raises(ArchiveError) as exc:
        safe_extract(io.BytesIO(bytes(data)), tmp_path / "out")
    assert exc.value.code == "corrupt"
    assert not (tmp_path / "out" / "a.txt").exists()


def test_error_message_contains_code():
    err = ArchiveError("unsafe-path", "'../x'")
    assert str(err).startswith("unsafe-path")
    assert str(ArchiveError("corrupt")) == "corrupt"
