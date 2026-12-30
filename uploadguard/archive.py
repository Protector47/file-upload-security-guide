"""Safe zip extraction (FU-30 to FU-33).

Rules: check every entry before writing anything, trust no size in the
headers, count real bytes while streaming, and clean up on any failure.
"""

from __future__ import annotations

import contextlib
import posixpath
import stat
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from uploadguard.names import is_safe_relative_path

_ARCHIVE_EXTENSIONS = frozenset(
    {
        ".zip",
        ".jar",
        ".war",
        ".ear",
        ".apk",
        ".7z",
        ".rar",
        ".tar",
        ".gz",
        ".tgz",
        ".bz2",
        ".xz",
        ".zst",
    }
)
_ARCHIVE_MAGIC = (b"PK\x03\x04", b"\x1f\x8b", b"7z\xbc\xaf\x27\x1c", b"Rar!", b"BZh", b"\xfd7zXZ")
_CHUNK = 64 * 1024


class ArchiveError(Exception):
    """Raised when an archive breaks a limit. code is stable for logging."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


@dataclass(frozen=True)
class ZipLimits:
    max_entries: int = 1000
    max_entry_size: int = 50 * 1024 * 1024
    max_total_size: int = 200 * 1024 * 1024
    max_ratio: float = 100.0
    allow_nested_archives: bool = False
    allowed_extensions: frozenset[str] | None = None


def check_entries(infos: list[zipfile.ZipInfo], limits: ZipLimits) -> None:
    """Validate central directory metadata. Raises ArchiveError on the first problem."""
    if len(infos) > limits.max_entries:
        raise ArchiveError("too-many-entries", f"{len(infos)} > {limits.max_entries}")
    seen: set[str] = set()
    declared_total = 0
    for info in infos:
        name = info.filename
        if not is_safe_relative_path(name):
            raise ArchiveError("unsafe-path", repr(name))
        key = posixpath.normpath(name.replace("\\", "/")).casefold()
        if key in seen:
            raise ArchiveError("duplicate-entry", repr(name))
        seen.add(key)
        if info.flag_bits & 0x1:
            raise ArchiveError("encrypted-entry", repr(name))
        mode = (info.external_attr >> 16) & 0o170000
        if mode == stat.S_IFLNK:
            raise ArchiveError("symlink-entry", repr(name))
        if mode and mode not in (stat.S_IFREG, stat.S_IFDIR):
            raise ArchiveError("special-file", repr(name))
        if info.is_dir():
            continue
        if info.file_size > limits.max_entry_size:
            raise ArchiveError("entry-too-large", repr(name))
        if info.file_size > 0:
            if info.compress_size <= 0:
                raise ArchiveError("ratio-exceeded", repr(name))
            if info.file_size / info.compress_size > limits.max_ratio:
                raise ArchiveError("ratio-exceeded", repr(name))
        declared_total += info.file_size
        if declared_total > limits.max_total_size:
            raise ArchiveError("total-too-large", f"{declared_total} > {limits.max_total_size}")
        ext = posixpath.splitext(name)[1].lower()
        if not limits.allow_nested_archives and ext in _ARCHIVE_EXTENSIONS:
            raise ArchiveError("nested-archive", repr(name))
        if limits.allowed_extensions is not None and ext not in limits.allowed_extensions:
            raise ArchiveError("extension-not-allowed", repr(name))


def safe_extract(
    source: str | Path | BinaryIO, dest: str | Path, limits: ZipLimits | None = None
) -> list[str]:
    """Extract a zip into dest and return the relative paths written.

    dest is created if missing. Existing files are never overwritten. On any
    error, every file and directory this call created is removed.
    """
    limits = limits or ZipLimits()
    dest_path = Path(dest)
    dest_path.mkdir(parents=True, exist_ok=True)
    dest_path = dest_path.resolve()
    created_files: list[Path] = []
    created_dirs: list[Path] = []
    written: list[str] = []
    try:
        zf = zipfile.ZipFile(source)
    except (zipfile.BadZipFile, OSError) as exc:
        raise ArchiveError("not-a-zip", str(exc)) from exc
    try:
        with zf:
            infos = zf.infolist()
            check_entries(infos, limits)
            total = 0
            for info in infos:
                rel = info.filename.replace("\\", "/")
                target = (dest_path / rel).resolve()
                if not target.is_relative_to(dest_path) or target == dest_path:
                    raise ArchiveError("unsafe-path", repr(info.filename))
                _make_dirs(target if info.is_dir() else target.parent, dest_path, created_dirs)
                if info.is_dir():
                    continue
                if target.exists():
                    raise ArchiveError("target-exists", rel)
                total = _copy_entry(zf, info, target, limits, total, created_files)
                written.append(target.relative_to(dest_path).as_posix())
    except ArchiveError:
        _cleanup(created_files, created_dirs)
        raise
    except (zipfile.BadZipFile, OSError, RuntimeError, EOFError) as exc:
        _cleanup(created_files, created_dirs)
        raise ArchiveError("corrupt", str(exc)) from exc
    return written


def _make_dirs(path: Path, root: Path, created: list[Path]) -> None:
    missing = []
    current = path
    while current != root and not current.exists():
        missing.append(current)
        current = current.parent
    for d in reversed(missing):
        d.mkdir()
        created.append(d)


def _copy_entry(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    target: Path,
    limits: ZipLimits,
    total: int,
    created: list[Path],
) -> int:
    size = 0
    first = True
    with zf.open(info) as src, open(target, "xb") as out:
        created.append(target)
        while True:
            chunk = src.read(_CHUNK)
            if not chunk:
                break
            if first:
                first = False
                if not limits.allow_nested_archives and chunk.startswith(_ARCHIVE_MAGIC):
                    raise ArchiveError("nested-archive", info.filename)
            size += len(chunk)
            total += len(chunk)
            if size > info.file_size or size > limits.max_entry_size:
                raise ArchiveError("entry-too-large", info.filename)
            if total > limits.max_total_size:
                raise ArchiveError("total-too-large", info.filename)
            out.write(chunk)
    return total


def _cleanup(files: list[Path], dirs: list[Path]) -> None:
    for f in reversed(files):
        with contextlib.suppress(OSError):
            f.unlink()
    for d in reversed(dirs):
        with contextlib.suppress(OSError):
            d.rmdir()
