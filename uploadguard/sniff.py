"""Magic byte sniffing for a short allowlist of formats (FU-05 to FU-08).

The sniffer is stricter than most readers on purpose. A PDF must start with
%PDF-, not carry it somewhere in the first kilobyte. If a file needs leniency to
pass, it should go to a human, not through the pipeline.
"""

from __future__ import annotations

import io
import posixpath
import zipfile
from dataclasses import dataclass

FORMATS: dict[str, dict[str, tuple[str, ...]]] = {
    "png": {"extensions": (".png",), "mime": ("image/png",)},
    "jpeg": {"extensions": (".jpg", ".jpeg"), "mime": ("image/jpeg",)},
    "gif": {"extensions": (".gif",), "mime": ("image/gif",)},
    "webp": {"extensions": (".webp",), "mime": ("image/webp",)},
    "pdf": {"extensions": (".pdf",), "mime": ("application/pdf",)},
    "zip": {"extensions": (".zip",), "mime": ("application/zip", "application/x-zip-compressed")},
    "docx": {
        "extensions": (".docx",),
        "mime": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document",),
    },
    "xlsx": {
        "extensions": (".xlsx",),
        "mime": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",),
    },
    "pptx": {
        "extensions": (".pptx",),
        "mime": ("application/vnd.openxmlformats-officedocument.presentationml.presentation",),
    },
    "mp4": {"extensions": (".mp4",), "mime": ("video/mp4",)},
}

_MP4_BRANDS = {b"isom", b"iso2", b"mp41", b"mp42", b"avc1"}
_OOXML_MARKERS = (
    ("docx", "word/document.xml"),
    ("xlsx", "xl/workbook.xml"),
    ("pptx", "ppt/presentation.xml"),
)
_MARKUP_TOKENS = (b"<svg", b"<html", b"<!doctype html", b"<script", b"<?xml", b"<body", b"<iframe")


def _ooxml_kind(data: bytes) -> str | None:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = set(zf.namelist())
    except (zipfile.BadZipFile, ValueError, OSError):
        return None
    if "[Content_Types].xml" not in names:
        return None
    for kind, marker in _OOXML_MARKERS:
        if marker in names:
            return kind
    return None


def sniff(data: bytes) -> str | None:
    """Return the format key for data, or None if it is not on the allowlist.

    Pass the whole file when OOXML detection matters. With only a header, an
    Office file is reported as zip.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes")
    data = bytes(data)
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    if data.startswith(b"%PDF-"):
        return "pdf"
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return _ooxml_kind(data) or "zip"
    if len(data) >= 12 and data[4:8] == b"ftyp" and data[8:12] in _MP4_BRANDS:
        return "mp4"
    return None


def looks_like_markup(data: bytes, window: int = 1024) -> bool:
    """True if the start of data looks like HTML, SVG, or XML.

    Browsers sniff. A file that passes a type check but starts with <svg or
    <html can still render as a document if it is ever served without nosniff.
    """
    head = bytes(data[:window]).lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    if not head.startswith(b"<"):
        return False
    return any(token in head for token in _MARKUP_TOKENS)


def _extension(filename: str) -> str:
    base = posixpath.basename(filename.replace("\\", "/"))
    _, ext = posixpath.splitext(base)
    return ext.lower()


def _media_type(declared: str) -> str:
    return declared.split(";", 1)[0].strip().lower()


@dataclass(frozen=True)
class SniffResult:
    detected: str | None
    problems: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.problems


def check_file(
    data: bytes,
    filename: str,
    declared_type: str | None,
    allowed: set[str] | frozenset[str],
    require_extension_match: bool = True,
    require_content_type_match: bool = True,
) -> SniffResult:
    """Compare magic bytes, extension, and Content-Type against an allowlist.

    The detected type is the only one the server should act on. Extension and
    Content-Type are client input and only get checked for agreement.
    """
    problems: list[str] = []
    unknown = set(allowed) - set(FORMATS)
    if unknown:
        raise ValueError(f"unknown format keys in allowlist: {sorted(unknown)}")
    detected = sniff(data)
    if looks_like_markup(data):
        problems.append("markup-content")
    if detected is None:
        problems.append("unknown-type")
    elif detected not in allowed:
        problems.append("not-allowed")
    if detected is not None:
        spec = FORMATS[detected]
        ext = _extension(filename)
        if require_extension_match:
            if not ext:
                problems.append("no-extension")
            elif ext not in spec["extensions"]:
                problems.append("extension-mismatch")
        declared_ok = bool(declared_type) and _media_type(declared_type) in spec["mime"]
        if require_content_type_match and not declared_ok:
            problems.append("content-type-mismatch")
    return SniffResult(detected=detected, problems=tuple(problems))
