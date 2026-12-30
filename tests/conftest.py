"""Fixtures built in code. Nothing here is real malware or a real exploit file."""

from __future__ import annotations

import io
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + b"\x00" * 32
JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + b"\x00" * 32
GIF = b"GIF89a" + b"\x01\x00\x01\x00" + b"\x00" * 16
WEBP = b"RIFF\x24\x00\x00\x00WEBPVP8 " + b"\x00" * 24
PDF = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<<>>\nendobj\n"
MP4 = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2"


def make_zip(entries: dict[str, bytes], compression: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compression) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def make_ooxml(kind: str) -> bytes:
    marker = {
        "docx": "word/document.xml",
        "xlsx": "xl/workbook.xml",
        "pptx": "ppt/presentation.xml",
    }[kind]
    return make_zip({"[Content_Types].xml": b"<Types/>", marker: b"<x/>"})


@pytest.fixture
def samples() -> dict[str, bytes]:
    return {
        "png": PNG,
        "jpeg": JPEG,
        "gif": GIF,
        "webp": WEBP,
        "pdf": PDF,
        "mp4": MP4,
        "zip": make_zip({"a.txt": b"hello"}),
        "docx": make_ooxml("docx"),
        "xlsx": make_ooxml("xlsx"),
        "pptx": make_ooxml("pptx"),
    }
