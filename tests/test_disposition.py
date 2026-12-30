from __future__ import annotations

import pytest

from uploadguard.disposition import content_disposition, download_headers


def test_ascii_name_attachment():
    assert content_disposition("report.pdf") == 'attachment; filename="report.pdf"'


def test_inline():
    assert content_disposition("a.png", inline=True) == 'inline; filename="a.png"'


def test_unicode_name_gets_filename_star():
    header = content_disposition("r\u00e9sum\u00e9.pdf")
    assert header.startswith('attachment; filename="resume.pdf"')
    assert "filename*=UTF-8''r%C3%A9sum%C3%A9.pdf" in header


def test_non_latin_falls_back():
    header = content_disposition("\u0631\u067e\u0648\u0631\u0679.pdf")
    assert 'filename="_____.pdf"' in header or 'filename="download"' in header
    assert "filename*=UTF-8''" in header


@pytest.mark.parametrize(
    "name",
    [
        'evil"; filename="x.html',
        "a\r\nSet-Cookie: x=1.txt",
        "a\\b.txt",
        "a;b.txt",
        "\u202etxt.exe",
    ],
)
def test_header_injection_is_neutralized(name):
    header = content_disposition(name)
    assert "\r" not in header and "\n" not in header
    fallback = header.split('filename="', 1)[1].split('"', 1)[0]
    assert '"' not in fallback and "\\" not in fallback and ";" not in fallback
    assert "\u202e" not in header


def test_empty_name_uses_download():
    assert content_disposition("") == 'attachment; filename="download"'


def test_download_headers_defaults():
    headers = download_headers("a.pdf", "application/pdf")
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Content-Disposition"].startswith("attachment;")
    assert "sandbox" in headers["Content-Security-Policy"]
    assert headers["Cache-Control"] == "private, no-store"


def test_inline_image_allowed():
    headers = download_headers("a.png", "image/png", inline=True)
    assert headers["Content-Disposition"].startswith("inline;")


@pytest.mark.parametrize("ctype", ["application/pdf", "text/plain", "image/svg+xml"])
def test_inline_downgraded_for_non_raster(ctype):
    headers = download_headers("a.bin", ctype, inline=True)
    assert headers["Content-Disposition"].startswith("attachment;")


@pytest.mark.parametrize(
    "ctype", ["text/html", "image/svg+xml", "application/xhtml+xml", "text/javascript", ""]
)
def test_active_types_become_octet_stream(ctype):
    assert download_headers("a", ctype)["Content-Type"] == "application/octet-stream"


def test_content_type_parameters_stripped():
    assert download_headers("a.png", "IMAGE/PNG; q=1")["Content-Type"] == "image/png"
