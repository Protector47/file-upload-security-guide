from __future__ import annotations

import pytest

from conftest import JPEG, PDF, PNG, make_ooxml, make_zip
from uploadguard.sniff import FORMATS, check_file, looks_like_markup, sniff


@pytest.mark.parametrize(
    "kind", ["png", "jpeg", "gif", "webp", "pdf", "mp4", "zip", "docx", "xlsx", "pptx"]
)
def test_sniff_detects_allowlisted_formats(samples, kind):
    assert sniff(samples[kind]) == kind


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"hello world",
        b"MZ\x90\x00\x03\x00\x00\x00",
        b"\x7fELF\x02\x01\x01",
        b"#!/bin/sh\necho hi\n",
        b"<?php echo 1; ?>",
        b"RIFF\x00\x00\x00\x00WAVEfmt ",
        b"\x00\x00\x00\x18ftypqt  ",
        b" %PDF-1.7",
    ],
)
def test_sniff_rejects_other_content(data):
    assert sniff(data) is None


def test_sniff_requires_bytes():
    with pytest.raises(TypeError):
        sniff("not bytes")


def test_sniff_accepts_bytearray():
    assert sniff(bytearray(PNG)) == "png"


def test_zip_without_content_types_is_plain_zip():
    assert sniff(make_zip({"word/document.xml": b"<x/>"})) == "zip"


def test_ooxml_header_only_reports_zip():
    assert sniff(make_ooxml("docx")[:64]) == "zip"


@pytest.mark.parametrize(
    "data",
    [
        b"<svg xmlns='http://www.w3.org/2000/svg'></svg>",
        b"<!DOCTYPE html><html></html>",
        b"\xef\xbb\xbf  <html>",
        b"<?xml version='1.0'?><root/>",
        b"\n\n<script>1</script>",
    ],
)
def test_markup_detected(data):
    assert looks_like_markup(data)


@pytest.mark.parametrize("data", [PNG, PDF, b"plain text", b"<notmarkup>"])
def test_markup_not_detected(data):
    assert not looks_like_markup(data)


def test_check_file_happy_path():
    result = check_file(PNG, "photo.PNG", "image/png", {"png", "jpeg"})
    assert result.ok
    assert result.detected == "png"


def test_check_file_content_type_parameters_ignored():
    assert check_file(PNG, "a.png", "image/png; charset=binary", {"png"}).ok


def test_check_file_extension_mismatch():
    result = check_file(JPEG, "photo.png", "image/jpeg", {"jpeg"})
    assert result.problems == ("extension-mismatch",)


def test_check_file_double_extension_uses_last():
    result = check_file(PNG, "shell.php.png", "image/png", {"png"})
    assert result.ok


def test_check_file_content_type_mismatch():
    result = check_file(PNG, "a.png", "image/jpeg", {"png"})
    assert "content-type-mismatch" in result.problems


def test_check_file_missing_content_type():
    result = check_file(PNG, "a.png", None, {"png"})
    assert "content-type-mismatch" in result.problems


def test_check_file_not_allowed_type():
    result = check_file(PDF, "a.pdf", "application/pdf", {"png"})
    assert "not-allowed" in result.problems


def test_check_file_unknown_type():
    result = check_file(b"hello", "a.png", "image/png", {"png"})
    assert result.problems == ("unknown-type",)
    assert result.detected is None


def test_check_file_no_extension():
    result = check_file(PNG, "photo", "image/png", {"png"})
    assert "no-extension" in result.problems


def test_check_file_relaxed_matching():
    result = check_file(
        PNG,
        "photo",
        None,
        {"png"},
        require_extension_match=False,
        require_content_type_match=False,
    )
    assert result.ok


def test_check_file_windows_path_extension():
    assert check_file(PNG, "C:\\Users\\me\\a.png", "image/png", {"png"}).ok


def test_check_file_rejects_svg_claiming_png():
    svg = b"<svg xmlns='http://www.w3.org/2000/svg'><script>1</script></svg>"
    result = check_file(svg, "logo.png", "image/png", {"png"})
    assert "markup-content" in result.problems
    assert "unknown-type" in result.problems


def test_check_file_unknown_allowlist_key():
    with pytest.raises(ValueError):
        check_file(PNG, "a.png", "image/png", {"svg"})


def test_every_format_has_extension_and_mime():
    for spec in FORMATS.values():
        assert spec["extensions"]
        assert spec["mime"]
        assert all(e.startswith(".") and e == e.lower() for e in spec["extensions"])
