from __future__ import annotations

import re
from datetime import datetime, timezone

import pytest

from uploadguard.names import generate_object_key, is_safe_relative_path, safe_display_name


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("report.pdf", "report.pdf"),
        ("../../etc/passwd", "passwd"),
        ("..\\..\\windows\\win.ini", "win.ini"),
        ("/var/www/html/index.php", "index.php"),
        ("  spaced   name .txt  ", "spaced name .txt"),
        ("a\x00b.png", "ab.png"),
        ("line\r\nbreak.txt", "linebreak.txt"),
        ("invoice\u202egnp.exe", "invoicegnp.exe"),
        ("zero\u200bwidth.png", "zerowidth.png"),
        ('bad<>:"|?*.png', "bad_______.png"),
        (".htaccess", "htaccess"),
        ("trailing.dots...", "trailing.dots"),
        ("CON.txt", "_CON.txt"),
        ("lpt1", "_lpt1"),
        ("", "file"),
        ("..", "file"),
        ("/", "file"),
    ],
)
def test_safe_display_name(raw, expected):
    assert safe_display_name(raw) == expected


def test_safe_display_name_normalizes_nfc():
    decomposed = "cafe\u0301.txt"
    assert safe_display_name(decomposed) == "caf\u00e9.txt"


def test_safe_display_name_keeps_extension_when_truncating():
    name = "a" * 300 + ".pdf"
    out = safe_display_name(name, max_length=50)
    assert len(out) == 50
    assert out.endswith(".pdf")


def test_safe_display_name_custom_fallback():
    assert safe_display_name("...", fallback="upload") == "upload"


def test_safe_display_name_type_error():
    with pytest.raises(TypeError):
        safe_display_name(b"bytes.txt")


def test_safe_display_name_rejects_tiny_limit():
    with pytest.raises(ValueError):
        safe_display_name("a.txt", max_length=3)


FIXED = datetime(2026, 12, 30, 5, 0, tzinfo=timezone.utc)
TOKEN = "0123456789abcdef0123456789abcdef"


def test_generate_object_key_format():
    key = generate_object_key("acme", ".png", now=FIXED, token=TOKEN)
    assert key == f"quarantine/acme/2026/12/{TOKEN}.png"


def test_generate_object_key_random_token():
    a = generate_object_key("acme", ".pdf")
    b = generate_object_key("acme", ".pdf")
    assert a != b
    assert re.match(r"^quarantine/acme/\d{4}/\d{2}/[a-f0-9]{32}\.pdf$", a)


def test_generate_object_key_nested_prefix():
    key = generate_object_key("acme", ".png", prefix="env-prod/quarantine", now=FIXED, token=TOKEN)
    assert key.startswith("env-prod/quarantine/acme/")


@pytest.mark.parametrize("tenant", ["", "ACME", "../x", "a/b", "-lead", "a" * 64, "a b"])
def test_generate_object_key_bad_tenant(tenant):
    with pytest.raises(ValueError):
        generate_object_key(tenant, ".png")


@pytest.mark.parametrize("ext", ["png", ".PNG", ".php.png", ".", ".toolongextension", "./png"])
def test_generate_object_key_bad_extension(ext):
    with pytest.raises(ValueError):
        generate_object_key("acme", ext)


@pytest.mark.parametrize("prefix", ["", "/abs", "a//b", "../up", "UP"])
def test_generate_object_key_bad_prefix(prefix):
    with pytest.raises(ValueError):
        generate_object_key("acme", ".png", prefix=prefix)


def test_generate_object_key_bad_token():
    with pytest.raises(ValueError):
        generate_object_key("acme", ".png", token="../../x")


@pytest.mark.parametrize("path", ["a.txt", "dir/a.txt", "./a.txt", "dir/", "a/b/c/d.png"])
def test_safe_relative_paths(path):
    assert is_safe_relative_path(path)


@pytest.mark.parametrize(
    "path",
    [
        "",
        "/etc/passwd",
        "\\windows\\system32",
        "../a.txt",
        "a/../../b",
        "a\\..\\..\\b",
        "C:/x.txt",
        "c:x.txt",
        "a\x00b",
        ".",
        "./",
    ],
)
def test_unsafe_relative_paths(path):
    assert not is_safe_relative_path(path)


def test_unsafe_relative_path_non_string():
    assert not is_safe_relative_path(None)
