"""Display names and object keys (FU-09 to FU-14).

Two separate things, kept separate on purpose:

* The display name is what the user called the file. Clean it, store it as
  metadata, show it in the UI, use it in Content-Disposition.
* The object key is what storage sees. The server generates it. No part of it
  comes from the user's filename.
"""

from __future__ import annotations

import posixpath
import re
import unicodedata
import uuid
from datetime import datetime, timezone

_WINDOWS_RESERVED = (
    {"con", "prn", "aux", "nul"}
    | {f"com{i}" for i in range(1, 10)}
    | {f"lpt{i}" for i in range(1, 10)}
)
_REPLACE = set('<>:"|?*')
_TENANT_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_SEGMENT_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_EXT_RE = re.compile(r"^\.[a-z0-9]{1,10}$")
_TOKEN_RE = re.compile(r"^[a-f0-9]{32}$")
_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def safe_display_name(name: str, max_length: int = 120, fallback: str = "file") -> str:
    """Return a cleaned display name. Never use the result as a path."""
    if not isinstance(name, str):
        raise TypeError("name must be str")
    if max_length < 8:
        raise ValueError("max_length must be at least 8")
    name = unicodedata.normalize("NFC", name)
    name = name.replace("\\", "/").split("/")[-1]
    chars = []
    for ch in name:
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Cs", "Co", "Cn"):
            continue
        if cat in ("Zl", "Zp", "Zs"):
            chars.append(" ")
        elif ch in _REPLACE:
            chars.append("_")
        else:
            chars.append(ch)
    name = " ".join("".join(chars).split())
    name = name.strip(" .")
    stem, ext = posixpath.splitext(name)
    if stem.lower() in _WINDOWS_RESERVED:
        name = "_" + name
        stem = "_" + stem
    if not name or name in (".", ".."):
        return fallback
    if len(name) > max_length:
        ext = ext[:16]
        stem = stem[: max_length - len(ext)].rstrip(" .")
        name = (stem or fallback) + ext
    return name


def generate_object_key(
    tenant_id: str,
    extension: str,
    prefix: str = "quarantine",
    now: datetime | None = None,
    token: str | None = None,
) -> str:
    """Build a storage key like quarantine/acme/2026/12/<32 hex>.png.

    The token is random, so keys cannot be guessed or enumerated. The tenant id
    is a server side value, never taken from the request body.
    """
    if not _TENANT_RE.match(tenant_id or ""):
        raise ValueError("tenant_id must match [a-z0-9][a-z0-9-]{0,62}")
    if not _EXT_RE.match(extension or ""):
        raise ValueError("extension must look like .png")
    segments = (prefix or "").split("/")
    if not all(_SEGMENT_RE.match(s) for s in segments):
        raise ValueError("prefix segments must match [a-z0-9][a-z0-9-]*")
    token = token or uuid.uuid4().hex
    if not _TOKEN_RE.match(token):
        raise ValueError("token must be 32 lowercase hex characters")
    now = now or datetime.now(timezone.utc)
    return f"{prefix}/{tenant_id}/{now:%Y}/{now:%m}/{token}{extension}"


def is_safe_relative_path(path: str) -> bool:
    """True if path stays inside the directory it is joined to.

    Treats backslash as a separator, because archives built on Windows use it
    and some extractors honor it.
    """
    if not isinstance(path, str) or not path or "\x00" in path:
        return False
    norm = path.replace("\\", "/")
    if norm.startswith("/") or _DRIVE_RE.match(norm):
        return False
    parts = [p for p in norm.split("/") if p not in ("", ".")]
    if not parts:
        return False
    return ".." not in parts
