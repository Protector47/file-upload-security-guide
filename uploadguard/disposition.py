"""Download response headers (FU-21 to FU-25).

content_disposition builds an RFC 6266 header with an ASCII fallback and an
RFC 8187 filename* parameter. The input goes through safe_display_name first,
so CR, LF, and other control characters never reach the header.
"""

from __future__ import annotations

import re
import unicodedata
from urllib.parse import quote

from uploadguard.names import safe_display_name

INLINE_SAFE_TYPES = frozenset({"image/png", "image/jpeg", "image/gif", "image/webp"})
_FALLBACK_BAD = re.compile(r"[^A-Za-z0-9._ ()+-]")


def _ascii_fallback(name: str) -> str:
    decomposed = unicodedata.normalize("NFKD", name)
    base = "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")
    ascii_only = base.encode("ascii", "replace").decode("ascii")
    cleaned = _FALLBACK_BAD.sub("_", ascii_only)
    cleaned = " ".join(cleaned.split()).strip(" .")
    if not cleaned or set(cleaned) <= {"_", "."}:
        return "download"
    return cleaned


def content_disposition(filename: str, inline: bool = False) -> str:
    """Return a Content-Disposition value. attachment unless inline is True."""
    disposition = "inline" if inline else "attachment"
    name = safe_display_name(filename, fallback="download")
    fallback = _ascii_fallback(name)
    header = f'{disposition}; filename="{fallback}"'
    if name != fallback:
        header += "; filename*=UTF-8''" + quote(name, safe="")
    return header


def download_headers(filename: str, content_type: str, inline: bool = False) -> dict[str, str]:
    """Headers for serving a stored user file from the sandbox domain.

    inline is honored only for raster image types. Anything else is served as
    an attachment, and unknown or active types become application/octet-stream.
    """
    media_type = content_type.split(";", 1)[0].strip().lower()
    serve_inline = inline and media_type in INLINE_SAFE_TYPES
    if media_type in (
        "",
        "text/html",
        "application/xhtml+xml",
        "image/svg+xml",
        "text/xml",
        "application/xml",
        "application/javascript",
        "text/javascript",
    ):
        media_type = "application/octet-stream"
    return {
        "Content-Type": media_type,
        "Content-Disposition": content_disposition(filename, inline=serve_inline),
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; sandbox",
        "Cross-Origin-Resource-Policy": "same-site",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "private, no-store",
    }
