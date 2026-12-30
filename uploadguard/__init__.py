"""Reference helpers for file upload pipelines.

Stdlib only. Each module maps to controls in docs/controls/.
"""

from uploadguard.archive import ArchiveError, ZipLimits, check_entries, safe_extract
from uploadguard.disposition import content_disposition, download_headers
from uploadguard.names import generate_object_key, is_safe_relative_path, safe_display_name
from uploadguard.policy import (
    Decision,
    UploadPolicy,
    check_upload,
    presigned_post_conditions,
    validate_policy,
)
from uploadguard.scanstate import InvalidTransition, ScanRecord, ScanState, apply_scan_result
from uploadguard.sniff import FORMATS, check_file, looks_like_markup, sniff

__version__ = "0.1.0"

__all__ = [
    "FORMATS",
    "ArchiveError",
    "Decision",
    "InvalidTransition",
    "ScanRecord",
    "ScanState",
    "UploadPolicy",
    "ZipLimits",
    "apply_scan_result",
    "check_entries",
    "check_file",
    "check_upload",
    "content_disposition",
    "download_headers",
    "generate_object_key",
    "is_safe_relative_path",
    "looks_like_markup",
    "presigned_post_conditions",
    "safe_display_name",
    "safe_extract",
    "sniff",
    "validate_policy",
]
