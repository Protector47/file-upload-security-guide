"""Upload policy checks (FU-01 to FU-08, FU-17 to FU-20).

validate_policy catches bad configuration at deploy time. check_upload runs on
each file. presigned_post_conditions turns the policy into S3 POST conditions
so the storage service enforces the same limits.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from uploadguard.sniff import FORMATS, check_file

ACTIVE_CONTENT_TYPES = frozenset({"svg", "html", "htm", "xhtml", "xml", "js", "swf"})
HARD_MAX_BYTES = 1024 * 1024 * 1024
MAX_PRESIGN_EXPIRY_SECONDS = 900
_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9/-]*/[a-f0-9]{32}\.[a-z0-9]{1,10}$")


@dataclass(frozen=True)
class UploadPolicy:
    allowed_types: frozenset[str]
    max_bytes: int
    min_bytes: int = 1
    presign_expiry_seconds: int = 300
    require_extension_match: bool = True
    require_content_type_match: bool = True


@dataclass(frozen=True)
class Decision:
    allowed: bool
    detected: str | None
    reasons: tuple[str, ...] = field(default_factory=tuple)


def validate_policy(policy: UploadPolicy) -> list[str]:
    """Return a list of configuration problems. Empty means the policy is usable."""
    problems: list[str] = []
    types = set(policy.allowed_types)
    if not types:
        problems.append("no-allowed-types")
    if types & ACTIVE_CONTENT_TYPES:
        problems.append("active-content-type")
    if types - ACTIVE_CONTENT_TYPES - set(FORMATS):
        problems.append("unknown-type")
    if policy.min_bytes < 1 or policy.max_bytes < 1 or policy.min_bytes > policy.max_bytes:
        problems.append("bad-size-range")
    if policy.max_bytes > HARD_MAX_BYTES:
        problems.append("max-bytes-too-large")
    if policy.presign_expiry_seconds < 1:
        problems.append("bad-expiry")
    elif policy.presign_expiry_seconds > MAX_PRESIGN_EXPIRY_SECONDS:
        problems.append("expiry-too-long")
    return problems


def check_upload(
    policy: UploadPolicy, data: bytes, filename: str, declared_type: str | None
) -> Decision:
    """Decide on one uploaded file. Size first, so oversized input is never parsed."""
    problems = validate_policy(policy)
    if problems:
        raise ValueError(f"invalid policy: {problems}")
    if len(data) > policy.max_bytes:
        return Decision(False, None, ("too-large",))
    if len(data) < policy.min_bytes:
        return Decision(False, None, ("too-small",))
    result = check_file(
        data,
        filename,
        declared_type,
        policy.allowed_types,
        require_extension_match=policy.require_extension_match,
        require_content_type_match=policy.require_content_type_match,
    )
    return Decision(result.ok, result.detected, result.problems)


def presigned_post_conditions(
    policy: UploadPolicy, key: str, content_type: str
) -> tuple[dict[str, str], list[object]]:
    """Return (fields, conditions) for an S3 presigned POST.

    Pass them to boto3 generate_presigned_post(Bucket, Key, Fields, Conditions,
    ExpiresIn=policy.presign_expiry_seconds). The key must be server generated.
    """
    problems = validate_policy(policy)
    if problems:
        raise ValueError(f"invalid policy: {problems}")
    if not _KEY_RE.match(key) or ".." in key or "//" in key:
        raise ValueError("key must be a server generated object key")
    allowed_mime = {m for t in policy.allowed_types for m in FORMATS[t]["mime"]}
    if content_type not in allowed_mime:
        raise ValueError("content_type is not allowed by the policy")
    fields = {"key": key, "Content-Type": content_type}
    conditions: list[object] = [
        ["eq", "$key", key],
        ["eq", "$Content-Type", content_type],
        ["content-length-range", policy.min_bytes, policy.max_bytes],
    ]
    return fields, conditions
