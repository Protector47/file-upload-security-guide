from __future__ import annotations

import pytest

from conftest import JPEG, PDF, PNG
from uploadguard.policy import (
    MAX_PRESIGN_EXPIRY_SECONDS,
    UploadPolicy,
    check_upload,
    presigned_post_conditions,
    validate_policy,
)

GOOD = UploadPolicy(allowed_types=frozenset({"png", "jpeg"}), max_bytes=10 * 1024 * 1024)
KEY = "quarantine/acme/2026/12/0123456789abcdef0123456789abcdef.png"


def test_good_policy_validates():
    assert validate_policy(GOOD) == []


@pytest.mark.parametrize(
    ("policy", "problem"),
    [
        (UploadPolicy(frozenset(), 100), "no-allowed-types"),
        (UploadPolicy(frozenset({"png", "svg"}), 100), "active-content-type"),
        (UploadPolicy(frozenset({"html"}), 100), "active-content-type"),
        (UploadPolicy(frozenset({"bmp"}), 100), "unknown-type"),
        (UploadPolicy(frozenset({"png"}), 0), "bad-size-range"),
        (UploadPolicy(frozenset({"png"}), 100, min_bytes=200), "bad-size-range"),
        (UploadPolicy(frozenset({"png"}), 100, min_bytes=0), "bad-size-range"),
        (UploadPolicy(frozenset({"png"}), 2 * 1024**3), "max-bytes-too-large"),
        (UploadPolicy(frozenset({"png"}), 100, presign_expiry_seconds=0), "bad-expiry"),
        (
            UploadPolicy(frozenset({"png"}), 100, presign_expiry_seconds=3600),
            "expiry-too-long",
        ),
    ],
)
def test_bad_policies(policy, problem):
    assert problem in validate_policy(policy)


def test_expiry_at_limit_is_fine():
    p = UploadPolicy(frozenset({"png"}), 100, presign_expiry_seconds=MAX_PRESIGN_EXPIRY_SECONDS)
    assert validate_policy(p) == []


def test_check_upload_allows_png():
    decision = check_upload(GOOD, PNG, "a.png", "image/png")
    assert decision.allowed
    assert decision.detected == "png"


def test_check_upload_rejects_too_large_before_parsing():
    small = UploadPolicy(frozenset({"png"}), max_bytes=8)
    decision = check_upload(small, PNG, "a.png", "image/png")
    assert decision.reasons == ("too-large",)
    assert decision.detected is None


def test_check_upload_rejects_empty():
    assert check_upload(GOOD, b"", "a.png", "image/png").reasons == ("too-small",)


def test_check_upload_rejects_disallowed_type():
    decision = check_upload(GOOD, PDF, "a.pdf", "application/pdf")
    assert not decision.allowed
    assert "not-allowed" in decision.reasons


def test_check_upload_mismatched_extension():
    decision = check_upload(GOOD, JPEG, "a.png", "image/jpeg")
    assert decision.reasons == ("extension-mismatch",)


def test_check_upload_invalid_policy_raises():
    with pytest.raises(ValueError):
        check_upload(UploadPolicy(frozenset({"svg"}), 100), PNG, "a.png", "image/png")


def test_presigned_conditions():
    fields, conditions = presigned_post_conditions(GOOD, KEY, "image/png")
    assert fields == {"key": KEY, "Content-Type": "image/png"}
    assert ["eq", "$key", KEY] in conditions
    assert ["eq", "$Content-Type", "image/png"] in conditions
    assert ["content-length-range", 1, 10 * 1024 * 1024] in conditions


def test_presigned_conditions_never_use_starts_with():
    _, conditions = presigned_post_conditions(GOOD, KEY, "image/png")
    assert not any(isinstance(c, list) and c[0] == "starts-with" for c in conditions)


@pytest.mark.parametrize(
    "key",
    [
        "uploads/user-chosen-name.png",
        "../quarantine/acme/2026/12/0123456789abcdef0123456789abcdef.png",
        "/quarantine/acme/0123456789abcdef0123456789abcdef.png",
        "quarantine//acme/0123456789abcdef0123456789abcdef.png",
        "quarantine/acme/2026/12/0123456789abcdef0123456789abcdef.php.png",
    ],
)
def test_presigned_rejects_bad_keys(key):
    with pytest.raises(ValueError):
        presigned_post_conditions(GOOD, key, "image/png")


def test_presigned_rejects_unlisted_content_type():
    with pytest.raises(ValueError):
        presigned_post_conditions(GOOD, KEY, "text/html")


def test_presigned_rejects_invalid_policy():
    bad = UploadPolicy(frozenset({"png"}), 100, presign_expiry_seconds=86400)
    with pytest.raises(ValueError):
        presigned_post_conditions(bad, KEY, "image/png")
