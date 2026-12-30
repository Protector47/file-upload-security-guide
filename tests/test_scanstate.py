from __future__ import annotations

import pytest

from uploadguard.scanstate import InvalidTransition, ScanRecord, ScanState, apply_scan_result

ENGINE = "clamav-1.4/daily-27500"


def test_new_record_is_pending_and_not_downloadable():
    rec = ScanRecord("quarantine/acme/2026/12/x.png")
    assert rec.state is ScanState.PENDING
    assert not rec.downloadable
    assert not rec.terminal


def test_clean_path():
    rec = ScanRecord("k")
    rec.transition(ScanState.CLEAN, "ok", engine_version=ENGINE)
    assert rec.downloadable
    assert rec.terminal
    assert rec.engine_version == ENGINE
    assert rec.attempts == 1
    assert rec.history == [("pending", "clean", "ok")]


def test_infected_is_terminal():
    rec = ScanRecord("k")
    rec.transition("infected", "sig match", engine_version=ENGINE)
    assert rec.terminal
    assert not rec.downloadable
    with pytest.raises(InvalidTransition):
        rec.transition(ScanState.PENDING)


def test_clean_cannot_go_back():
    rec = ScanRecord("k")
    rec.transition(ScanState.CLEAN, engine_version=ENGINE)
    for state in ScanState:
        with pytest.raises(InvalidTransition):
            rec.transition(state, engine_version=ENGINE)


def test_clean_requires_engine_version():
    rec = ScanRecord("k")
    with pytest.raises(InvalidTransition):
        rec.transition(ScanState.CLEAN)
    assert rec.state is ScanState.PENDING


def test_failed_can_retry_until_budget():
    rec = ScanRecord("k", max_attempts=2)
    rec.transition(ScanState.FAILED, "timeout")
    rec.transition(ScanState.PENDING, "retry")
    rec.transition(ScanState.FAILED, "timeout")
    assert rec.attempts == 2
    with pytest.raises(InvalidTransition):
        rec.transition(ScanState.PENDING, "retry")
    assert rec.state is ScanState.FAILED


def test_pending_cannot_go_to_pending():
    with pytest.raises(InvalidTransition):
        ScanRecord("k").transition(ScanState.PENDING)


def test_failed_cannot_jump_to_clean():
    rec = ScanRecord("k")
    rec.transition(ScanState.FAILED)
    with pytest.raises(InvalidTransition):
        rec.transition(ScanState.CLEAN, engine_version=ENGINE)


def test_unknown_state_rejected():
    with pytest.raises(InvalidTransition):
        ScanRecord("k").transition("quarantined")


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        ("clean", ScanState.CLEAN),
        ("OK", ScanState.CLEAN),
        ("infected", ScanState.INFECTED),
        ("FOUND", ScanState.INFECTED),
        ("error", ScanState.FAILED),
        ("timeout", ScanState.FAILED),
        ("", ScanState.FAILED),
        ("maybe", ScanState.FAILED),
    ],
)
def test_apply_scan_result(result, expected):
    rec = ScanRecord("k")
    assert apply_scan_result(rec, result, ENGINE) is expected


def test_apply_clean_without_engine_fails_closed():
    rec = ScanRecord("k")
    assert apply_scan_result(rec, "clean", None) is ScanState.FAILED
    assert not rec.downloadable


def test_state_values_are_strings():
    assert ScanState.CLEAN == "clean"
    assert {s.value for s in ScanState} == {"pending", "clean", "infected", "failed"}
