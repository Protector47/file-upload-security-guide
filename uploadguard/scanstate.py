"""Scan state machine for quarantined objects (FU-41 to FU-44).

pending -> clean | infected | failed
failed  -> pending (retry, bounded by max_attempts)
clean and infected are terminal.

Only clean objects are downloadable. Anything the code does not understand
ends up in failed, never in clean.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class ScanState(str, Enum):
    PENDING = "pending"
    CLEAN = "clean"
    INFECTED = "infected"
    FAILED = "failed"


_ALLOWED: dict[ScanState, frozenset[ScanState]] = {
    ScanState.PENDING: frozenset({ScanState.CLEAN, ScanState.INFECTED, ScanState.FAILED}),
    ScanState.FAILED: frozenset({ScanState.PENDING}),
    ScanState.CLEAN: frozenset(),
    ScanState.INFECTED: frozenset(),
}

_RESULT_MAP = {
    "clean": ScanState.CLEAN,
    "ok": ScanState.CLEAN,
    "infected": ScanState.INFECTED,
    "found": ScanState.INFECTED,
}


class InvalidTransition(Exception):
    pass


@dataclass
class ScanRecord:
    object_key: str
    state: ScanState = ScanState.PENDING
    attempts: int = 0
    max_attempts: int = 3
    engine_version: str | None = None
    history: list[tuple[str, str, str]] = field(default_factory=list)

    @property
    def downloadable(self) -> bool:
        return self.state is ScanState.CLEAN

    @property
    def terminal(self) -> bool:
        return not _ALLOWED[self.state]

    def transition(
        self, new: ScanState | str, reason: str = "", engine_version: str | None = None
    ) -> None:
        try:
            target = ScanState(new)
        except ValueError as exc:
            raise InvalidTransition(f"unknown state {new!r}") from exc
        if target not in _ALLOWED[self.state]:
            raise InvalidTransition(f"{self.state.value} -> {target.value} is not allowed")
        if self.state is ScanState.FAILED and self.attempts >= self.max_attempts:
            raise InvalidTransition("retry budget exhausted; needs manual review")
        if target is ScanState.CLEAN and not engine_version:
            raise InvalidTransition("a clean verdict must record the engine and signature version")
        if self.state is ScanState.PENDING:
            self.attempts += 1
        if engine_version:
            self.engine_version = engine_version
        self.history.append((self.state.value, target.value, reason))
        self.state = target


def apply_scan_result(record: ScanRecord, result: str, engine_version: str | None) -> ScanState:
    """Map a raw scanner result onto the record. Unknown results fail closed."""
    normalized = (result or "").strip().lower()
    target = _RESULT_MAP.get(normalized, ScanState.FAILED)
    if target is ScanState.CLEAN and not engine_version:
        target = ScanState.FAILED
    reason = f"scanner result {normalized or 'empty'}"
    record.transition(target, reason=reason, engine_version=engine_version)
    return record.state
