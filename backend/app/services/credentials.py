"""In-memory credential vault for authorized test accounts.

Test-account passwords are needed only while an assessment runs, so they are
never written to the database, logs, events, reports or API responses. They
live here, keyed by assessment id, and are wiped when the assessment finishes
or is deleted. After a server restart they are gone: role-based checks are then
skipped (and logged) until the assessment is re-created.
"""
from __future__ import annotations

import threading


class CredentialVault:
    def __init__(self) -> None:
        self._data: dict[str, dict[str, str]] = {}
        self._lock = threading.Lock()

    def put(self, assessment_id: str, passwords: dict[str, str]) -> None:
        if not passwords:
            return
        with self._lock:
            self._data[assessment_id] = dict(passwords)

    def get(self, assessment_id: str) -> dict[str, str]:
        with self._lock:
            return dict(self._data.get(assessment_id, {}))

    def has(self, assessment_id: str) -> bool:
        with self._lock:
            return assessment_id in self._data

    def wipe(self, assessment_id: str) -> None:
        with self._lock:
            self._data.pop(assessment_id, None)


vault = CredentialVault()
