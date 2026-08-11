from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock

from .models import Decision


class SecretMaterialRejected(ValueError):
    pass


_FORBIDDEN_KEYS = frozenset(
    {
        "token",
        "access_token",
        "credential",
        "secret",
        "password",
        "private_key",
        "authorization",
    }
)


def assert_non_secret(value: object, path: str = "receipt") -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            normalized = str(key).casefold()
            if normalized in _FORBIDDEN_KEYS or normalized.endswith(
                ("_token", "_secret", "_password")
            ):
                raise SecretMaterialRejected(
                    f"secret-bearing key forbidden at {path}.{key}"
                )
            assert_non_secret(child, f"{path}.{key}")
    elif isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            assert_non_secret(child, f"{path}[{index}]")


class ReceiptStore:
    """Append-only, non-secret decision and issuance event store."""

    def __init__(self, path: str | Path = ":memory:") -> None:
        database_path = Path(path) if str(path) != ":memory:" else None
        if database_path is not None and database_path.is_symlink():
            raise ValueError("receipt database path must not be a symlink")
        self._connection = sqlite3.connect(str(path), check_same_thread=False)
        if database_path is not None:
            os.chmod(database_path, 0o600)
        self._lock = Lock()
        self._connection.execute(
            """
            CREATE TABLE IF NOT EXISTS receipts (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                event_type TEXT NOT NULL,
                decision_id TEXT NOT NULL,
                occurred_at TEXT NOT NULL,
                payload_json TEXT NOT NULL
            )
            """
        )
        self._connection.commit()

    def record_decision(self, decision: Decision) -> None:
        self.append(
            event_id=f"evt_{decision.decision_id}",
            event_type="decision",
            decision_id=decision.decision_id,
            payload=decision.to_dict(),
        )

    def record_issuance(
        self, *, event_id: str, decision: Decision, lease_expires_at: datetime
    ) -> None:
        self.append(
            event_id=event_id,
            event_type="credential-issued",
            decision_id=decision.decision_id,
            payload={
                "decision_id": decision.decision_id,
                "subject": decision.subject_id,
                "session": decision.session_id,
                "host": decision.host_id,
                "repository": decision.repository_locator,
                "capability": decision.capability.value,
                "provider": decision.provider_authority.provider
                if decision.provider_authority
                else None,
                "issued_at": datetime.now(UTC).isoformat(),
                "expires_at": lease_expires_at.astimezone(UTC).isoformat(),
                "policy_revision": decision.policy_revision,
            },
        )

    def append(
        self,
        *,
        event_id: str,
        event_type: str,
        decision_id: str,
        payload: Mapping[str, object],
    ) -> None:
        assert_non_secret(payload)
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        with self._lock:
            self._connection.execute(
                "INSERT INTO receipts(event_id,event_type,decision_id,occurred_at,payload_json) VALUES(?,?,?,?,?)",
                (
                    event_id,
                    event_type,
                    decision_id,
                    datetime.now(UTC).isoformat(),
                    encoded,
                ),
            )
            self._connection.commit()

    def list_payloads(self) -> list[dict[str, object]]:
        rows = self._connection.execute(
            "SELECT payload_json FROM receipts ORDER BY sequence"
        ).fetchall()
        return [json.loads(row[0]) for row in rows]
