from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Lock

from .models import AuthenticatedContext


class SessionAuthenticationError(PermissionError):
    """Raised when transport credentials do not resolve to an active session."""


@dataclass(frozen=True, slots=True)
class SessionCredential:
    session_id: str
    token: str = field(repr=False)
    expires_at: datetime


def certificate_fingerprint(certificate_der: bytes) -> str:
    if not certificate_der:
        raise ValueError("client certificate is required")
    return hashlib.sha256(certificate_der).hexdigest()


def token_digest(token: str) -> str:
    if not token:
        raise ValueError("session token is required")
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class SessionStore:
    """Server-side sessions bound to an authenticated mTLS certificate.

    Only a one-way digest of the bearer token and the public certificate
    fingerprint are persisted. Session creation is an operator/authentication
    boundary; ordinary authorization requests can only redeem an existing
    session.
    """

    def __init__(self, path: str | Path = ":memory:") -> None:
        database_path = Path(path) if str(path) != ":memory:" else None
        if database_path is not None and database_path.is_symlink():
            raise ValueError("session database path must not be a symlink")
        self._connection = sqlite3.connect(str(path), check_same_thread=False)
        if database_path is not None:
            os.chmod(database_path, 0o600)
        self._lock = Lock()
        self._connection.execute(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                subject_id TEXT NOT NULL,
                host_id TEXT NOT NULL,
                token_sha256 TEXT NOT NULL UNIQUE,
                certificate_sha256 TEXT NOT NULL,
                issued_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                active INTEGER NOT NULL CHECK(active IN (0, 1))
            )
            """
        )
        self._connection.commit()

    def create(
        self,
        *,
        subject_id: str,
        host_id: str,
        certificate_der: bytes,
        ttl_seconds: int,
        now: datetime | None = None,
    ) -> SessionCredential:
        if not subject_id or not host_id:
            raise ValueError("subject_id and host_id are required")
        if not 1 <= ttl_seconds <= 86400:
            raise ValueError("session TTL must be between 1 and 86400 seconds")
        issued_at = now or datetime.now(UTC)
        expires_at = issued_at + timedelta(seconds=ttl_seconds)
        session_id = f"ses_{secrets.token_hex(16)}"
        token = f"cbs_{secrets.token_urlsafe(32)}"
        with self._lock:
            self._connection.execute(
                """
                INSERT INTO sessions(
                    session_id, subject_id, host_id, token_sha256,
                    certificate_sha256, issued_at, expires_at, active
                ) VALUES(?,?,?,?,?,?,?,1)
                """,
                (
                    session_id,
                    subject_id,
                    host_id,
                    token_digest(token),
                    certificate_fingerprint(certificate_der),
                    issued_at.astimezone(UTC).isoformat(),
                    expires_at.astimezone(UTC).isoformat(),
                ),
            )
            self._connection.commit()
        return SessionCredential(
            session_id=session_id, token=token, expires_at=expires_at
        )

    def authenticate(
        self,
        *,
        token: str,
        certificate_der: bytes,
        now: datetime | None = None,
    ) -> AuthenticatedContext:
        digest = token_digest(token)
        row = self._connection.execute(
            """
            SELECT session_id, subject_id, host_id, token_sha256,
                   certificate_sha256, expires_at, active
              FROM sessions
             WHERE token_sha256 = ?
            """,
            (digest,),
        ).fetchone()
        if row is None or not hmac.compare_digest(row[3], digest):
            raise SessionAuthenticationError("session-invalid")
        if not hmac.compare_digest(row[4], certificate_fingerprint(certificate_der)):
            raise SessionAuthenticationError("session-certificate-mismatch")
        expires_at = datetime.fromisoformat(row[5])
        current = now or datetime.now(UTC)
        if not row[6]:
            raise SessionAuthenticationError("session-suspended")
        if expires_at <= current:
            raise SessionAuthenticationError("session-expired")
        return AuthenticatedContext(
            subject_id=row[1],
            session_id=row[0],
            host_id=row[2],
            authenticated=True,
        )

    def revoke(self, session_id: str) -> bool:
        with self._lock:
            cursor = self._connection.execute(
                "UPDATE sessions SET active = 0 WHERE session_id = ? AND active = 1",
                (session_id,),
            )
            self._connection.commit()
        return cursor.rowcount == 1
