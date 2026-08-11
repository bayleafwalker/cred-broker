from __future__ import annotations

import sqlite3
import stat
from datetime import UTC, datetime, timedelta

import pytest

from cred_broker.sessions import SessionAuthenticationError, SessionStore
from cred_broker.transport import (
    TransportAuthenticationError,
    TransportAuthenticator,
    bearer_token,
)

CERTIFICATE_A = b"test-public-client-certificate-a"
CERTIFICATE_B = b"test-public-client-certificate-b"


def test_session_identity_is_server_owned_and_bound_to_certificate(tmp_path) -> None:
    path = tmp_path / "sessions.sqlite"
    store = SessionStore(path)
    credential = store.create(
        subject_id="usr_operator",
        host_id="devbox",
        certificate_der=CERTIFICATE_A,
        ttl_seconds=300,
    )
    context = store.authenticate(token=credential.token, certificate_der=CERTIFICATE_A)
    assert context.subject_id == "usr_operator"
    assert context.host_id == "devbox"
    assert context.session_id == credential.session_id
    assert context.authenticated

    database = sqlite3.connect(path)
    encoded = " ".join(
        str(value)
        for row in database.execute("SELECT * FROM sessions")
        for value in row
    )
    assert credential.token not in encoded
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_session_cannot_move_to_another_certificate() -> None:
    store = SessionStore()
    credential = store.create(
        subject_id="usr_operator",
        host_id="devbox",
        certificate_der=CERTIFICATE_A,
        ttl_seconds=300,
    )
    with pytest.raises(
        SessionAuthenticationError, match="session-certificate-mismatch"
    ):
        store.authenticate(token=credential.token, certificate_der=CERTIFICATE_B)


def test_revoked_and_expired_sessions_fail_closed() -> None:
    now = datetime.now(UTC)
    store = SessionStore()
    expired = store.create(
        subject_id="usr_operator",
        host_id="devbox",
        certificate_der=CERTIFICATE_A,
        ttl_seconds=1,
        now=now,
    )
    with pytest.raises(SessionAuthenticationError, match="session-expired"):
        store.authenticate(
            token=expired.token,
            certificate_der=CERTIFICATE_A,
            now=now + timedelta(seconds=2),
        )

    active = store.create(
        subject_id="usr_operator",
        host_id="devbox",
        certificate_der=CERTIFICATE_A,
        ttl_seconds=300,
    )
    assert store.revoke(active.session_id)
    with pytest.raises(SessionAuthenticationError, match="session-suspended"):
        store.authenticate(token=active.token, certificate_der=CERTIFICATE_A)


@pytest.mark.parametrize(
    "header",
    [None, "", "Basic value", "Bearer", "Bearer value with spaces", "Bearer  value"],
)
def test_bearer_parser_is_strict(header) -> None:
    with pytest.raises(TransportAuthenticationError):
        bearer_token(header)


def test_transport_does_not_accept_caller_identity() -> None:
    store = SessionStore()
    credential = store.create(
        subject_id="usr_operator",
        host_id="devbox",
        certificate_der=CERTIFICATE_A,
        ttl_seconds=300,
    )
    context = TransportAuthenticator(store).authenticate(
        client_certificate_der=CERTIFICATE_A,
        authorization_header=f"Bearer {credential.token}",
    )
    assert (context.subject_id, context.host_id) == ("usr_operator", "devbox")
    assert credential.token not in repr(credential)
