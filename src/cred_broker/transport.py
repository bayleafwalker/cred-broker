from __future__ import annotations

from .models import AuthenticatedContext
from .sessions import SessionAuthenticationError, SessionStore


class TransportAuthenticationError(PermissionError):
    pass


def bearer_token(authorization_header: str | None) -> str:
    if authorization_header is None:
        raise TransportAuthenticationError("authorization-required")
    scheme, separator, value = authorization_header.partition(" ")
    if (
        not separator
        or scheme.casefold() != "bearer"
        or not value
        or any(char.isspace() for char in value)
    ):
        raise TransportAuthenticationError("authorization-invalid")
    return value


class TransportAuthenticator:
    """Resolve transport-owned identity from mTLS state and a bound session."""

    def __init__(self, sessions: SessionStore) -> None:
        self.sessions = sessions

    def authenticate(
        self,
        *,
        client_certificate_der: bytes,
        authorization_header: str | None,
    ) -> AuthenticatedContext:
        token = bearer_token(authorization_header)
        try:
            return self.sessions.authenticate(
                token=token, certificate_der=client_certificate_der
            )
        except (ValueError, SessionAuthenticationError) as exc:
            raise TransportAuthenticationError(str(exc)) from exc
