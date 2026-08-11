from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime

from .broker import CredentialBroker
from .models import AuthenticatedContext, Capability, CapabilityRequest


class InvalidCapabilityRequest(ValueError):
    pass


class InvalidCredentialRequest(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class CredentialEnvelope:
    decision_id: str
    provider: str
    username: str
    password: str = field(repr=False)
    expires_at: datetime

    def to_dict(self) -> dict[str, str]:
        return {
            "decision_id": self.decision_id,
            "provider": self.provider,
            "username": self.username,
            "password": self.password,
            "expires_at": self.expires_at.astimezone(UTC).isoformat(),
        }


_REQUEST_FIELDS = frozenset(
    {
        "capability",
        "repository",
        "project",
        "cwd",
        "environment",
        "requested_ttl_seconds",
    }
)


def capability_request_from_mapping(payload: Mapping[str, object]) -> CapabilityRequest:
    """Strictly decode caller data without accepting identity or provider scope."""

    unknown = set(payload) - _REQUEST_FIELDS
    if unknown:
        raise InvalidCapabilityRequest(
            f"unknown request fields: {', '.join(sorted(unknown))}"
        )
    if "capability" not in payload:
        raise InvalidCapabilityRequest("capability is required")
    try:
        capability = Capability(payload["capability"])
    except (TypeError, ValueError) as exc:
        raise InvalidCapabilityRequest("unknown capability") from exc
    requested_ttl = payload.get("requested_ttl_seconds")
    if requested_ttl is not None and (
        isinstance(requested_ttl, bool) or not isinstance(requested_ttl, int)
    ):
        raise InvalidCapabilityRequest("requested_ttl_seconds must be an integer")
    text_fields: dict[str, str | None] = {}
    for name in ("repository", "project", "cwd", "environment"):
        value = payload.get(name)
        if value is not None and not isinstance(value, str):
            raise InvalidCapabilityRequest(f"{name} must be a string")
        text_fields[name] = value
    try:
        return CapabilityRequest(
            capability=capability,
            requested_ttl_seconds=requested_ttl,
            **text_fields,
        )
    except ValueError as exc:
        raise InvalidCapabilityRequest(str(exc)) from exc


class DecisionAPI:
    """Transport-neutral API; mTLS/session middleware supplies the context."""

    def __init__(self, broker: CredentialBroker) -> None:
        self.broker = broker

    def authorize(
        self, authenticated_context: AuthenticatedContext, payload: Mapping[str, object]
    ) -> dict[str, object]:
        request = capability_request_from_mapping(payload)
        return self.broker.authorize(authenticated_context, request).to_dict()

    def credentials(
        self, authenticated_context: AuthenticatedContext, payload: Mapping[str, object]
    ) -> CredentialEnvelope:
        if set(payload) != {"decision_id"} or not isinstance(
            payload.get("decision_id"), str
        ):
            raise InvalidCredentialRequest(
                "credential request requires only decision_id"
            )
        decision_id = payload["decision_id"]
        assert isinstance(decision_id, str)
        lease = self.broker.issue(authenticated_context, decision_id)
        return CredentialEnvelope(
            decision_id=lease.decision_id,
            provider=lease.provider,
            username=lease.username,
            password=lease.secret,
            expires_at=lease.expires_at,
        )

    @staticmethod
    def health() -> dict[str, str]:
        return {"status": "ok", "mode": "phase1-mock"}
