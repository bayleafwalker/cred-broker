from __future__ import annotations

import inspect

import pytest

from cred_broker.api import (
    DecisionAPI,
    InvalidCapabilityRequest,
    InvalidCredentialRequest,
    capability_request_from_mapping,
)
from cred_broker.models import AuthenticatedContext


def context() -> AuthenticatedContext:
    return AuthenticatedContext(
        "usr_operator", "ses_test", "devbox", authenticated=True
    )


def test_decision_api_keeps_authenticated_context_outside_payload(broker) -> None:
    response = DecisionAPI(broker).authorize(
        context(), {"capability": "repo.read", "repository": "mock:owner/repo-a"}
    )
    assert response["decision"] == "allow"
    assert response["host"] == "devbox"
    assert response["subject"] == "usr_operator"


@pytest.mark.parametrize(
    "field",
    [
        "host",
        "host_id",
        "subject",
        "subject_id",
        "session",
        "permissions",
        "token",
        "secret",
    ],
)
def test_decision_api_rejects_identity_scope_and_secret_fields(field) -> None:
    with pytest.raises(InvalidCapabilityRequest, match="unknown request fields"):
        capability_request_from_mapping(
            {
                "capability": "repo.read",
                "repository": "mock:owner/repo-a",
                field: "forged",
            }
        )


def test_decision_api_validates_ttl_type_and_range() -> None:
    with pytest.raises(InvalidCapabilityRequest, match="must be an integer"):
        capability_request_from_mapping(
            {"capability": "repo.read", "requested_ttl_seconds": True}
        )
    with pytest.raises(InvalidCapabilityRequest, match="between 1 and 3600"):
        capability_request_from_mapping(
            {"capability": "repo.read", "requested_ttl_seconds": 4000}
        )


def test_credentials_method_cannot_accept_provider_permission_overrides(broker) -> None:
    parameters = inspect.signature(broker.issue).parameters
    assert tuple(parameters) == ("context", "decision_id")


def test_credentials_endpoint_redeems_only_a_decision_id(broker) -> None:
    api = DecisionAPI(broker)
    response = api.authorize(
        context(), {"capability": "repo.read", "repository": "mock:owner/repo-a"}
    )
    envelope = api.credentials(context(), {"decision_id": response["decision_id"]})
    assert envelope.provider == "mock"
    assert envelope.password.startswith("mock_")
    assert envelope.password not in repr(envelope)

    with pytest.raises(InvalidCredentialRequest, match="only decision_id"):
        api.credentials(
            context(),
            {
                "decision_id": response["decision_id"],
                "permissions": {"administration": "write"},
            },
        )


def test_health_identifies_nonproduction_mode() -> None:
    assert DecisionAPI.health() == {"status": "ok", "mode": "phase1-mock"}
