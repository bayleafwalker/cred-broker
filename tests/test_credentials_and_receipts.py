from __future__ import annotations

import json
import stat

import pytest

from cred_broker.models import AuthenticatedContext, Capability, CapabilityRequest
from cred_broker.receipts import ReceiptStore, SecretMaterialRejected, assert_non_secret


def context(**changes: object) -> AuthenticatedContext:
    values: dict[str, object] = {
        "subject_id": "usr_operator",
        "session_id": "ses_test",
        "host_id": "devbox",
        "authenticated": True,
    }
    values.update(changes)
    return AuthenticatedContext(**values)  # type: ignore[arg-type]


def test_issue_has_non_secret_receipt_and_credential_repr(broker) -> None:
    decision = broker.authorize(
        context(),
        CapabilityRequest(Capability.REPO_READ, repository="mock:owner/repo-a"),
    )
    lease = broker.issue(context(), decision.decision_id)
    encoded_receipts = json.dumps(broker.receipts.list_payloads())
    assert lease.secret not in encoded_receipts
    assert lease.secret not in repr(lease)
    assert [payload["decision_id"] for payload in broker.receipts.list_payloads()] == [
        decision.decision_id,
        decision.decision_id,
    ]


@pytest.mark.parametrize(
    "payload",
    [
        {"token": "value"},
        {"nested": {"access_token": "value"}},
        {"provider_secret": "value"},
        {"authorization": "Bearer value"},
    ],
)
def test_receipts_reject_secret_bearing_fields(payload) -> None:
    with pytest.raises(SecretMaterialRejected):
        assert_non_secret(payload)


def test_decision_cannot_be_redeemed_by_another_context(broker) -> None:
    decision = broker.authorize(
        context(),
        CapabilityRequest(Capability.REPO_READ, repository="mock:owner/repo-a"),
    )
    with pytest.raises(PermissionError, match="decision-context-mismatch"):
        broker.issue(context(session_id="ses_other"), decision.decision_id)


def test_inactive_context_cannot_redeem_prior_decision(broker) -> None:
    decision = broker.authorize(
        context(),
        CapabilityRequest(Capability.REPO_READ, repository="mock:owner/repo-a"),
    )
    with pytest.raises(PermissionError, match="context-no-longer-active"):
        broker.issue(context(session_active=False), decision.decision_id)


def test_decision_is_single_use(broker) -> None:
    decision = broker.authorize(
        context(),
        CapabilityRequest(Capability.REPO_READ, repository="mock:owner/repo-a"),
    )
    broker.issue(context(), decision.decision_id)
    with pytest.raises(PermissionError, match="decision-not-authorized"):
        broker.issue(context(), decision.decision_id)


def test_repo_a_authority_is_not_repo_b(broker) -> None:
    decision = broker.authorize(
        context(),
        CapabilityRequest(Capability.REPO_READ, repository="mock:owner/repo-a"),
    )
    assert decision.provider_authority is not None
    assert decision.provider_authority.repositories == ("owner/repo-a",)
    assert "owner/repo-b" not in decision.provider_authority.repositories


def test_all_decisions_include_policy_revision(broker) -> None:
    allowed = broker.authorize(
        context(),
        CapabilityRequest(Capability.REPO_READ, repository="mock:owner/repo-a"),
    )
    denied = broker.authorize(
        context(),
        CapabilityRequest(Capability.REPO_READ, repository="mock:owner/repo-b"),
    )
    assert allowed.policy_revision.startswith("sha256:")
    assert denied.policy_revision == allowed.policy_revision


def test_receipt_database_is_owner_only(tmp_path) -> None:
    path = tmp_path / "receipts.sqlite"
    ReceiptStore(path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.parametrize("ttl", [0, 3601])
def test_request_ttl_outside_broker_limit_is_rejected(ttl) -> None:
    with pytest.raises(ValueError, match="between 1 and 3600"):
        CapabilityRequest(
            Capability.REPO_READ,
            repository="mock:owner/repo-a",
            requested_ttl_seconds=ttl,
        )
