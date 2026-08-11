from __future__ import annotations

import dataclasses
import os
import subprocess
from pathlib import Path

import pytest

from cred_broker.adapters import ForgejoAuthorityAdapter
from cred_broker.models import (
    AuthenticatedContext,
    Capability,
    CapabilityRequest,
    DecisionOutcome,
    Delivery,
)


def context(host: str = "devbox", **changes: object) -> AuthenticatedContext:
    values: dict[str, object] = {
        "subject_id": "usr_operator",
        "session_id": "ses_test",
        "host_id": host,
        "authenticated": True,
    }
    values.update(changes)
    return AuthenticatedContext(**values)  # type: ignore[arg-type]


def test_auth_001_devbox_current_repo_read_allowed(broker, git_roots) -> None:
    decision = broker.authorize(
        context(), CapabilityRequest(Capability.REPO_READ, cwd=str(git_roots[0]))
    )
    assert decision.outcome is DecisionOutcome.ALLOW
    assert decision.delivery is Delivery.VEND
    assert decision.provider_authority is not None
    assert decision.provider_authority.repositories == ("owner/repo-a",)


def test_auth_002_devbox_current_repo_write_allowed(broker, git_roots) -> None:
    decision = broker.authorize(
        context(), CapabilityRequest(Capability.REPO_WRITE, cwd=str(git_roots[0]))
    )
    assert decision.outcome is DecisionOutcome.ALLOW


def test_auth_003_unbound_repo_denied(broker, git_roots) -> None:
    decision = broker.authorize(
        context(), CapabilityRequest(Capability.REPO_WRITE, cwd=str(git_roots[1]))
    )
    assert decision.outcome is DecisionOutcome.DENY
    assert "capability-unbound" in decision.reason_codes


@pytest.mark.parametrize("capability", [Capability.REPO_ADMIN, Capability.RELEASE_PUBLISH])
def test_auth_004_005_devbox_high_risk_denied(broker, capability) -> None:
    decision = broker.authorize(
        context(), CapabilityRequest(capability, repository="mock:owner/repo-a")
    )
    assert decision.outcome is DecisionOutcome.DENY


def test_auth_006_workstation_write_allowed(broker, git_roots) -> None:
    decision = broker.authorize(
        context("workstation"), CapabilityRequest(Capability.REPO_WRITE, cwd=str(git_roots[0]))
    )
    assert decision.outcome is DecisionOutcome.ALLOW


def test_auth_007_admin_requires_step_up_then_proxies(broker) -> None:
    request = CapabilityRequest(Capability.REPO_ADMIN, repository="mock:owner/repo-a")
    first = broker.authorize(context("workstation", interactive=True), request)
    assert first.outcome is DecisionOutcome.STEP_UP
    assert first.delivery is Delivery.PROXY
    second = broker.authorize(context("workstation", interactive=True, step_up=True), request)
    assert second.outcome is DecisionOutcome.ALLOW
    assert second.delivery is Delivery.PROXY


def test_auth_009_environment_cannot_forge_host(broker, monkeypatch) -> None:
    monkeypatch.setenv("HOST", "workstation")
    monkeypatch.setenv("HOSTNAME", "workstation")
    decision = broker.authorize(
        context("devbox"), CapabilityRequest(Capability.REPO_ADMIN, repository="mock:owner/repo-a")
    )
    assert decision.outcome is DecisionOutcome.DENY
    assert decision.host_id == "devbox"


def test_git_environment_cannot_redirect_cwd_resolution(broker, git_roots, monkeypatch) -> None:
    monkeypatch.setenv("GIT_DIR", str(git_roots[1] / ".git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(git_roots[1]))
    decision = broker.authorize(
        context(), CapabilityRequest(Capability.REPO_WRITE, cwd=str(git_roots[0]))
    )
    assert decision.outcome is DecisionOutcome.ALLOW
    assert decision.repository_id == "repo_a"


def test_request_model_has_no_identity_fields() -> None:
    field_names = {field.name for field in dataclasses.fields(CapabilityRequest)}
    assert {"host", "host_id", "subject", "subject_id", "session", "session_id"}.isdisjoint(field_names)
    with pytest.raises(TypeError):
        CapabilityRequest(Capability.REPO_READ, repository="mock:owner/repo-a", host="workstation")  # type: ignore[call-arg]


def test_auth_010_symlink_resolves_registered_root(broker, git_roots, tmp_path: Path) -> None:
    link = tmp_path / "repo-link"
    link.symlink_to(git_roots[0], target_is_directory=True)
    decision = broker.authorize(context(), CapabilityRequest(Capability.REPO_WRITE, cwd=str(link)))
    assert decision.outcome is DecisionOutcome.ALLOW
    assert decision.repository_id == "repo_a"


def test_remote_drift_denies_without_expanding_privilege(broker, git_roots) -> None:
    subprocess.run(
        ["git", "-C", str(git_roots[0]), "remote", "set-url", "origin", "https://mock.invalid/owner/repo-b.git"],
        check=True,
    )
    decision = broker.authorize(
        context(), CapabilityRequest(Capability.REPO_WRITE, cwd=str(git_roots[0]))
    )
    assert decision.outcome is DecisionOutcome.DENY
    assert decision.reason_codes == ("origin-drift",)


def test_explicit_repository_cannot_satisfy_canonical_cwd_rule(broker) -> None:
    decision = broker.authorize(
        context(), CapabilityRequest(Capability.REPO_WRITE, repository="mock:owner/repo-a")
    )
    assert decision.outcome is DecisionOutcome.DENY
    assert decision.reason_codes == ("canonical-cwd-required",)


def test_project_mismatch_denied(broker) -> None:
    decision = broker.authorize(
        context(),
        CapabilityRequest(
            Capability.REPO_READ, repository="mock:owner/repo-a", project="project_b"
        ),
    )
    assert decision.outcome is DecisionOutcome.DENY
    assert decision.reason_codes == ("project-context-mismatch",)


def test_suspended_session_and_host_fail_closed(broker) -> None:
    request = CapabilityRequest(Capability.REPO_READ, repository="mock:owner/repo-a")
    assert broker.authorize(context(session_active=False), request).reason_codes == ("session-suspended",)
    assert broker.authorize(context("suspended"), request).reason_codes == ("host-suspended",)


def test_ttl_is_narrowed_to_request(broker) -> None:
    decision = broker.authorize(
        context(),
        CapabilityRequest(
            Capability.REPO_READ,
            repository="mock:owner/repo-a",
            requested_ttl_seconds=120,
        ),
    )
    assert decision.ttl_seconds == 120


def test_provider_authority_gap_blocks_vending(broker) -> None:
    broker.adapters["mock"] = ForgejoAuthorityAdapter(15)
    decision = broker.authorize(
        context(), CapabilityRequest(Capability.REPO_READ, repository="mock:owner/repo-a")
    )
    assert decision.outcome is DecisionOutcome.DENY
    assert decision.reason_codes[0] == "provider-authority-gap"


def test_provider_unavailable_fails_closed(broker) -> None:
    broker.adapters.clear()
    decision = broker.authorize(
        context(), CapabilityRequest(Capability.REPO_READ, repository="mock:owner/repo-a")
    )
    assert decision.outcome is DecisionOutcome.DENY
    assert decision.reason_codes == ("provider-unavailable",)
