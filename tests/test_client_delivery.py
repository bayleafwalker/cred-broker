from __future__ import annotations

import io
import os
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from cred_broker.execution import execute_with_lease
from cred_broker.git_helper import repository_url, serve_get
from cred_broker.models import AuthenticatedContext, Capability, CredentialLease


def context() -> AuthenticatedContext:
    return AuthenticatedContext(
        subject_id="usr_operator",
        session_id="ses_test",
        host_id="devbox",
        authenticated=True,
    )


def test_exec_injects_secret_in_environment_not_argv(monkeypatch) -> None:
    lease = CredentialLease(
        decision_id="dec_test",
        provider="github",
        username="x-access-token",
        secret="test-secret-material",
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
    )
    observed: dict[str, object] = {}

    def fake_run(command, *, env, check):
        observed["command"] = command
        observed["env"] = dict(env)
        observed["check"] = check
        return SimpleNamespace(returncode=7)

    monkeypatch.setattr("cred_broker.execution.subprocess.run", fake_run)
    result = execute_with_lease(lease, ["gh", "pr", "list"])
    assert result == 7
    assert observed["command"] == ["gh", "pr", "list"]
    assert lease.secret not in observed["command"]
    assert observed["env"]["GH_TOKEN"] == lease.secret  # type: ignore[index]
    assert os.environ.get("GH_TOKEN") != lease.secret


def test_git_helper_vends_for_exact_repository_and_cwd(broker, git_roots) -> None:
    request = io.StringIO("protocol=https\nhost=mock.invalid\npath=owner/repo-a.git\n\n")
    response = io.StringIO()
    serve_get(
        broker=broker,
        context=context(),
        capability=Capability.REPO_WRITE,
        cwd=str(git_roots[0]),
        input_stream=request,
        output_stream=response,
    )
    lines = response.getvalue().splitlines()
    assert lines[0] == "username=x-access-token"
    assert lines[1].startswith("password=mock_")
    secret = lines[1].partition("=")[2]
    assert secret not in str(broker.receipts.list_payloads())


def test_git_helper_denial_returns_no_credentials(broker, git_roots) -> None:
    request = io.StringIO("protocol=https\nhost=mock.invalid\npath=owner/repo-b.git\n\n")
    response = io.StringIO()
    serve_get(
        broker=broker,
        context=context(),
        capability=Capability.REPO_WRITE,
        cwd=str(git_roots[1]),
        input_stream=request,
        output_stream=response,
    )
    assert response.getvalue() == ""


def test_git_helper_mismatched_path_and_cwd_returns_no_credentials(broker, git_roots) -> None:
    request = io.StringIO("protocol=https\nhost=mock.invalid\npath=owner/repo-b.git\n\n")
    response = io.StringIO()
    serve_get(
        broker=broker,
        context=context(),
        capability=Capability.REPO_READ,
        cwd=str(git_roots[0]),
        input_stream=request,
        output_stream=response,
    )
    assert response.getvalue() == ""


def test_git_helper_rejects_credential_query_without_path() -> None:
    try:
        repository_url({"protocol": "https", "host": "mock.invalid"})
    except ValueError as exc:
        assert "host, and path" in str(exc)
    else:
        raise AssertionError("missing path should fail")
