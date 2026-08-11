from __future__ import annotations

from datetime import UTC, datetime

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from cred_broker.adapters import ForgejoAuthorizedIntegrationAdapter, GitHubAppAdapter
from cred_broker.models import (
    Capability,
    Decision,
    DecisionOutcome,
    Delivery,
    ProviderAuthority,
)
from cred_broker.signing import RS256Signer


def signer() -> RS256Signer:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return RS256Signer(
        issuer="https://broker.example.test/issuer",
        key_id="test-key",
        private_key_pem=pem,
    )


def decision(
    provider: str, capability: Capability, permissions: dict[str, str]
) -> Decision:
    return Decision(
        decision_id="dec_test",
        outcome=DecisionOutcome.ALLOW,
        delivery=Delivery.VEND,
        subject_id="usr_operator",
        session_id="ses_test",
        host_id="devbox",
        project_id="project_a",
        repository_id="repo_a",
        repository_locator=f"{provider}:owner/repo-a",
        capability=capability,
        provider_authority=ProviderAuthority(
            provider=provider,
            repositories=("owner/repo-a",),
            permissions=permissions,
        ),
        ttl_seconds=300,
        policy_revision="sha256:test",
        reason_codes=("policy-match",),
        issued_at=datetime.now(UTC),
        expires_at=None,
    )


class FakeGitHubTransport:
    def __init__(self) -> None:
        self.payload = None
        self.headers = None

    def request_json(self, *, method, url, headers, payload):
        self.payload = payload
        self.headers = headers
        assert method == "POST"
        assert url.endswith("/app/installations/456/access_tokens")
        return {
            "token": "provider-secret-not-for-receipts",
            "expires_at": "2026-08-11T15:00:00Z",
            "repositories": [{"full_name": "owner/repo-a"}],
        }


def test_github_app_mint_requests_repository_and_permission_narrowing() -> None:
    transport = FakeGitHubTransport()
    adapter = GitHubAppAdapter(
        app_id="123",
        installation_id="456",
        signer=signer(),
        transport=transport,
    )
    lease = adapter.mint(
        decision("github", Capability.REPO_WRITE, {"contents": "write"})
    )
    assert transport.payload == {
        "repositories": ["repo-a"],
        "permissions": {"contents": "write"},
    }
    assert transport.headers["Authorization"].startswith("Bearer ")
    assert lease.secret == "provider-secret-not-for-receipts"
    assert lease.secret not in repr(lease)
    public_key = jwt.algorithms.RSAAlgorithm.from_jwk(adapter.signer.jwks()["keys"][0])
    app_claims = jwt.decode(
        transport.headers["Authorization"].removeprefix("Bearer "),
        public_key,
        algorithms=["RS256"],
    )
    assert app_claims["iss"] == "123"
    assert "aud" not in app_claims
    assert "sub" not in app_claims


def test_github_app_rejects_unconfirmed_repository_narrowing() -> None:
    transport = FakeGitHubTransport()
    adapter = GitHubAppAdapter(
        app_id="123",
        installation_id="456",
        signer=signer(),
        transport=transport,
    )
    transport.request_json = lambda **kwargs: {
        "token": "secret",
        "expires_at": "2026-08-11T15:00:00Z",
        "repositories": [{"full_name": "owner/repo-b"}],
    }
    with pytest.raises(RuntimeError, match="unexpected repository authority"):
        adapter.mint(decision("github", Capability.REPO_READ, {"contents": "read"}))


def test_forgejo_v16_integration_mints_claim_bound_short_lived_jwt() -> None:
    jwt_signer = signer()
    adapter = ForgejoAuthorizedIntegrationAdapter(
        major_version=16,
        signer=jwt_signer,
        audiences={Capability.REPO_READ: "u:1:test-audience"},
        username="broker-user",
    )
    lease = adapter.mint(
        decision("forgejo", Capability.REPO_READ, {"repository": "read"})
    )
    public_key = jwt.algorithms.RSAAlgorithm.from_jwk(jwt_signer.jwks()["keys"][0])
    claims = jwt.decode(
        lease.secret,
        public_key,
        algorithms=["RS256"],
        audience="u:1:test-audience",
        issuer="https://broker.example.test/issuer",
    )
    assert claims["repository"] == "owner/repo-a"
    assert claims["capability"] == "repo.read"
    assert claims["host_id"] == "devbox"
    assert claims["session_id"] == "ses_test"


def test_forgejo_authorized_integration_fails_closed_outside_v16() -> None:
    with pytest.raises(ValueError, match="major version 16"):
        ForgejoAuthorizedIntegrationAdapter(
            major_version=17,
            signer=signer(),
            audiences={Capability.REPO_READ: "audience"},
            username="broker-user",
        )


def test_signer_publishes_no_private_key_material() -> None:
    documents = f"{signer().jwks()}"
    assert "private" not in documents.casefold()
    assert "BEGIN" not in documents
