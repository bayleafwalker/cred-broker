from __future__ import annotations

import base64
from datetime import UTC, datetime

import jwt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from cred_broker.signing import OpenBaoTransitSigner


class FakeOpenBaoTransport:
    def __init__(self, private_key) -> None:
        self.private_key = private_key
        self.calls: list[dict[str, object]] = []

    def request_json(self, *, method, url, headers, payload=None):
        self.calls.append(
            {"method": method, "url": url, "headers": headers, "payload": payload}
        )
        if url.endswith("/auth/kubernetes/login"):
            assert payload == {"role": "cred-broker", "jwt": "projected-token"}
            return {"auth": {"client_token": "ephemeral-openbao-token"}}
        assert headers["X-Vault-Token"] == "ephemeral-openbao-token"
        if "/sign/" in url:
            signing_input = base64.b64decode(payload["input"])
            signature = self.private_key.sign(
                signing_input, padding.PKCS1v15(), hashes.SHA256()
            )
            return {
                "data": {
                    "signature": "vault:v1:"
                    + base64.b64encode(signature).decode("ascii")
                }
            }
        public_pem = self.private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return {"data": {"keys": {"1": {"public_key": public_pem.decode()}}}}


def signer(tmp_path):
    token_path = tmp_path / "token"
    token_path.write_text("projected-token\n")
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    transport = FakeOpenBaoTransport(private_key)
    return (
        OpenBaoTransitSigner(
            issuer="https://broker.example.test/issuer",
            key_id="active-v1",
            base_url="https://openbao.example.test",
            kubernetes_role="cred-broker",
            key_name="forgejo",
            service_account_token_path=str(token_path),
            transport=transport,
        ),
        transport,
    )


def test_openbao_transit_signer_keeps_private_key_outside_broker(tmp_path) -> None:
    transit_signer, transport = signer(tmp_path)
    token, expires_at = transit_signer.sign(
        audience="integration-audience",
        subject="operator",
        ttl_seconds=300,
        claims={"repository": "example/project"},
        now=datetime(2026, 8, 11, tzinfo=UTC),
    )
    public_key = jwt.algorithms.RSAAlgorithm.from_jwk(transit_signer.jwks()["keys"][0])
    claims = jwt.decode(
        token,
        public_key,
        algorithms=["RS256"],
        audience="integration-audience",
        issuer="https://broker.example.test/issuer",
        options={"verify_exp": False},
    )
    assert claims["repository"] == "example/project"
    assert expires_at.isoformat() == "2026-08-11T00:05:00+00:00"
    assert all("projected-token" not in repr(call["headers"]) for call in transport.calls)


def test_openbao_transit_signer_creates_github_app_shape(tmp_path) -> None:
    transit_signer, _ = signer(tmp_path)
    token = transit_signer.sign_github_app(
        app_id="123", now=datetime(2026, 8, 11, tzinfo=UTC)
    )
    public_key = jwt.algorithms.RSAAlgorithm.from_jwk(transit_signer.jwks()["keys"][0])
    claims = jwt.decode(
        token,
        public_key,
        algorithms=["RS256"],
        options={"verify_exp": False},
    )
    assert claims["iss"] == "123"
    assert "aud" not in claims
    assert "sub" not in claims
