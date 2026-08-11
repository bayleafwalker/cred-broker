from __future__ import annotations

import base64
import json
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from types import MappingProxyType

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey


def _base64url_uint(value: int) -> str:
    size = max(1, (value.bit_length() + 7) // 8)
    return (
        base64.urlsafe_b64encode(value.to_bytes(size, "big"))
        .rstrip(b"=")
        .decode("ascii")
    )


class RS256Signer:
    """Short-lived JWT signer loaded from a non-exported provider key path."""

    def __init__(self, *, issuer: str, key_id: str, private_key_pem: bytes) -> None:
        if not issuer.startswith("https://"):
            raise ValueError("JWT issuer must use https")
        if not key_id:
            raise ValueError("key_id is required")
        key = serialization.load_pem_private_key(private_key_pem, password=None)
        if not isinstance(key, RSAPrivateKey):
            raise TypeError("RS256 signer requires an RSA private key")
        self.issuer = issuer.rstrip("/")
        self.key_id = key_id
        self._private_key = key

    def sign(
        self,
        *,
        audience: str,
        subject: str,
        ttl_seconds: int,
        claims: Mapping[str, object] | None = None,
        now: datetime | None = None,
    ) -> tuple[str, datetime]:
        if not 1 <= ttl_seconds <= 3600:
            raise ValueError("JWT TTL must be between 1 and 3600 seconds")
        issued_at = now or datetime.now(UTC)
        expires_at = issued_at + timedelta(seconds=ttl_seconds)
        payload: dict[str, object] = {
            "iss": self.issuer,
            "aud": audience,
            "sub": subject,
            "iat": int(issued_at.timestamp()),
            "nbf": int(issued_at.timestamp()),
            "exp": int(expires_at.timestamp()),
            "jti": f"cbj_{uuid.uuid4().hex}",
        }
        for name, value in (claims or {}).items():
            if name in payload:
                raise ValueError(f"reserved JWT claim cannot be overridden: {name}")
            payload[name] = value
        encoded = jwt.encode(
            payload,
            self._private_key,
            algorithm="RS256",
            headers={"kid": self.key_id, "typ": "JWT"},
        )
        return encoded, expires_at

    def sign_github_app(self, *, app_id: str, now: datetime | None = None) -> str:
        """Create the narrowly shaped JWT accepted by GitHub's App API."""

        if not app_id:
            raise ValueError("GitHub App ID is required")
        current = now or datetime.now(UTC)
        return jwt.encode(
            {
                "iss": app_id,
                # GitHub recommends backdating iat to tolerate modest clock skew.
                "iat": int((current - timedelta(seconds=60)).timestamp()),
                "exp": int((current + timedelta(minutes=9)).timestamp()),
            },
            self._private_key,
            algorithm="RS256",
            headers={"kid": self.key_id, "typ": "JWT"},
        )

    def jwks(self) -> Mapping[str, object]:
        public_key = self._private_key.public_key()
        assert isinstance(public_key, RSAPublicKey)
        numbers = public_key.public_numbers()
        return MappingProxyType(
            {
                "keys": [
                    {
                        "kty": "RSA",
                        "use": "sig",
                        "alg": "RS256",
                        "kid": self.key_id,
                        "n": _base64url_uint(numbers.n),
                        "e": _base64url_uint(numbers.e),
                    }
                ]
            }
        )

    def openid_configuration(self) -> Mapping[str, object]:
        return MappingProxyType(
            {
                "issuer": self.issuer,
                "jwks_uri": f"{self.issuer}/.well-known/jwks.json",
                "id_token_signing_alg_values_supported": ["RS256"],
            }
        )

    def public_document_json(self, document: Mapping[str, object]) -> bytes:
        return json.dumps(document, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
