from __future__ import annotations

import base64
import json
import ssl
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import MappingProxyType
from typing import Protocol
from urllib import request as urllib_request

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


def _base64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


class JWTSigner(Protocol):
    issuer: str
    key_id: str

    def sign(
        self,
        *,
        audience: str,
        subject: str,
        ttl_seconds: int,
        claims: Mapping[str, object] | None = None,
        now: datetime | None = None,
    ) -> tuple[str, datetime]: ...

    def sign_github_app(self, *, app_id: str, now: datetime | None = None) -> str: ...

    def jwks(self) -> Mapping[str, object]: ...

    def openid_configuration(self) -> Mapping[str, object]: ...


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


class OpenBaoHTTPTransport:
    def __init__(self, *, ca_file: str | None = None) -> None:
        self.context = ssl.create_default_context(cafile=ca_file)

    def request_json(
        self,
        *,
        method: str,
        url: str,
        headers: Mapping[str, str],
        payload: Mapping[str, object] | None = None,
    ) -> Mapping[str, object]:
        body = None
        if payload is not None:
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        request = urllib_request.Request(
            url, data=body, headers=dict(headers), method=method
        )
        with urllib_request.urlopen(
            request, timeout=10, context=self.context
        ) as response:
            result = json.load(response)
        if not isinstance(result, dict):
            raise TypeError("OpenBao returned a non-object response")
        return result


class OpenBaoTransitSigner:
    """RS256 signer whose private key remains inside OpenBao Transit.

    Every operation authenticates with the pod's current projected Kubernetes
    service-account token. The returned OpenBao token is held only for the
    duration of that operation and is never persisted.
    """

    def __init__(
        self,
        *,
        issuer: str,
        key_id: str,
        base_url: str,
        kubernetes_role: str,
        key_name: str,
        service_account_token_path: str = "/var/run/secrets/kubernetes.io/serviceaccount/token",
        auth_mount: str = "kubernetes",
        transit_mount: str = "transit",
        ca_file: str | None = None,
        transport: OpenBaoHTTPTransport | None = None,
    ) -> None:
        if not issuer.startswith("https://"):
            raise ValueError("JWT issuer must use https")
        if not all((key_id, base_url, kubernetes_role, key_name)):
            raise ValueError("OpenBao signer configuration is incomplete")
        self.issuer = issuer.rstrip("/")
        self.key_id = key_id
        self.base_url = base_url.rstrip("/")
        self.kubernetes_role = kubernetes_role
        self.key_name = key_name
        self.service_account_token_path = service_account_token_path
        self.auth_mount = auth_mount.strip("/")
        self.transit_mount = transit_mount.strip("/")
        self.transport = transport or OpenBaoHTTPTransport(ca_file=ca_file)

    def _client_token(self) -> str:
        service_account_token = Path(self.service_account_token_path).read_text(
            encoding="utf-8"
        ).strip()
        if not service_account_token:
            raise RuntimeError("Kubernetes service-account token is empty")
        response = self.transport.request_json(
            method="POST",
            url=f"{self.base_url}/v1/auth/{self.auth_mount}/login",
            headers={"Content-Type": "application/json"},
            payload={"role": self.kubernetes_role, "jwt": service_account_token},
        )
        auth = response.get("auth")
        token = auth.get("client_token") if isinstance(auth, dict) else None
        if not isinstance(token, str) or not token:
            raise RuntimeError("OpenBao authentication omitted a client token")
        return token

    def _request(
        self,
        *,
        method: str,
        path: str,
        payload: Mapping[str, object] | None = None,
    ) -> Mapping[str, object]:
        return self.transport.request_json(
            method=method,
            url=f"{self.base_url}/v1/{path.lstrip('/')}",
            headers={
                "Content-Type": "application/json",
                "X-Vault-Token": self._client_token(),
            },
            payload=payload,
        )

    def _sign_payload(self, payload: Mapping[str, object]) -> str:
        header = _base64url(
            json.dumps(
                {"alg": "RS256", "kid": self.key_id, "typ": "JWT"},
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        )
        body = _base64url(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
                "utf-8"
            )
        )
        signing_input = f"{header}.{body}".encode("ascii")
        response = self._request(
            method="POST",
            path=f"{self.transit_mount}/sign/{self.key_name}/sha2-256",
            payload={
                "input": base64.b64encode(signing_input).decode("ascii"),
                "prehashed": False,
                "signature_algorithm": "pkcs1v15",
                "marshaling_algorithm": "asn1",
            },
        )
        data = response.get("data")
        encoded = data.get("signature") if isinstance(data, dict) else None
        if not isinstance(encoded, str):
            raise RuntimeError("OpenBao signing response omitted the signature")
        signature = encoded.rpartition(":")[2]
        if not signature:
            raise RuntimeError("OpenBao returned an invalid signature")
        return f"{header}.{body}.{_base64url(base64.b64decode(signature))}"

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
        return self._sign_payload(payload), expires_at

    def sign_github_app(self, *, app_id: str, now: datetime | None = None) -> str:
        if not app_id:
            raise ValueError("GitHub App ID is required")
        current = now or datetime.now(UTC)
        return self._sign_payload(
            {
                "iss": app_id,
                "iat": int((current - timedelta(seconds=60)).timestamp()),
                "exp": int((current + timedelta(minutes=9)).timestamp()),
            }
        )

    def jwks(self) -> Mapping[str, object]:
        response = self._request(
            method="GET", path=f"{self.transit_mount}/keys/{self.key_name}"
        )
        data = response.get("data")
        keys = data.get("keys") if isinstance(data, dict) else None
        if not isinstance(keys, dict) or not keys:
            raise RuntimeError("OpenBao key response omitted public keys")
        latest = max(keys, key=lambda value: int(value))
        key_data = keys[latest]
        public_pem = key_data.get("public_key") if isinstance(key_data, dict) else None
        if not isinstance(public_pem, str):
            raise RuntimeError("OpenBao key response omitted the public key")
        public_key = serialization.load_pem_public_key(public_pem.encode("ascii"))
        if not isinstance(public_key, RSAPublicKey):
            raise TypeError("OpenBao transit key must be RSA")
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
