from __future__ import annotations

import argparse
import json
import ssl
from collections.abc import Mapping
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from typing import Any

from .api import DecisionAPI, InvalidCapabilityRequest, InvalidCredentialRequest
from .config import broker_from_json
from .sessions import SessionStore
from .signing import JWTSigner
from .transport import TransportAuthenticationError, TransportAuthenticator

MAX_REQUEST_BYTES = 64 * 1024


class BrokerService:
    def __init__(
        self,
        *,
        api: DecisionAPI,
        authenticator: TransportAuthenticator,
        issuer_signer: JWTSigner,
    ) -> None:
        self.api = api
        self.authenticator = authenticator
        self.issuer_signer = issuer_signer

    def authorize(
        self,
        *,
        client_certificate_der: bytes,
        authorization_header: str | None,
        payload: Mapping[str, object],
    ) -> Mapping[str, object]:
        context = self.authenticator.authenticate(
            client_certificate_der=client_certificate_der,
            authorization_header=authorization_header,
        )
        return self.api.authorize(context, payload)

    def credentials(
        self,
        *,
        client_certificate_der: bytes,
        authorization_header: str | None,
        payload: Mapping[str, object],
    ) -> Mapping[str, object]:
        context = self.authenticator.authenticate(
            client_certificate_der=client_certificate_der,
            authorization_header=authorization_header,
        )
        return self.api.credentials(context, payload).to_dict()

    def public_document(self, path: str) -> Mapping[str, object] | None:
        issuer_path = self.issuer_signer.issuer.removeprefix("https://").partition("/")[
            2
        ]
        prefix = f"/{issuer_path}" if issuer_path else ""
        if path == "/healthz":
            return {"status": "ok"}
        if path == f"{prefix}/.well-known/openid-configuration":
            return self.issuer_signer.openid_configuration()
        if path == f"{prefix}/.well-known/jwks.json":
            return self.issuer_signer.jwks()
        return None


class _ServiceHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address, handler, service: BrokerService) -> None:
        self.service = service
        super().__init__(server_address, handler)


class _JSONHandler(BaseHTTPRequestHandler):
    server: _ServiceHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        # Never log headers or bodies. The method/path/status line contains no
        # credential material for the fixed API routes.
        super().log_message(format, *args)

    def _send(self, status: HTTPStatus, payload: Mapping[str, object]) -> None:
        encoded = json.dumps(
            dict(payload), sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(encoded)

    def _request_payload(self) -> Mapping[str, object]:
        raw_length = self.headers.get("Content-Length")
        try:
            length = int(raw_length or "")
        except ValueError as exc:
            raise ValueError("content-length-invalid") from exc
        if not 1 <= length <= MAX_REQUEST_BYTES:
            raise ValueError("request-size-invalid")
        payload = json.loads(self.rfile.read(length))
        if not isinstance(payload, dict):
            raise TypeError("request-body-must-be-object")
        return payload


class PublicHandler(_JSONHandler):
    def do_GET(self) -> None:
        try:
            document = self.server.service.public_document(self.path)
        # Issuer material may be intentionally unavailable while its external
        # signer is sealed or uncommissioned. Keep that failure generic and do
        # not emit provider or signer details through the public boundary.
        except Exception:  # noqa: BLE001
            self._send(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "issuer-unavailable"})
            return
        if document is None:
            self._send(HTTPStatus.NOT_FOUND, {"error": "not-found"})
            return
        self._send(HTTPStatus.OK, document)


class BrokerAPIHandler(_JSONHandler):
    def _certificate(self) -> bytes:
        certificate = self.connection.getpeercert(binary_form=True)  # type: ignore[attr-defined]
        if not certificate:
            raise TransportAuthenticationError("client-certificate-required")
        return certificate

    def do_GET(self) -> None:
        if self.path != "/v1/health":
            self._send(HTTPStatus.NOT_FOUND, {"error": "not-found"})
            return
        self._send(HTTPStatus.OK, {"status": "ok", "transport": "mtls-session"})

    def do_POST(self) -> None:
        try:
            payload = self._request_payload()
            arguments = {
                "client_certificate_der": self._certificate(),
                "authorization_header": self.headers.get("Authorization"),
                "payload": payload,
            }
            if self.path == "/v1/authorize":
                response = self.server.service.authorize(**arguments)
            elif self.path == "/v1/credentials":
                response = self.server.service.credentials(**arguments)
            else:
                self._send(HTTPStatus.NOT_FOUND, {"error": "not-found"})
                return
        except TransportAuthenticationError:
            self._send(
                HTTPStatus.UNAUTHORIZED, {"error": "transport-authentication-failed"}
            )
            return
        except (
            InvalidCapabilityRequest,
            InvalidCredentialRequest,
            TypeError,
            ValueError,
            json.JSONDecodeError,
        ):
            self._send(HTTPStatus.BAD_REQUEST, {"error": "request-invalid"})
            return
        except PermissionError:
            self._send(HTTPStatus.FORBIDDEN, {"error": "request-denied"})
            return
        # The transport boundary deliberately converts every unexpected
        # provider/runtime failure into a generic response without details.
        except Exception:  # noqa: BLE001
            self._send(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal-error"})
            return
        self._send(HTTPStatus.OK, response)


def _issuer_signer(broker) -> JWTSigner:
    signers = {
        id(adapter.signer): adapter.signer
        for adapter in broker.adapters.values()
        if getattr(adapter, "signer", None) is not None
    }
    if len(signers) != 1:
        raise ValueError("server requires exactly one configured issuer signer")
    return next(iter(signers.values()))


def _tls_context(
    *, certificate: Path, private_key: Path, client_ca: Path
) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_cert_chain(certificate, private_key)
    context.load_verify_locations(cafile=client_ca)
    return context


def parser() -> argparse.ArgumentParser:
    arguments = argparse.ArgumentParser(prog="cred-broker-server")
    arguments.add_argument("--config", required=True, type=Path)
    arguments.add_argument("--session-db", required=True, type=Path)
    arguments.add_argument("--api-certificate", required=True, type=Path)
    arguments.add_argument("--api-private-key", required=True, type=Path)
    arguments.add_argument("--client-ca", required=True, type=Path)
    arguments.add_argument("--api-host", default="0.0.0.0")
    arguments.add_argument("--api-port", default=8443, type=int)
    arguments.add_argument("--public-host", default="0.0.0.0")
    arguments.add_argument("--public-port", default=8080, type=int)
    return arguments


def main(argv: list[str] | None = None) -> int:
    options = parser().parse_args(argv)
    broker = broker_from_json(options.config)
    service = BrokerService(
        api=DecisionAPI(broker),
        authenticator=TransportAuthenticator(SessionStore(options.session_db)),
        issuer_signer=_issuer_signer(broker),
    )
    public_server = _ServiceHTTPServer(
        (options.public_host, options.public_port), PublicHandler, service
    )
    api_server = _ServiceHTTPServer(
        (options.api_host, options.api_port), BrokerAPIHandler, service
    )
    api_server.socket = _tls_context(
        certificate=options.api_certificate,
        private_key=options.api_private_key,
        client_ca=options.client_ca,
    ).wrap_socket(api_server.socket, server_side=True)
    public_thread = Thread(
        target=public_server.serve_forever, name="issuer-http", daemon=True
    )
    public_thread.start()
    try:
        api_server.serve_forever()
    finally:
        public_server.shutdown()
        api_server.server_close()
        public_server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
