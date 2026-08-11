from __future__ import annotations

from pathlib import Path

from test_live_provider_adapters import signer

from cred_broker.api import DecisionAPI
from cred_broker.config import broker_from_json
from cred_broker.server import BrokerService
from cred_broker.sessions import SessionStore
from cred_broker.transport import TransportAuthenticator

CERTIFICATE = b"test-client-certificate"


def development_config() -> Path:
    return Path(__file__).parents[1] / "config" / "development.json"


def service() -> tuple[BrokerService, str]:
    sessions = SessionStore()
    credential = sessions.create(
        subject_id="usr_operator",
        host_id="devbox",
        certificate_der=CERTIFICATE,
        ttl_seconds=300,
    )
    return (
        BrokerService(
            api=DecisionAPI(broker_from_json(development_config())),
            authenticator=TransportAuthenticator(sessions),
            issuer_signer=signer(),
        ),
        credential.token,
    )


def test_service_uses_transport_identity_for_authorize_and_credentials() -> None:
    broker_service, token = service()
    authorization = f"Bearer {token}"
    decision = broker_service.authorize(
        client_certificate_der=CERTIFICATE,
        authorization_header=authorization,
        payload={
            "capability": "repo.read",
            "repository": "mock:example/cred-broker",
        },
    )
    assert decision["host"] == "devbox"
    credential = broker_service.credentials(
        client_certificate_der=CERTIFICATE,
        authorization_header=authorization,
        payload={"decision_id": decision["decision_id"]},
    )
    assert credential["password"].startswith("mock_")


def test_public_listener_exposes_only_health_and_issuer_documents() -> None:
    broker_service, _ = service()
    configuration = broker_service.public_document(
        "/issuer/.well-known/openid-configuration"
    )
    assert configuration["issuer"] == "https://broker.example.test/issuer"
    assert broker_service.public_document("/issuer/.well-known/jwks.json")["keys"]
    assert broker_service.public_document("/v1/credentials") is None
