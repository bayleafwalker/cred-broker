from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from cred_broker.cli import main
from cred_broker.config import broker_from_json
from cred_broker.models import (
    AuthenticatedContext,
    Capability,
    CapabilityRequest,
    DecisionOutcome,
)


def development_config() -> Path:
    return Path(__file__).parents[1] / "config" / "development.json"


def test_development_config_builds_broker() -> None:
    broker = broker_from_json(development_config())
    decision = broker.authorize(
        AuthenticatedContext("usr_operator", "ses_test", "devbox", authenticated=True),
        CapabilityRequest(
            Capability.REPO_READ, repository="mock:example/cred-broker"
        ),
    )
    assert decision.outcome is DecisionOutcome.ALLOW


def test_cli_explain_prints_only_decision(capsys) -> None:
    result = main(
        [
            "--config",
            str(development_config()),
            "explain",
            "repo.read",
            "--repository",
            "mock:example/cred-broker",
            "--test-context",
            "--subject",
            "usr_operator",
            "--session",
            "ses_test",
            "--host",
            "devbox",
        ]
    )
    assert result == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["decision"] == "allow"
    assert "token" not in json.dumps(payload).casefold()


def test_cli_exec_separates_child_argv_from_credential(monkeypatch) -> None:
    observed: dict[str, object] = {}

    def fake_execute(lease, command):
        observed["secret"] = lease.secret
        observed["command"] = command
        return 9

    monkeypatch.setattr("cred_broker.cli.execute_with_lease", fake_execute)
    result = main(
        [
            "--config",
            str(development_config()),
            "exec",
            "repo.read",
            "--repository",
            "mock:example/cred-broker",
            "--test-context",
            "--subject",
            "usr_operator",
            "--session",
            "ses_test",
            "--host",
            "devbox",
            "--",
            "tool",
            "--flag",
        ]
    )
    assert result == 9
    assert observed["command"] == ["tool", "--flag"]
    assert observed["secret"] not in observed["command"]


def _signing_key(path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    path.chmod(0o600)


def test_live_provider_config_loads_keys_only_from_restricted_files(tmp_path) -> None:
    key_path = tmp_path / "issuer.pem"
    _signing_key(key_path)
    source = json.loads(development_config().read_text())
    source["providers"] = {
        "forgejo": {
            "adapter": "forgejo-authorized-integration",
            "major_version": 16,
            "issuer": "https://broker.example.test/issuer",
            "key_id": "active",
            "private_key_path": str(key_path),
            "username": "broker-user",
            "audiences": {"repo.read": "u:1:test"},
        }
    }
    source["repositories"][0]["provider"] = "forgejo"
    config_path = tmp_path / "broker.json"
    config_path.write_text(json.dumps(source))
    broker = broker_from_json(config_path)
    assert broker.adapters["forgejo"].major_version == 16


def test_live_provider_config_rejects_readable_or_symlinked_private_key(
    tmp_path,
) -> None:
    key_path = tmp_path / "issuer.pem"
    _signing_key(key_path)
    source = json.loads(development_config().read_text())
    source["providers"] = {
        "github": {
            "adapter": "github-app",
            "app_id": "123",
            "installation_id": "456",
            "issuer": "https://broker.example.test/issuer",
            "key_id": "active",
            "private_key_path": str(key_path),
        }
    }
    source["repositories"][0]["provider"] = "github"
    config_path = tmp_path / "broker.json"
    config_path.write_text(json.dumps(source))

    key_path.chmod(0o640)
    with pytest.raises(ValueError, match="group/world accessible"):
        broker_from_json(config_path)

    key_path.chmod(0o600)
    link_path = tmp_path / "linked.pem"
    link_path.symlink_to(key_path)
    source["providers"]["github"]["private_key_path"] = str(link_path)
    config_path.write_text(json.dumps(source))
    with pytest.raises(ValueError, match="must not be a symlink"):
        broker_from_json(config_path)
