from __future__ import annotations

import json
import stat
from pathlib import Path

from .adapters import (
    ForgejoAuthorityAdapter,
    ForgejoAuthorizedIntegrationAdapter,
    GitHubAppAdapter,
    GitHubAuthorityAdapter,
    MockAdapter,
)
from .broker import CredentialBroker
from .models import Capability, Delivery, RepositoryRecord
from .policy import CapabilityBinding, CapabilityRule, HostPolicy, PolicyEvaluator
from .receipts import ReceiptStore
from .registry import RepositoryRegistry
from .signing import JWTSigner, OpenBaoTransitSigner, RS256Signer


def _private_key(path_value: object) -> bytes:
    if not isinstance(path_value, str) or not path_value:
        raise ValueError("private_key_path is required")
    path = Path(path_value)
    if path.is_symlink():
        raise ValueError("private key path must not be a symlink")
    metadata = path.stat()
    if not stat.S_ISREG(metadata.st_mode):
        raise ValueError("private key path must be a regular file")
    if metadata.st_mode & 0o077:
        raise ValueError("private key file must not be group/world accessible")
    return path.read_bytes()


def _signer(item: dict[str, object]) -> JWTSigner:
    issuer = item.get("issuer")
    key_id = item.get("key_id")
    if not isinstance(issuer, str) or not isinstance(key_id, str):
        raise TypeError("issuer and key_id are required")
    signer_type = item.get("signer", "restricted-file")
    if signer_type == "restricted-file":
        return RS256Signer(
            issuer=issuer,
            key_id=key_id,
            private_key_pem=_private_key(item.get("private_key_path")),
        )
    if signer_type == "openbao-transit":
        required = {
            name: item.get(name)
            for name in ("openbao_url", "openbao_kubernetes_role", "openbao_key_name")
        }
        if not all(isinstance(value, str) and value for value in required.values()):
            raise ValueError("OpenBao signer configuration is incomplete")
        return OpenBaoTransitSigner(
            issuer=issuer,
            key_id=key_id,
            base_url=required["openbao_url"],  # type: ignore[arg-type]
            kubernetes_role=required["openbao_kubernetes_role"],  # type: ignore[arg-type]
            key_name=required["openbao_key_name"],  # type: ignore[arg-type]
            service_account_token_path=str(
                item.get(
                    "openbao_service_account_token_path",
                    "/var/run/secrets/kubernetes.io/serviceaccount/token",
                )
            ),
            auth_mount=str(item.get("openbao_auth_mount", "kubernetes")),
            transit_mount=str(item.get("openbao_transit_mount", "transit")),
            ca_file=(
                str(item["openbao_ca_path"])
                if item.get("openbao_ca_path") is not None
                else None
            ),
        )
    raise ValueError(f"unknown signer: {signer_type}")


def broker_from_json(path: str | Path) -> CredentialBroker:
    source = json.loads(Path(path).read_text(encoding="utf-8"))
    records = [
        RepositoryRecord(
            repository_id=item["repository_id"],
            project_id=item["project_id"],
            locator=item["locator"],
            provider=item["provider"],
            owner=item["owner"],
            name=item["name"],
            remote_urls=tuple(item["remote_urls"]),
            local_roots=tuple(item.get("local_roots", [])),
            active=item.get("active", True),
        )
        for item in source["repositories"]
    ]
    hosts = [
        HostPolicy(item["host_id"], item["trust_profile"], item.get("active", True))
        for item in source["policy"]["hosts"]
    ]
    bindings = [
        CapabilityBinding(
            host_id=item["host_id"],
            repository_id=item["repository_id"],
            capabilities=frozenset(Capability(value) for value in item["capabilities"]),
            subjects=frozenset(item.get("subjects", [])),
        )
        for item in source["policy"]["bindings"]
    ]
    rules = [
        CapabilityRule(
            capability=Capability(name),
            delivery=Delivery(item["delivery"]),
            ttl_seconds=item.get("ttl_seconds"),
            host_profiles=frozenset(item["host_profiles"]),
            require_canonical_cwd=item.get("require_canonical_cwd", False),
            requires=frozenset(item.get("requires", [])),
            allow_authority_gap=item.get("allow_authority_gap", False),
        )
        for name, item in source["policy"]["capabilities"].items()
    ]
    adapters = {}
    for name, item in source["providers"].items():
        adapter_type = item["adapter"]
        if adapter_type == "mock":
            adapter = MockAdapter()
        elif adapter_type == "github-authority-only":
            adapter = GitHubAuthorityAdapter()
        elif adapter_type == "github-app":
            app_id = item.get("app_id")
            installation_id = item.get("installation_id")
            if not isinstance(app_id, str) or not isinstance(installation_id, str):
                raise ValueError("GitHub App IDs are required")
            adapter = GitHubAppAdapter(
                app_id=app_id,
                installation_id=installation_id,
                signer=_signer(item),
                api_url=str(item.get("api_url", "https://api.github.com")),
            )
        elif adapter_type == "forgejo-authority-only":
            adapter = ForgejoAuthorityAdapter(major_version=int(item["major_version"]))
        elif adapter_type == "forgejo-authorized-integration":
            audience_source = item.get("audiences")
            username = item.get("username")
            if not isinstance(audience_source, dict) or not isinstance(username, str):
                raise ValueError("Forgejo audiences and username are required")
            adapter = ForgejoAuthorizedIntegrationAdapter(
                major_version=int(item["major_version"]),
                signer=_signer(item),
                audiences={
                    Capability(name): str(value)
                    for name, value in audience_source.items()
                },
                username=username,
            )
        else:
            raise ValueError(f"unknown adapter: {adapter_type}")
        adapters[name] = adapter
    receipt_path = source.get("receipt_path", ":memory:")
    return CredentialBroker(
        registry=RepositoryRegistry(records),
        policy=PolicyEvaluator(
            hosts=hosts, bindings=bindings, rules=rules, source=source["policy"]
        ),
        adapters=adapters,
        receipts=ReceiptStore(receipt_path),
    )
