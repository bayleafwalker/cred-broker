from __future__ import annotations

import json
import secrets
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import ClassVar, Protocol
from urllib import request as urllib_request

from .models import (
    Capability,
    CredentialLease,
    Decision,
    ProviderAuthority,
    RepositoryRecord,
)
from .signing import RS256Signer


class ProviderAdapter(Protocol):
    provider: str

    def translate(
        self, capability: Capability, repository: RepositoryRecord
    ) -> ProviderAuthority: ...

    def mint(self, decision: Decision) -> CredentialLease: ...


class MockAdapter:
    provider = "mock"

    _permissions: ClassVar[dict[Capability, dict[str, str]]] = {
        Capability.REPO_READ: {"contents": "read"},
        Capability.REPO_WRITE: {"contents": "write"},
        Capability.PR_READ: {"pull_requests": "read"},
        Capability.PR_MANAGE: {"pull_requests": "write", "contents": "read"},
    }

    def translate(
        self, capability: Capability, repository: RepositoryRecord
    ) -> ProviderAuthority:
        permissions = self._permissions.get(capability)
        if permissions is None:
            return ProviderAuthority(
                provider=self.provider,
                repositories=(f"{repository.owner}/{repository.name}",),
                permissions={},
                authority_gap=("mock-capability-not-vendable",),
            )
        return ProviderAuthority(
            provider=self.provider,
            repositories=(f"{repository.owner}/{repository.name}",),
            permissions=permissions,
        )

    def mint(self, decision: Decision) -> CredentialLease:
        if decision.ttl_seconds is None:
            raise ValueError("vend decision requires a TTL")
        return CredentialLease(
            decision_id=decision.decision_id,
            provider=self.provider,
            username="x-access-token",
            secret=f"mock_{secrets.token_urlsafe(24)}",
            expires_at=datetime.now(UTC) + timedelta(seconds=decision.ttl_seconds),
        )


class GitHubAuthorityAdapter:
    """Permission translation only; live App signing is a separately gated pass."""

    provider = "github"

    _permissions: ClassVar[dict[Capability, dict[str, str]]] = {
        Capability.REPO_READ: {"contents": "read"},
        Capability.REPO_WRITE: {"contents": "write"},
        Capability.PR_READ: {"pull_requests": "read"},
        Capability.PR_MANAGE: {"pull_requests": "write", "contents": "read"},
        Capability.PR_MERGE: {"pull_requests": "write", "contents": "write"},
        Capability.RELEASE_READ: {"contents": "read"},
        Capability.REPO_ADMIN: {"administration": "write"},
        Capability.REPO_DELETE: {"administration": "write"},
    }

    def translate(
        self, capability: Capability, repository: RepositoryRecord
    ) -> ProviderAuthority:
        permissions = self._permissions.get(capability, {})
        gap: tuple[str, ...] = ()
        if capability is Capability.RELEASE_PUBLISH:
            permissions = {"contents": "write"}
            gap = ("contents-write-exceeds-release-publish",)
        elif capability in {Capability.REPO_ADMIN, Capability.REPO_DELETE}:
            gap = ("administration-write-is-proxy-only",)
        elif not permissions:
            gap = ("github-capability-unmapped",)
        return ProviderAuthority(
            provider=self.provider,
            repositories=(f"{repository.owner}/{repository.name}",),
            permissions=permissions,
            authority_gap=gap,
        )

    def mint(self, decision: Decision) -> CredentialLease:
        raise RuntimeError("live GitHub App minting is not enabled")


class JSONTransport(Protocol):
    def request_json(
        self,
        *,
        method: str,
        url: str,
        headers: Mapping[str, str],
        payload: Mapping[str, object],
    ) -> Mapping[str, object]: ...


class UrllibJSONTransport:
    def request_json(
        self,
        *,
        method: str,
        url: str,
        headers: Mapping[str, str],
        payload: Mapping[str, object],
    ) -> Mapping[str, object]:
        encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        request = urllib_request.Request(
            url, data=encoded, headers=dict(headers), method=method
        )
        with urllib_request.urlopen(request, timeout=15) as response:
            result = json.load(response)
        if not isinstance(result, dict):
            raise TypeError("provider returned a non-object response")
        return result


class GitHubAppAdapter(GitHubAuthorityAdapter):
    """Mint repository-narrow GitHub App installation tokens."""

    def __init__(
        self,
        *,
        app_id: str,
        installation_id: str,
        signer: RS256Signer,
        transport: JSONTransport | None = None,
        api_url: str = "https://api.github.com",
    ) -> None:
        if not app_id or not installation_id:
            raise ValueError("GitHub App and installation IDs are required")
        self.app_id = app_id
        self.installation_id = installation_id
        self.signer = signer
        self.transport = transport or UrllibJSONTransport()
        self.api_url = api_url.rstrip("/")

    def mint(self, decision: Decision) -> CredentialLease:
        if decision.ttl_seconds is None or decision.provider_authority is None:
            raise ValueError("vend decision requires authority and TTL")
        authority = decision.provider_authority
        if authority.provider != self.provider or len(authority.repositories) != 1:
            raise ValueError("GitHub App decision must target exactly one repository")
        owner, separator, repository = authority.repositories[0].partition("/")
        if not separator or not owner or not repository:
            raise ValueError("invalid GitHub repository authority")
        app_jwt = self.signer.sign_github_app(app_id=self.app_id)
        result = self.transport.request_json(
            method="POST",
            url=f"{self.api_url}/app/installations/{self.installation_id}/access_tokens",
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {app_jwt}",
                "X-GitHub-Api-Version": "2022-11-28",
                "Content-Type": "application/json",
            },
            payload={
                "repositories": [repository],
                "permissions": dict(authority.permissions),
            },
        )
        token = result.get("token")
        expires_at = result.get("expires_at")
        repositories = result.get("repositories")
        if not isinstance(token, str) or not token:
            raise RuntimeError("GitHub token response omitted token")
        if not isinstance(expires_at, str):
            raise TypeError("GitHub token response omitted expiry")
        if not isinstance(repositories, list) or len(repositories) != 1:
            raise RuntimeError("GitHub did not confirm one-repository narrowing")
        returned_name = (
            repositories[0].get("full_name")
            if isinstance(repositories[0], dict)
            else None
        )
        if (
            not isinstance(returned_name, str)
            or returned_name.casefold() != authority.repositories[0].casefold()
        ):
            raise RuntimeError("GitHub returned unexpected repository authority")
        return CredentialLease(
            decision_id=decision.decision_id,
            provider=self.provider,
            username="x-access-token",
            secret=token,
            expires_at=datetime.fromisoformat(expires_at),
        )


class ForgejoAuthorityAdapter:
    provider = "forgejo"

    def __init__(self, major_version: int) -> None:
        self.major_version = major_version

    def translate(
        self, capability: Capability, repository: RepositoryRecord
    ) -> ProviderAuthority:
        if self.major_version != 15:
            return ProviderAuthority(
                provider=self.provider,
                repositories=(f"{repository.owner}/{repository.name}",),
                permissions={},
                authority_gap=(f"unsupported-forgejo-major:{self.major_version}",),
            )
        if capability in {
            Capability.REPO_READ,
            Capability.PR_READ,
            Capability.RELEASE_READ,
        }:
            permissions = {"repository": "read"}
            gap = ("route-scope-broader-than-capability",)
        elif capability in {
            Capability.REPO_WRITE,
            Capability.PR_MANAGE,
            Capability.PR_MERGE,
            Capability.RELEASE_PUBLISH,
        }:
            permissions = {"repository": "write"}
            gap = ("write-repository-spans-files-prs-and-releases",)
        else:
            permissions = {}
            gap = ("forgejo-capability-unmapped-or-admin",)
        return ProviderAuthority(
            provider=self.provider,
            repositories=(f"{repository.owner}/{repository.name}",),
            permissions=permissions,
            authority_gap=gap,
        )

    def mint(self, decision: Decision) -> CredentialLease:
        raise RuntimeError("live Forgejo minting is not enabled")


class ForgejoAuthorizedIntegrationAdapter(ForgejoAuthorityAdapter):
    """Mint v16 Generic JWT Authorized Integration credentials.

    The configured Forgejo integration must independently enforce exact claim
    rules for repository, capability, host, and subject. Route scopes remain
    broader than several internal capabilities and therefore continue to be
    surfaced as authority gaps by ``translate``.
    """

    def __init__(
        self,
        *,
        major_version: int,
        signer: RS256Signer,
        audiences: Mapping[Capability, str],
        username: str,
    ) -> None:
        super().__init__(major_version)
        if major_version != 16:
            raise ValueError("Authorized Integrations require Forgejo major version 16")
        if not username:
            raise ValueError("Forgejo username is required")
        self.signer = signer
        self.audiences = dict(audiences)
        self.username = username

    def translate(
        self, capability: Capability, repository: RepositoryRecord
    ) -> ProviderAuthority:
        # Authorized Integrations use the same route scopes as access tokens.
        # Keep the authority-gap semantics while enabling short-lived JWTs.
        if capability in {
            Capability.REPO_READ,
            Capability.PR_READ,
            Capability.RELEASE_READ,
        }:
            permissions = {"repository": "read"}
            gap = ("route-scope-broader-than-capability",)
        elif capability in {
            Capability.REPO_WRITE,
            Capability.PR_MANAGE,
            Capability.PR_MERGE,
            Capability.RELEASE_PUBLISH,
        }:
            permissions = {"repository": "write"}
            gap = ("write-repository-spans-files-prs-and-releases",)
        else:
            permissions = {}
            gap = ("forgejo-capability-unmapped-or-admin",)
        if capability not in self.audiences:
            permissions = {}
            gap = ("forgejo-authorized-integration-unconfigured",)
        return ProviderAuthority(
            provider=self.provider,
            repositories=(f"{repository.owner}/{repository.name}",),
            permissions=permissions,
            authority_gap=gap,
        )

    def mint(self, decision: Decision) -> CredentialLease:
        if decision.ttl_seconds is None or decision.provider_authority is None:
            raise ValueError("vend decision requires authority and TTL")
        authority = decision.provider_authority
        if authority.provider != self.provider or len(authority.repositories) != 1:
            raise ValueError("Forgejo decision must target exactly one repository")
        audience = self.audiences.get(decision.capability)
        if audience is None:
            raise RuntimeError("Forgejo Authorized Integration is not configured")
        token, expires_at = self.signer.sign(
            audience=audience,
            subject=decision.subject_id,
            ttl_seconds=decision.ttl_seconds,
            claims={
                "repository": authority.repositories[0],
                "repository_id": decision.repository_id,
                "capability": decision.capability.value,
                "host_id": decision.host_id,
                "session_id": decision.session_id,
            },
        )
        return CredentialLease(
            decision_id=decision.decision_id,
            provider=self.provider,
            username=self.username,
            secret=token,
            expires_at=expires_at,
        )
