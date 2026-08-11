from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Mapping


class Capability(StrEnum):
    REPO_READ = "repo.read"
    REPO_WRITE = "repo.write"
    REPO_CREATE = "repo.create"
    REPO_ADMIN = "repo.admin"
    REPO_DELETE = "repo.delete"
    PR_READ = "pr.read"
    PR_MANAGE = "pr.manage"
    PR_MERGE = "pr.merge"
    RELEASE_READ = "release.read"
    RELEASE_PUBLISH = "release.publish"
    DEPLOY_READ = "deploy.read"
    DEPLOY_NONPROD = "deploy.nonprod"
    DEPLOY_PROD = "deploy.prod"


class DecisionOutcome(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    STEP_UP = "step-up"


class Delivery(StrEnum):
    NONE = "none"
    VEND = "vend"
    PROXY = "proxy"


@dataclass(frozen=True, slots=True)
class CapabilityRequest:
    """Caller-controlled request fields. Identity is intentionally absent."""

    capability: Capability
    repository: str | None = None
    project: str | None = None
    cwd: str | None = None
    environment: str | None = None
    requested_ttl_seconds: int | None = None

    def __post_init__(self) -> None:
        if self.requested_ttl_seconds is not None and not 1 <= self.requested_ttl_seconds <= 3600:
            raise ValueError("requested_ttl_seconds must be between 1 and 3600")


@dataclass(frozen=True, slots=True)
class AuthenticatedContext:
    """Identity established by the transport, never decoded from request JSON."""

    subject_id: str
    session_id: str
    host_id: str
    authenticated: bool
    session_active: bool = True
    interactive: bool = False
    supervised: bool = False
    step_up: bool = False


@dataclass(frozen=True, slots=True)
class RepositoryRecord:
    repository_id: str
    project_id: str
    locator: str
    provider: str
    owner: str
    name: str
    remote_urls: tuple[str, ...]
    local_roots: tuple[str, ...] = ()
    active: bool = True


@dataclass(frozen=True, slots=True)
class ResolvedRepository:
    record: RepositoryRecord
    source: str
    git_root: str | None = None


@dataclass(frozen=True, slots=True)
class ProviderAuthority:
    provider: str
    repositories: tuple[str, ...]
    permissions: Mapping[str, str]
    authority_gap: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "permissions", MappingProxyType(dict(self.permissions)))

    def to_dict(self) -> dict[str, object]:
        return {
            "provider": self.provider,
            "repositories": list(self.repositories),
            "permissions": dict(self.permissions),
            "authority_gap": list(self.authority_gap),
        }


@dataclass(frozen=True, slots=True)
class Decision:
    decision_id: str
    outcome: DecisionOutcome
    delivery: Delivery
    subject_id: str
    session_id: str
    host_id: str
    project_id: str | None
    repository_id: str | None
    repository_locator: str | None
    capability: Capability
    provider_authority: ProviderAuthority | None
    ttl_seconds: int | None
    policy_revision: str
    reason_codes: tuple[str, ...]
    issued_at: datetime
    expires_at: datetime | None

    def to_dict(self) -> dict[str, object]:
        return {
            "decision_id": self.decision_id,
            "decision": self.outcome.value,
            "delivery": self.delivery.value,
            "subject": self.subject_id,
            "session": self.session_id,
            "host": self.host_id,
            "project": self.project_id,
            "repository_id": self.repository_id,
            "repository": self.repository_locator,
            "capability": self.capability.value,
            "provider_authority": self.provider_authority.to_dict() if self.provider_authority else None,
            "ttl_seconds": self.ttl_seconds,
            "policy_revision": self.policy_revision,
            "reason_codes": list(self.reason_codes),
            "issued_at": self.issued_at.astimezone(timezone.utc).isoformat(),
            "expires_at": self.expires_at.astimezone(timezone.utc).isoformat() if self.expires_at else None,
        }


@dataclass(frozen=True, slots=True)
class CredentialLease:
    decision_id: str
    provider: str
    username: str
    secret: str = field(repr=False)
    expires_at: datetime
