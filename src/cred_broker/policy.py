from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from .models import AuthenticatedContext, Capability, Delivery, ResolvedRepository


@dataclass(frozen=True, slots=True)
class HostPolicy:
    host_id: str
    trust_profile: str
    active: bool = True


@dataclass(frozen=True, slots=True)
class CapabilityBinding:
    host_id: str
    repository_id: str
    capabilities: frozenset[Capability]
    subjects: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class CapabilityRule:
    capability: Capability
    delivery: Delivery
    ttl_seconds: int | None
    host_profiles: frozenset[str]
    require_canonical_cwd: bool = False
    requires: frozenset[str] = frozenset()
    allow_authority_gap: bool = False


@dataclass(frozen=True, slots=True)
class PolicyResult:
    allowed: bool
    delivery: Delivery
    ttl_seconds: int | None
    reason_codes: tuple[str, ...]
    needs_step_up: bool = False
    allow_authority_gap: bool = False


class PolicyEvaluator:
    def __init__(
        self,
        *,
        hosts: list[HostPolicy],
        bindings: list[CapabilityBinding],
        rules: list[CapabilityRule],
        source: object,
    ) -> None:
        self._hosts = {host.host_id: host for host in hosts}
        self._bindings = tuple(bindings)
        self._rules = {rule.capability: rule for rule in rules}
        canonical = json.dumps(source, sort_keys=True, separators=(",", ":")).encode()
        self.revision = f"sha256:{hashlib.sha256(canonical).hexdigest()}"

    def evaluate(
        self,
        context: AuthenticatedContext,
        capability: Capability,
        repository: ResolvedRepository,
        requested_ttl_seconds: int | None,
    ) -> PolicyResult:
        context_denial = self.context_denial(context)
        if context_denial is not None:
            return self._deny(context_denial)
        host = self._hosts[context.host_id]
        if not repository.record.active:
            return self._deny("project-suspended")
        rule = self._rules.get(capability)
        if rule is None:
            return self._deny("capability-undefined")
        if host.trust_profile not in rule.host_profiles:
            return self._deny("host-profile-denied")
        binding = next(
            (
                item
                for item in self._bindings
                if item.host_id == context.host_id
                and item.repository_id == repository.record.repository_id
                and capability in item.capabilities
                and (not item.subjects or context.subject_id in item.subjects)
            ),
            None,
        )
        if binding is None:
            return self._deny("capability-unbound")
        if rule.require_canonical_cwd and repository.source != "cwd":
            return self._deny("canonical-cwd-required")
        missing = []
        for requirement in rule.requires:
            if requirement == "interactive" and not context.interactive:
                missing.append(requirement)
            elif requirement == "supervised" and not context.supervised:
                missing.append(requirement)
            elif requirement == "step-up" and not context.step_up:
                missing.append(requirement)
        if missing:
            return PolicyResult(
                allowed=False,
                delivery=rule.delivery,
                ttl_seconds=None,
                reason_codes=tuple(f"requires-{name}" for name in sorted(missing)),
                needs_step_up=True,
                allow_authority_gap=rule.allow_authority_gap,
            )
        ttl = rule.ttl_seconds
        if ttl is not None and requested_ttl_seconds is not None:
            ttl = min(ttl, requested_ttl_seconds)
        return PolicyResult(
            allowed=True,
            delivery=rule.delivery,
            ttl_seconds=ttl,
            reason_codes=("policy-match",),
            allow_authority_gap=rule.allow_authority_gap,
        )

    def context_denial(self, context: AuthenticatedContext) -> str | None:
        if not context.authenticated:
            return "transport-unauthenticated"
        if not context.session_active:
            return "session-suspended"
        host = self._hosts.get(context.host_id)
        if host is None:
            return "host-unregistered"
        if not host.active:
            return "host-suspended"
        return None

    @staticmethod
    def _deny(reason: str) -> PolicyResult:
        return PolicyResult(False, Delivery.NONE, None, (reason,))
