from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from .adapters import ProviderAdapter
from .models import (
    AuthenticatedContext,
    CapabilityRequest,
    CredentialLease,
    Decision,
    DecisionOutcome,
    Delivery,
)
from .policy import PolicyEvaluator
from .receipts import ReceiptStore
from .registry import RepositoryRegistry, RepositoryResolutionError


class CredentialBroker:
    def __init__(
        self,
        *,
        registry: RepositoryRegistry,
        policy: PolicyEvaluator,
        adapters: dict[str, ProviderAdapter],
        receipts: ReceiptStore,
    ) -> None:
        self.registry = registry
        self.policy = policy
        self.adapters = dict(adapters)
        self.receipts = receipts
        self._authorized: dict[str, Decision] = {}

    def authorize(self, context: AuthenticatedContext, request: CapabilityRequest) -> Decision:
        now = datetime.now(timezone.utc)
        try:
            resolved = self.registry.resolve(repository=request.repository, cwd=request.cwd)
        except RepositoryResolutionError as exc:
            decision = self._decision(
                now=now,
                context=context,
                request=request,
                outcome=DecisionOutcome.DENY,
                delivery=Delivery.NONE,
                reasons=(exc.code,),
            )
            self.receipts.record_decision(decision)
            return decision

        if request.project is not None and request.project != resolved.record.project_id:
            decision = self._decision(
                now=now,
                context=context,
                request=request,
                outcome=DecisionOutcome.DENY,
                delivery=Delivery.NONE,
                reasons=("project-context-mismatch",),
                resolved=resolved,
            )
            self.receipts.record_decision(decision)
            return decision

        result = self.policy.evaluate(
            context,
            request.capability,
            resolved,
            request.requested_ttl_seconds,
        )
        if not result.allowed:
            decision = self._decision(
                now=now,
                context=context,
                request=request,
                outcome=DecisionOutcome.STEP_UP if result.needs_step_up else DecisionOutcome.DENY,
                delivery=result.delivery,
                reasons=result.reason_codes,
                resolved=resolved,
            )
            self.receipts.record_decision(decision)
            return decision

        adapter = self.adapters.get(resolved.record.provider)
        if adapter is None:
            decision = self._decision(
                now=now,
                context=context,
                request=request,
                outcome=DecisionOutcome.DENY,
                delivery=Delivery.NONE,
                reasons=("provider-unavailable",),
                resolved=resolved,
            )
            self.receipts.record_decision(decision)
            return decision
        authority = adapter.translate(request.capability, resolved.record)
        if authority.authority_gap and result.delivery is Delivery.VEND and not result.allow_authority_gap:
            decision = self._decision(
                now=now,
                context=context,
                request=request,
                outcome=DecisionOutcome.DENY,
                delivery=Delivery.NONE,
                reasons=("provider-authority-gap", *authority.authority_gap),
                resolved=resolved,
                authority=authority,
            )
            self.receipts.record_decision(decision)
            return decision
        decision = self._decision(
            now=now,
            context=context,
            request=request,
            outcome=DecisionOutcome.ALLOW,
            delivery=result.delivery,
            reasons=result.reason_codes,
            resolved=resolved,
            authority=authority,
            ttl_seconds=result.ttl_seconds,
        )
        self.receipts.record_decision(decision)
        self._authorized[decision.decision_id] = decision
        return decision

    def issue(self, context: AuthenticatedContext, decision_id: str) -> CredentialLease:
        decision = self._authorized.get(decision_id)
        if decision is None:
            raise PermissionError("decision-not-authorized")
        if decision.delivery is not Delivery.VEND or decision.outcome is not DecisionOutcome.ALLOW:
            raise PermissionError("decision-not-vendable")
        if (context.subject_id, context.session_id, context.host_id) != (
            decision.subject_id,
            decision.session_id,
            decision.host_id,
        ):
            raise PermissionError("decision-context-mismatch")
        if not context.authenticated or not context.session_active:
            raise PermissionError("context-no-longer-active")
        if self.policy.context_denial(context) is not None:
            raise PermissionError("context-no-longer-active")
        if decision.expires_at is not None and decision.expires_at <= datetime.now(timezone.utc):
            raise PermissionError("decision-expired")
        assert decision.provider_authority is not None
        adapter = self.adapters[decision.provider_authority.provider]
        lease = adapter.mint(decision)
        self.receipts.record_issuance(
            event_id=f"evt_{uuid.uuid4().hex}", decision=decision, lease_expires_at=lease.expires_at
        )
        del self._authorized[decision_id]
        return lease

    def _decision(
        self,
        *,
        now: datetime,
        context: AuthenticatedContext,
        request: CapabilityRequest,
        outcome: DecisionOutcome,
        delivery: Delivery,
        reasons: tuple[str, ...],
        resolved=None,
        authority=None,
        ttl_seconds: int | None = None,
    ) -> Decision:
        expires = now + timedelta(seconds=ttl_seconds) if ttl_seconds is not None else None
        record = resolved.record if resolved is not None else None
        return Decision(
            decision_id=f"dec_{uuid.uuid4().hex}",
            outcome=outcome,
            delivery=delivery,
            subject_id=context.subject_id,
            session_id=context.session_id,
            host_id=context.host_id,
            project_id=record.project_id if record else None,
            repository_id=record.repository_id if record else None,
            repository_locator=record.locator if record else request.repository,
            capability=request.capability,
            provider_authority=authority,
            ttl_seconds=ttl_seconds,
            policy_revision=self.policy.revision,
            reason_codes=reasons,
            issued_at=now,
            expires_at=expires,
        )
