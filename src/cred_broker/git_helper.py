from __future__ import annotations

import sys
from pathlib import Path
from typing import TextIO

from .broker import CredentialBroker
from .models import AuthenticatedContext, Capability, CapabilityRequest, DecisionOutcome, Delivery


def read_credential_query(stream: TextIO) -> dict[str, str]:
    query: dict[str, str] = {}
    for raw_line in stream:
        line = raw_line.rstrip("\n")
        if not line:
            break
        key, separator, value = line.partition("=")
        if separator:
            query[key] = value
    return query


def repository_url(query: dict[str, str]) -> str:
    protocol = query.get("protocol")
    host = query.get("host")
    path = query.get("path", "").lstrip("/")
    if protocol not in {"https", "http"} or not host or not path:
        raise ValueError("credential query requires HTTP(S) protocol, host, and path")
    return f"{protocol}://{host}/{path}"


def serve_get(
    *,
    broker: CredentialBroker,
    context: AuthenticatedContext,
    capability: Capability,
    cwd: str | None = None,
    input_stream: TextIO = sys.stdin,
    output_stream: TextIO = sys.stdout,
) -> int:
    query = read_credential_query(input_stream)
    try:
        remote = repository_url(query)
    except ValueError:
        return 0
    decision = broker.authorize(
        context,
        CapabilityRequest(capability, repository=remote, cwd=cwd or str(Path.cwd())),
    )
    if decision.outcome is not DecisionOutcome.ALLOW or decision.delivery is not Delivery.VEND:
        return 0
    lease = broker.issue(context, decision.decision_id)
    output_stream.write(f"username={lease.username}\npassword={lease.secret}\n\n")
    output_stream.flush()
    return 0
