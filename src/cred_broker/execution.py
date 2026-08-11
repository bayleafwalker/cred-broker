from __future__ import annotations

import os
import subprocess
from collections.abc import Sequence

from .models import CredentialLease


def credential_environment(lease: CredentialLease) -> dict[str, str]:
    """Build the smallest conventional child environment for the provider."""

    if lease.provider == "github":
        return {"GH_TOKEN": lease.secret}
    if lease.provider == "forgejo":
        return {"FJ_TOKEN": lease.secret}
    return {"CRED_BROKER_TOKEN": lease.secret}


def execute_with_lease(lease: CredentialLease, command: Sequence[str]) -> int:
    if not command:
        raise ValueError("command is required")
    child_environment = os.environ.copy()
    injected = credential_environment(lease)
    child_environment.update(injected)
    try:
        completed = subprocess.run(list(command), env=child_environment, check=False)
        return completed.returncode
    finally:
        for key in injected:
            child_environment.pop(key, None)
