from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from cred_broker.adapters import MockAdapter
from cred_broker.broker import CredentialBroker
from cred_broker.models import Capability, RepositoryRecord
from cred_broker.policy import CapabilityBinding, CapabilityRule, HostPolicy, PolicyEvaluator
from cred_broker.receipts import ReceiptStore
from cred_broker.registry import RepositoryRegistry
from cred_broker.models import Delivery


@pytest.fixture
def git_roots(tmp_path: Path) -> tuple[Path, Path]:
    roots = (tmp_path / "repo-a", tmp_path / "repo-b")
    for root, name in zip(roots, ("repo-a", "repo-b"), strict=True):
        root.mkdir()
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        subprocess.run(
            ["git", "-C", str(root), "remote", "add", "origin", f"git@mock.invalid:owner/{name}.git"],
            check=True,
        )
    return roots


@pytest.fixture
def broker(git_roots: tuple[Path, Path]) -> CredentialBroker:
    repo_a, repo_b = git_roots
    records = [
        RepositoryRecord(
            repository_id="repo_a",
            project_id="project_a",
            locator="mock:owner/repo-a",
            provider="mock",
            owner="owner",
            name="repo-a",
            remote_urls=("https://mock.invalid/owner/repo-a.git",),
            local_roots=(str(repo_a),),
        ),
        RepositoryRecord(
            repository_id="repo_b",
            project_id="project_b",
            locator="mock:owner/repo-b",
            provider="mock",
            owner="owner",
            name="repo-b",
            remote_urls=("https://mock.invalid/owner/repo-b.git",),
            local_roots=(str(repo_b),),
        ),
    ]
    hosts = [
        HostPolicy("devbox", "development-bounded"),
        HostPolicy("workstation", "operator-elevated"),
        HostPolicy("suspended", "development-bounded", active=False),
    ]
    bindings = [
        CapabilityBinding(
            host_id="devbox",
            repository_id="repo_a",
            capabilities=frozenset(
                {Capability.REPO_READ, Capability.REPO_WRITE, Capability.PR_MANAGE}
            ),
        ),
        CapabilityBinding(
            host_id="workstation",
            repository_id="repo_a",
            capabilities=frozenset(
                {Capability.REPO_READ, Capability.REPO_WRITE, Capability.PR_MANAGE, Capability.REPO_ADMIN}
            ),
        ),
    ]
    rules = [
        CapabilityRule(
            Capability.REPO_READ,
            Delivery.VEND,
            3600,
            frozenset({"development-bounded", "operator-elevated"}),
        ),
        CapabilityRule(
            Capability.REPO_WRITE,
            Delivery.VEND,
            3600,
            frozenset({"development-bounded", "operator-elevated"}),
            require_canonical_cwd=True,
        ),
        CapabilityRule(
            Capability.PR_MANAGE,
            Delivery.VEND,
            1800,
            frozenset({"development-bounded", "operator-elevated"}),
        ),
        CapabilityRule(
            Capability.REPO_ADMIN,
            Delivery.PROXY,
            None,
            frozenset({"operator-elevated"}),
            requires=frozenset({"interactive", "step-up"}),
        ),
        CapabilityRule(
            Capability.RELEASE_PUBLISH,
            Delivery.PROXY,
            None,
            frozenset({"operator-elevated"}),
            requires=frozenset({"interactive", "supervised"}),
        ),
    ]
    policy_source = {
        "hosts": [host.host_id for host in hosts],
        "bindings": [binding.repository_id for binding in bindings],
        "rules": [rule.capability.value for rule in rules],
    }
    return CredentialBroker(
        registry=RepositoryRegistry(records),
        policy=PolicyEvaluator(hosts=hosts, bindings=bindings, rules=rules, source=policy_source),
        adapters={"mock": MockAdapter()},
        receipts=ReceiptStore(),
    )
